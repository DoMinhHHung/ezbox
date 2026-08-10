package config

import (
	"strings"
	"testing"
)

func TestParseRuntimeValidMinimalV1(t *testing.T) {
	config, err := ParseRuntime([]byte(`
configVersion: beebox.runtime/v1
providers:
  postgres-main:
    kind: postgres
    dsnEnv: BEEBOX_POSTGRES_DSN
bindings:
  signup:
    beebox.store.identity: postgres-main
`))
	if err != nil {
		t.Fatalf("parse valid Runtime config: %v", err)
	}
	if config.ConfigVersion != RuntimeConfigVersionV1 {
		t.Fatalf("ConfigVersion = %q", config.ConfigVersion)
	}
	if config.Providers["postgres-main"].DSNEnv != "BEEBOX_POSTGRES_DSN" {
		t.Fatalf("postgres dsnEnv = %q", config.Providers["postgres-main"].DSNEnv)
	}
}

func TestParseRuntimeRejectsInvalidStructure(t *testing.T) {
	tests := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "unknown version",
			yaml: `configVersion: beebox.runtime/v2
providers:
  postgres-main: {kind: postgres, dsnEnv: BEEBOX_POSTGRES_DSN}
`,
			want: "unsupported version",
		},
		{
			name: "unknown top-level field",
			yaml: `configVersion: beebox.runtime/v1
providerz: {}
providers:
  postgres-main: {kind: postgres, dsnEnv: BEEBOX_POSTGRES_DSN}
`,
			want: "field providerz not found",
		},
		{
			name: "unknown provider field",
			yaml: `configVersion: beebox.runtime/v1
providers:
  gmail-main:
    kind: gmail-smtp
    accountEnv: BEEBOX_GMAIL_ACCOUNT
    appPaswordEnv: BEEBOX_GMAIL_APP_PASSWORD
    timeout: 30s
`,
			want: "field appPaswordEnv not found",
		},
		{
			name: "provider cannot claim capabilities",
			yaml: `configVersion: beebox.runtime/v1
providers:
  postgres-main:
    kind: postgres
    dsnEnv: BEEBOX_POSTGRES_DSN
    capabilities:
      - beebox.store.entity
`,
			want: "field capabilities not found",
		},
		{
			name: "postgres missing dsnEnv",
			yaml: `configVersion: beebox.runtime/v1
providers:
  postgres-main:
    kind: postgres
`,
			want: "environment variable reference",
		},
		{
			name: "malformed YAML",
			yaml: "configVersion: [\n",
			want: "decode Runtime YAML",
		},
		{
			name: "multiple documents",
			yaml: `configVersion: beebox.runtime/v1
providers:
  postgres-main: {kind: postgres, dsnEnv: BEEBOX_POSTGRES_DSN}
---
configVersion: beebox.runtime/v1
`,
			want: "multiple YAML documents",
		},
		{
			name: "duplicate keys",
			yaml: `configVersion: beebox.runtime/v1
providers:
  postgres-main:
    kind: postgres
    kind: gmail-smtp
    dsnEnv: BEEBOX_POSTGRES_DSN
`,
			want: "mapping key \"kind\" already defined",
		},
		{
			name: "unsupported provider kind",
			yaml: `configVersion: beebox.runtime/v1
providers:
  redis-main: {kind: redis, dsnEnv: BEEBOX_REDIS_DSN}
`,
			want: "unsupported kind",
		},
		{
			name: "empty provider id",
			yaml: `configVersion: beebox.runtime/v1
providers:
  "": {kind: postgres, dsnEnv: BEEBOX_POSTGRES_DSN}
`,
			want: "provider id",
		},
		{
			name: "invalid env reference",
			yaml: `configVersion: beebox.runtime/v1
providers:
  postgres-main: {kind: postgres, dsnEnv: BAD-NAME}
`,
			want: "environment variable reference",
		},
		{
			name: "literal secret field rejected",
			yaml: `configVersion: beebox.runtime/v1
providers:
  postgres-main:
    kind: postgres
    dsn: postgres://user:password@example/db
    dsnEnv: BEEBOX_POSTGRES_DSN
`,
			want: "field dsn not found",
		},
		{
			name: "invalid Gmail timeout",
			yaml: `configVersion: beebox.runtime/v1
providers:
  gmail-main:
    kind: gmail-smtp
    accountEnv: BEEBOX_GMAIL_ACCOUNT
    appPasswordEnv: BEEBOX_GMAIL_APP_PASSWORD
    timeout: 0s
`,
			want: "timeout must be positive",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseRuntime([]byte(tt.yaml))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("ParseRuntime() error = %v, want substring %q", err, tt.want)
			}
		})
	}
}

func TestParseRuntimeRejectsOversizedInput(t *testing.T) {
	data := []byte(strings.Repeat("x", int(MaxRuntimeConfigBytes)+1))
	_, err := ParseRuntime(data)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized Runtime config error = %v", err)
	}
}

func TestLoadCapturesOptionalRuntimeConfigPath(t *testing.T) {
	t.Setenv(ManifestPathEnv, " /tmp/beebox.manifest.json ")
	t.Setenv(RuntimeConfigPathEnv, " /tmp/beebox.runtime.yaml ")

	loaded, err := Load()
	if err != nil {
		t.Fatalf("Load(): %v", err)
	}
	if loaded.ManifestPath != "/tmp/beebox.manifest.json" || loaded.RuntimeConfigPath != "/tmp/beebox.runtime.yaml" {
		t.Fatalf("loaded paths = %#v", loaded)
	}
}

package command

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DoMinhHHung/beebox/internal/runtimeconfig"
)

func TestSelectPostgresProviderFailsClosed(t *testing.T) {
	config := runtimeconfig.RuntimeConfig{Providers: map[string]runtimeconfig.ProviderConfig{
		"postgres-b": {Kind: "postgres", DSNEnv: "POSTGRES_B_DSN"},
		"gmail-main": {Kind: "gmail-smtp"},
		"postgres-a": {Kind: "postgres", DSNEnv: "POSTGRES_A_DSN"},
	}}

	_, _, err := selectPostgresProvider(config, "")
	if err == nil || !strings.Contains(err.Error(), `"postgres-a", "postgres-b"`) {
		t.Fatalf("ambiguity error = %v", err)
	}
	if strings.Contains(err.Error(), "gmail-main") {
		t.Fatalf("ambiguity error included non-PostgreSQL provider: %v", err)
	}

	_, _, err = selectPostgresProvider(config, "missing")
	if err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("unknown explicit provider error = %v", err)
	}
	_, _, err = selectPostgresProvider(config, "gmail-main")
	if err == nil || !strings.Contains(err.Error(), "migrate requires postgres") {
		t.Fatalf("wrong-kind provider error = %v", err)
	}
}

func TestSelectPostgresProviderAutoSelectsOnlyPostgres(t *testing.T) {
	config := runtimeconfig.RuntimeConfig{Providers: map[string]runtimeconfig.ProviderConfig{
		"gmail-main":    {Kind: "gmail-smtp"},
		"postgres-main": {Kind: "postgres", DSNEnv: "POSTGRES_MAIN_DSN"},
	}}
	id, provider, err := selectPostgresProvider(config, "")
	if err != nil {
		t.Fatalf("auto-select single PostgreSQL provider: %v", err)
	}
	if id != "postgres-main" || provider.DSNEnv != "POSTGRES_MAIN_DSN" {
		t.Fatalf("auto-selected provider = %q/%#v", id, provider)
	}
}

func TestRunMigrationMalformedDSNDoesNotLeakSecret(t *testing.T) {
	const secret = "SECRET-POSTGRES-PASSWORD"
	configPath := filepath.Join(t.TempDir(), "runtime.yaml")
	if err := os.WriteFile(configPath, []byte(`
configVersion: beebox.runtime/v1
providers:
  postgres-main:
    kind: postgres
    dsnEnv: BEEBOX_CLI_SECRET_DSN
`), 0o600); err != nil {
		t.Fatalf("write Runtime config: %v", err)
	}
	badDSN := "postgres://user:" + secret + "@%zz/db"
	t.Setenv("BEEBOX_CLI_SECRET_DSN", badDSN)

	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{"migrate", "--runtime-config", configPath}, &stdout, &stderr)
	if code == 0 {
		t.Fatal("migration unexpectedly succeeded with invalid PostgreSQL DSN")
	}
	assertOutputOmitsSecrets(t, stdout.String()+stderr.String(), secret, badDSN)
}

func TestRunMigrationInvalidProviderConfigDoesNotLeakSecret(t *testing.T) {
	const secret = "SECRET-POSTGRES-PASSWORD"
	configPath := filepath.Join(t.TempDir(), "runtime.yaml")
	if err := os.WriteFile(configPath, []byte(`
configVersion: beebox.runtime/v1
providers:
  postgres-main:
    kind: postgres
    dsn: `+secret+`
    dsnEnv: BEEBOX_CLI_SECRET_DSN
`), 0o600); err != nil {
		t.Fatalf("write invalid Runtime config: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{"migrate", "--runtime-config", configPath}, &stdout, &stderr)
	if code == 0 {
		t.Fatal("migration unexpectedly accepted literal provider secret configuration")
	}
	assertOutputOmitsSecrets(t, stdout.String()+stderr.String(), secret)
}

func TestRunMigrateRequiresExplicitRuntimeConfigFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{"migrate"}, &stdout, &stderr)
	if code == 0 || !strings.Contains(stderr.String(), "--runtime-config") {
		t.Fatalf("missing runtime config exit/error = %d/%q", code, stderr.String())
	}
}

func assertOutputOmitsSecrets(t *testing.T, output string, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if strings.Contains(output, secret) {
			t.Fatalf("CLI error leaked sensitive material %q: %s", secret, output)
		}
	}
}

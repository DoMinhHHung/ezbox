package runtimeconfig

import (
	"strings"
	"testing"
)

func TestParseRuntimeRejectsSecretBearingEnvironmentReferencesWithoutEchoingValues(t *testing.T) {
	tests := []struct {
		name       string
		yaml       string
		wantSafe   []string
		forbidden  []string
	}{
		{
			name: "postgres dsnEnv",
			yaml: `
configVersion: beebox.runtime/v1
providers:
  postgres-main:
    kind: postgres
    dsnEnv: postgres://user:SECRET-POSTGRES-PASSWORD@db.example/prod
`,
			wantSafe:  []string{`provider "postgres-main"`, "dsnEnv", "environment variable reference"},
			forbidden: []string{"SECRET-POSTGRES-PASSWORD", "postgres://user:SECRET-POSTGRES-PASSWORD@db.example/prod"},
		},
		{
			name: "gmail accountEnv",
			yaml: `
configVersion: beebox.runtime/v1
providers:
  gmail-main:
    kind: gmail-smtp
    accountEnv: operator-secret@example.com
    appPasswordEnv: BEEBOX_GMAIL_APP_PASSWORD
    timeout: 30s
`,
			wantSafe:  []string{`provider "gmail-main"`, "accountEnv", "environment variable reference"},
			forbidden: []string{"operator-secret@example.com"},
		},
		{
			name: "gmail appPasswordEnv",
			yaml: `
configVersion: beebox.runtime/v1
providers:
  gmail-main:
    kind: gmail-smtp
    accountEnv: BEEBOX_GMAIL_ACCOUNT
    appPasswordEnv: SECRET-GMAIL-APP-PASSWORD!
    timeout: 30s
`,
			wantSafe:  []string{`provider "gmail-main"`, "appPasswordEnv", "environment variable reference"},
			forbidden: []string{"SECRET-GMAIL-APP-PASSWORD!"},
		},
		{
			name: "runtime verificationKeyEnv",
			yaml: `
configVersion: beebox.runtime/v1
runtime:
  verificationKeyEnv: c2VjcmV0LXNlbnRpbmVsKys9
providers:
  postgres-main:
    kind: postgres
    dsnEnv: BEEBOX_POSTGRES_DSN
`,
			wantSafe:  []string{"runtime.verificationKeyEnv", "environment variable reference"},
			forbidden: []string{"c2VjcmV0LXNlbnRpbmVsKys9"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseRuntime([]byte(tt.yaml))
			if err == nil {
				t.Fatal("ParseRuntime unexpectedly accepted literal secret-bearing environment reference")
			}
			message := err.Error()
			for _, safe := range tt.wantSafe {
				if !strings.Contains(message, safe) {
					t.Fatalf("ParseRuntime error = %q, want safe context %q", message, safe)
				}
			}
			for _, secret := range tt.forbidden {
				if strings.Contains(message, secret) {
					t.Fatalf("ParseRuntime error leaked rejected environment-reference value %q: %s", secret, message)
				}
			}
		})
	}
}

func TestParseRuntimeStillAcceptsExistingEnvironmentReferenceContract(t *testing.T) {
	_, err := ParseRuntime([]byte(`
configVersion: beebox.runtime/v1
runtime:
  verificationKeyEnv: BEEBOX_VERIFICATION_KEY
providers:
  postgres-main:
    kind: postgres
    dsnEnv: BEEBOX_POSTGRES_DSN
  gmail-main:
    kind: gmail-smtp
    accountEnv: BEEBOX_GMAIL_ACCOUNT
    appPasswordEnv: BEEBOX_GMAIL_APP_PASSWORD
    timeout: 30s
`))
	if err != nil {
		t.Fatalf("ParseRuntime rejected valid existing ENV-reference contract: %v", err)
	}
}

package command

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunMigrationLiteralDSNReferenceDoesNotLeakSecret(t *testing.T) {
	const secret = "SECRET-POSTGRES-PASSWORD"
	const rawDSN = "postgres://user:" + secret + "@db.example/prod"

	configPath := filepath.Join(t.TempDir(), "runtime.yaml")
	if err := os.WriteFile(configPath, []byte(`
configVersion: beebox.runtime/v1
providers:
  postgres-main:
    kind: postgres
    dsnEnv: `+rawDSN+`
`), 0o600); err != nil {
		t.Fatalf("write Runtime config: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{"migrate", "--runtime-config", configPath}, &stdout, &stderr)
	if code == 0 {
		t.Fatal("migration unexpectedly accepted literal DSN as dsnEnv")
	}
	assertOutputOmitsSecrets(t, stdout.String()+stderr.String(), secret, rawDSN)
	if stdout.Len() != 0 {
		t.Fatalf("failed migration wrote stdout = %q", stdout.String())
	}
	message := stderr.String()
	for _, safe := range []string{`provider "postgres-main"`, "dsnEnv", "environment variable reference"} {
		if !strings.Contains(message, safe) {
			t.Fatalf("CLI stderr = %q, want safe context %q", message, safe)
		}
	}
}

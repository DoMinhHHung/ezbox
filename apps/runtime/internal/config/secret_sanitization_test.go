package config

import (
	"strings"
	"testing"
)

func TestParseRuntimeConsumerDoesNotEchoRejectedEnvironmentReferenceValue(t *testing.T) {
	const secret = "SECRET-POSTGRES-PASSWORD"
	const rawDSN = "postgres://user:" + secret + "@db.example/prod"

	_, err := ParseRuntime([]byte(`
configVersion: beebox.runtime/v1
providers:
  postgres-main:
    kind: postgres
    dsnEnv: ` + rawDSN + `
`))
	if err == nil {
		t.Fatal("Runtime-facing ParseRuntime unexpectedly accepted literal DSN as dsnEnv")
	}
	message := err.Error()
	for _, safe := range []string{`provider "postgres-main"`, "dsnEnv", "environment variable reference"} {
		if !strings.Contains(message, safe) {
			t.Fatalf("Runtime-facing ParseRuntime error = %q, want safe context %q", message, safe)
		}
	}
	for _, forbidden := range []string{secret, rawDSN} {
		if strings.Contains(message, forbidden) {
			t.Fatalf("Runtime-facing ParseRuntime error leaked rejected value %q: %s", forbidden, message)
		}
	}
}

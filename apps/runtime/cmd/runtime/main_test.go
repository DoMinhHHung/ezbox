package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DoMinhHHung/beebox/apps/runtime/internal/config"
)

func TestRunValidCanonicalManifest(t *testing.T) {
	t.Setenv(config.ManifestPathEnv, filepath.Join("..", "..", "..", "..", "specs", "protocol", "v1", "examples", "auth-signup-manifest.json"))
	if err := run(context.Background()); err != nil {
		t.Fatalf("Runtime startup with canonical Manifest: %v", err)
	}
}

func TestRunFailsBeforeReadyWhenManifestCannotBeRead(t *testing.T) {
	t.Setenv(config.ManifestPathEnv, filepath.Join(t.TempDir(), "missing.manifest.json"))
	if err := run(context.Background()); err == nil {
		t.Fatal("Runtime startup must fail when Manifest cannot be read")
	}
}

func TestRunHTTPModeRequiresRuntimeConfig(t *testing.T) {
	t.Setenv(config.ManifestPathEnv, filepath.Join("..", "..", "..", "..", "specs", "protocol", "v1", "examples", "auth-signup-manifest.json"))
	t.Setenv(config.RuntimeHTTPAddrEnv, "127.0.0.1:0")
	t.Setenv(config.RuntimeConfigPathEnv, "")

	err := run(context.Background())
	if err == nil || !strings.Contains(err.Error(), config.RuntimeConfigPathEnv) {
		t.Fatalf("HTTP mode missing Runtime config error = %v", err)
	}
}

func TestRunHTTPModeFailsProviderResolutionBeforeListening(t *testing.T) {
	t.Setenv(config.ManifestPathEnv, filepath.Join("..", "..", "..", "..", "specs", "protocol", "v1", "examples", "auth-signup-manifest.json"))
	t.Setenv(config.RuntimeHTTPAddrEnv, "127.0.0.1:0")

	path := filepath.Join(t.TempDir(), "runtime.yaml")
	if err := os.WriteFile(path, []byte(`
configVersion: beebox.runtime/v1
providers:
  postgres-main:
    kind: postgres
    dsnEnv: BEEBOX_TEST_POSTGRES_DSN
`), 0o600); err != nil {
		t.Fatalf("write Runtime config: %v", err)
	}
	t.Setenv(config.RuntimeConfigPathEnv, path)

	err := run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "no provider satisfies capability \"beebox.email.sender\"") {
		t.Fatalf("HTTP mode provider-resolution error = %v", err)
	}
}

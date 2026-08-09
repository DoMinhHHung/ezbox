package main

import (
	"path/filepath"
	"testing"

	"github.com/DoMinhHHung/beebox/apps/runtime/internal/config"
)

func TestRunValidCanonicalManifest(t *testing.T) {
	t.Setenv(config.ManifestPathEnv, filepath.Join("..", "..", "..", "..", "specs", "protocol", "v1", "examples", "auth-signup-manifest.json"))
	if err := run(); err != nil {
		t.Fatalf("Runtime startup with canonical Manifest: %v", err)
	}
}

func TestRunFailsBeforeReadyWhenManifestCannotBeRead(t *testing.T) {
	t.Setenv(config.ManifestPathEnv, filepath.Join(t.TempDir(), "missing.manifest.json"))
	if err := run(); err == nil {
		t.Fatal("Runtime startup must fail when Manifest cannot be read")
	}
}

package config

import (
	"strings"
	"testing"
)

func TestLoadRequiresManifestPath(t *testing.T) {
	t.Setenv(ManifestPathEnv, "")
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), ManifestPathEnv) {
		t.Fatalf("missing manifest path error = %v", err)
	}
}

func TestLoadManifestPath(t *testing.T) {
	t.Setenv(ManifestPathEnv, " /tmp/beebox.manifest.json ")
	config, err := Load()
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if config.ManifestPath != "/tmp/beebox.manifest.json" {
		t.Fatalf("ManifestPath = %q", config.ManifestPath)
	}
}

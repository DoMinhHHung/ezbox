package config

import "testing"

func TestLoadCapturesOptionalHTTPAddress(t *testing.T) {
	t.Setenv(ManifestPathEnv, " /tmp/beebox.manifest.json ")
	t.Setenv(RuntimeHTTPAddrEnv, " :8080 ")

	loaded, err := Load()
	if err != nil {
		t.Fatalf("Load(): %v", err)
	}
	if loaded.ManifestPath != "/tmp/beebox.manifest.json" || loaded.HTTPAddr != ":8080" {
		t.Fatalf("loaded Runtime process config = %#v", loaded)
	}
}

func TestLoadTreatsWhitespaceHTTPAddressAsAbsent(t *testing.T) {
	t.Setenv(ManifestPathEnv, "/tmp/beebox.manifest.json")
	t.Setenv(RuntimeHTTPAddrEnv, "   ")

	loaded, err := Load()
	if err != nil {
		t.Fatalf("Load(): %v", err)
	}
	if loaded.HTTPAddr != "" {
		t.Fatalf("whitespace HTTP address = %q, want absent", loaded.HTTPAddr)
	}
}

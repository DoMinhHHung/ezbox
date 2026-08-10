package config

import (
	"fmt"
	"os"
	"strings"
)

const (
	ManifestPathEnv      = "BEEBOX_MANIFEST_PATH"
	RuntimeConfigPathEnv = "BEEBOX_RUNTIME_CONFIG_PATH"
	RuntimeHTTPAddrEnv   = "BEEBOX_RUNTIME_HTTP_ADDR"
)

type Config struct {
	ManifestPath      string
	RuntimeConfigPath string
	HTTPAddr          string
}

func Load() (Config, error) {
	manifestPath := strings.TrimSpace(os.Getenv(ManifestPathEnv))
	if manifestPath == "" {
		return Config{}, fmt.Errorf("required environment variable %s is not set", ManifestPathEnv)
	}

	return Config{
		ManifestPath:      manifestPath,
		RuntimeConfigPath: strings.TrimSpace(os.Getenv(RuntimeConfigPathEnv)),
		HTTPAddr:          strings.TrimSpace(os.Getenv(RuntimeHTTPAddrEnv)),
	}, nil
}

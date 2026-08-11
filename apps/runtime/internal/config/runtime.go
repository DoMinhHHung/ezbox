package config

import "github.com/DoMinhHHung/beebox/internal/runtimeconfig"

const (
	RuntimeConfigVersionV1 = runtimeconfig.RuntimeConfigVersionV1
	MaxRuntimeConfigBytes  = runtimeconfig.MaxRuntimeConfigBytes
)

type RuntimeConfig = runtimeconfig.RuntimeConfig
type RuntimeSettings = runtimeconfig.RuntimeSettings
type ProviderConfig = runtimeconfig.ProviderConfig

func LoadRuntime(path string) (RuntimeConfig, error) {
	return runtimeconfig.LoadRuntime(path)
}

func ParseRuntime(data []byte) (RuntimeConfig, error) {
	return runtimeconfig.ParseRuntime(data)
}

package runtimeconfig

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	RuntimeConfigVersionV1 = "beebox.runtime/v1"
	MaxRuntimeConfigBytes  = int64(1 << 20)
)

var runtimeIdentifierPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
var environmentNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// RuntimeConfig is deployment WHERE configuration. It is not canonical BeeBox
// application semantics and is intentionally separate from the Manifest/IR.
type RuntimeConfig struct {
	ConfigVersion string                       `yaml:"configVersion"`
	Runtime       RuntimeSettings              `yaml:"runtime"`
	Providers     map[string]ProviderConfig    `yaml:"providers"`
	Bindings      map[string]map[string]string `yaml:"bindings"`
}

type RuntimeSettings struct {
	VerificationKeyEnv string `yaml:"verificationKeyEnv"`
}

// ProviderConfig is the finite v1 provider-instance configuration surface.
// Fields are provider-specific and validated against Kind after strict decode.
type ProviderConfig struct {
	Kind           string `yaml:"kind"`
	DSNEnv         string `yaml:"dsnEnv"`
	AccountEnv     string `yaml:"accountEnv"`
	AppPasswordEnv string `yaml:"appPasswordEnv"`
	Timeout        string `yaml:"timeout"`
}

func LoadRuntime(path string) (RuntimeConfig, error) {
	file, err := os.Open(path)
	if err != nil {
		return RuntimeConfig{}, fmt.Errorf("open Runtime config %q: %w", path, err)
	}
	defer func() { _ = file.Close() }()

	data, err := io.ReadAll(io.LimitReader(file, MaxRuntimeConfigBytes+1))
	if err != nil {
		return RuntimeConfig{}, fmt.Errorf("read Runtime config %q: %w", path, err)
	}
	if int64(len(data)) > MaxRuntimeConfigBytes {
		return RuntimeConfig{}, fmt.Errorf("read Runtime config %q: artifact exceeds %d-byte limit", path, MaxRuntimeConfigBytes)
	}
	config, err := ParseRuntime(data)
	if err != nil {
		return RuntimeConfig{}, fmt.Errorf("validate Runtime config %q: %w", path, err)
	}
	return config, nil
}

func ParseRuntime(data []byte) (RuntimeConfig, error) {
	if int64(len(data)) > MaxRuntimeConfigBytes {
		return RuntimeConfig{}, fmt.Errorf("Runtime config exceeds %d-byte limit", MaxRuntimeConfigBytes)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return RuntimeConfig{}, fmt.Errorf("Runtime config is empty")
	}

	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)

	var config RuntimeConfig
	if err := decoder.Decode(&config); err != nil {
		return RuntimeConfig{}, fmt.Errorf("decode Runtime YAML: %w", err)
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err != io.EOF {
		if err != nil {
			return RuntimeConfig{}, fmt.Errorf("decode trailing Runtime YAML: %w", err)
		}
		return RuntimeConfig{}, fmt.Errorf("multiple YAML documents are not allowed")
	}
	if err := validateRuntimeConfig(config); err != nil {
		return RuntimeConfig{}, err
	}
	return config, nil
}

func (p ProviderConfig) TimeoutDuration() (time.Duration, error) {
	if p.Timeout == "" {
		return 0, fmt.Errorf("timeout is required")
	}
	duration, err := time.ParseDuration(p.Timeout)
	if err != nil {
		return 0, fmt.Errorf("timeout must use Go duration syntax")
	}
	if duration <= 0 {
		return 0, fmt.Errorf("timeout must be positive")
	}
	return duration, nil
}

func validateRuntimeConfig(config RuntimeConfig) error {
	if config.ConfigVersion != RuntimeConfigVersionV1 {
		return fmt.Errorf("configVersion uses unsupported version %q; supported version is %q", config.ConfigVersion, RuntimeConfigVersionV1)
	}
	if config.Runtime.VerificationKeyEnv != "" {
		if err := validateEnvironmentReference(config.Runtime.VerificationKeyEnv); err != nil {
			return fmt.Errorf("runtime.verificationKeyEnv: %w", err)
		}
	}
	if len(config.Providers) == 0 {
		return fmt.Errorf("providers must contain at least one provider instance")
	}

	providerIDs := make([]string, 0, len(config.Providers))
	for id := range config.Providers {
		providerIDs = append(providerIDs, id)
	}
	sort.Strings(providerIDs)
	for _, id := range providerIDs {
		if err := validateRuntimeIdentifier(id); err != nil {
			return fmt.Errorf("provider id %q: %w", id, err)
		}
		provider := config.Providers[id]
		switch provider.Kind {
		case "postgres":
			if err := validateEnvironmentReference(provider.DSNEnv); err != nil {
				return fmt.Errorf("provider %q dsnEnv: %w", id, err)
			}
			if provider.AccountEnv != "" || provider.AppPasswordEnv != "" || provider.Timeout != "" {
				return fmt.Errorf("provider %q kind %q contains unsupported Gmail-specific configuration", id, provider.Kind)
			}
		case "gmail-smtp":
			if provider.DSNEnv != "" {
				return fmt.Errorf("provider %q kind %q contains unsupported dsnEnv", id, provider.Kind)
			}
			if err := validateEnvironmentReference(provider.AccountEnv); err != nil {
				return fmt.Errorf("provider %q accountEnv: %w", id, err)
			}
			if err := validateEnvironmentReference(provider.AppPasswordEnv); err != nil {
				return fmt.Errorf("provider %q appPasswordEnv: %w", id, err)
			}
			if _, err := provider.TimeoutDuration(); err != nil {
				return fmt.Errorf("provider %q: %w", id, err)
			}
		default:
			return fmt.Errorf("provider %q uses unsupported kind %q", id, provider.Kind)
		}
	}

	functionNames := make([]string, 0, len(config.Bindings))
	for name := range config.Bindings {
		functionNames = append(functionNames, name)
	}
	sort.Strings(functionNames)
	for _, functionName := range functionNames {
		if strings.TrimSpace(functionName) != functionName || functionName == "" {
			return fmt.Errorf("binding function id %q is invalid", functionName)
		}
		capabilityBindings := config.Bindings[functionName]
		if len(capabilityBindings) == 0 {
			return fmt.Errorf("binding function %q must contain at least one capability binding", functionName)
		}
		capabilities := make([]string, 0, len(capabilityBindings))
		for capability := range capabilityBindings {
			capabilities = append(capabilities, capability)
		}
		sort.Strings(capabilities)
		for _, capability := range capabilities {
			if strings.TrimSpace(capability) != capability || capability == "" {
				return fmt.Errorf("binding function %q has invalid capability id %q", functionName, capability)
			}
			providerID := capabilityBindings[capability]
			if err := validateRuntimeIdentifier(providerID); err != nil {
				return fmt.Errorf("binding function %q capability %q provider id %q: %w", functionName, capability, providerID, err)
			}
		}
	}
	return nil
}

func validateEnvironmentReference(name string) error {
	if !environmentNamePattern.MatchString(name) {
		return fmt.Errorf("environment variable reference must match %s", environmentNamePattern.String())
	}
	return nil
}

func validateRuntimeIdentifier(value string) error {
	if !runtimeIdentifierPattern.MatchString(value) {
		return fmt.Errorf("must match %s", runtimeIdentifierPattern.String())
	}
	return nil
}

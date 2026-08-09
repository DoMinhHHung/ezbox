package manifest

import (
	"bytes"
	"encoding/json"
	"fmt"
)

const (
	ManifestVersionV1   = "beebox.manifest/v1"
	CapabilityVersionV1 = "beebox.capability/v1"
	FunctionVersionV1   = "beebox.function/v1"
)

type Manifest struct {
	ManifestVersion string          `json:"manifestVersion"`
	Functions       []FunctionEntry `json:"functions"`
}

type FunctionEntry struct {
	SpecVersion        string             `json:"specVersion"`
	FunctionDefinition FunctionDefinition `json:"functionDefinition"`
	Requires           []string           `json:"requires"`
}

type FunctionDefinition struct {
	SpecVersion  string        `json:"specVersion"`
	Kind         string        `json:"kind"`
	Name         string        `json:"name"`
	Fields       []Field       `json:"fields"`
	Verification *Verification `json:"verification,omitempty"`
}

type Field struct {
	Name       string          `json:"name"`
	Type       string          `json:"type"`
	Required   bool            `json:"required"`
	Generated  Generation      `json:"generated"`
	Unique     bool            `json:"unique"`
	Sensitive  bool            `json:"sensitive"`
	Default    any             `json:"default,omitempty"`
	Enum       *EnumDefinition `json:"enum,omitempty"`
	Validation *Validation     `json:"validation,omitempty"`
	Security   *Security       `json:"security,omitempty"`
}

type Generation struct {
	Strategy string
}

func (g *Generation) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("false")) {
		*g = Generation{}
		return nil
	}

	var value struct {
		Strategy string `json:"strategy"`
	}
	if err := json.Unmarshal(trimmed, &value); err != nil {
		return fmt.Errorf("decode generation semantics: %w", err)
	}
	if value.Strategy == "" {
		return fmt.Errorf("decode generation semantics: strategy is required")
	}

	*g = Generation{Strategy: value.Strategy}
	return nil
}

func (g Generation) IsGenerated() bool {
	return g.Strategy != ""
}

type EnumDefinition struct {
	Values []string `json:"values"`
}

type Validation struct {
	MinLength *int `json:"minLength,omitempty"`
	MaxLength *int `json:"maxLength,omitempty"`
}

type Security struct {
	Hash Hash `json:"hash"`
}

type Hash struct {
	Algorithm string `json:"algorithm"`
}

type Verification struct {
	Method      string `json:"method"`
	Field       string `json:"field"`
	TTLSeconds  int    `json:"ttlSeconds"`
	MaxAttempts int    `json:"maxAttempts"`
}

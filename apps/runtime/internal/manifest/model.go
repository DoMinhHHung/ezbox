package manifest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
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

// CanonicalInteger is a Runtime-internal, range-independent representation of
// a canonical JSON Schema integer value. It stores the normalized base-10
// integer semantic value, not the original JSON number spelling.
type CanonicalInteger string

func (i *CanonicalInteger) UnmarshalJSON(data []byte) error {
	value, err := parseCanonicalInteger(string(bytes.TrimSpace(data)))
	if err != nil {
		return err
	}
	*i = value
	return nil
}

func (i CanonicalInteger) MarshalJSON() ([]byte, error) {
	if _, err := parseCanonicalInteger(string(i)); err != nil {
		return nil, err
	}
	return []byte(i), nil
}

func (i CanonicalInteger) String() string {
	return string(i)
}

func (i CanonicalInteger) Compare(other CanonicalInteger) (int, error) {
	left, ok := new(big.Int).SetString(string(i), 10)
	if !ok {
		return 0, fmt.Errorf("invalid canonical integer %q", i)
	}
	right, ok := new(big.Int).SetString(string(other), 10)
	if !ok {
		return 0, fmt.Errorf("invalid canonical integer %q", other)
	}
	return left.Cmp(right), nil
}

func parseCanonicalInteger(number string) (CanonicalInteger, error) {
	value, ok := new(big.Rat).SetString(number)
	if !ok || !value.IsInt() {
		return "", fmt.Errorf("decode canonical integer: %q is not an integral JSON number", number)
	}
	return CanonicalInteger(value.Num().String()), nil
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
	MinLength *CanonicalInteger `json:"minLength,omitempty"`
	MaxLength *CanonicalInteger `json:"maxLength,omitempty"`
}

type Security struct {
	Hash Hash `json:"hash"`
}

type Hash struct {
	Algorithm string `json:"algorithm"`
}

type Verification struct {
	Method      string           `json:"method"`
	Field       string           `json:"field"`
	TTLSeconds  CanonicalInteger `json:"ttlSeconds"`
	MaxAttempts CanonicalInteger `json:"maxAttempts"`
}

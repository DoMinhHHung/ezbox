package manifest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"

	beeboxspecs "github.com/DoMinhHHung/beebox/specs"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

const MaxManifestBytes int64 = 1 << 20

const (
	manifestSchemaPath   = "protocol/v1/manifest.schema.json"
	capabilitySchemaPath = "capability/v1/capability.schema.json"
	functionSchemaPath   = "function/v1/function.schema.json"

	manifestSchemaID   = "urn:beebox:spec:protocol:manifest:v1"
	capabilitySchemaID = "urn:beebox:spec:capability:v1"
	functionSchemaID   = "urn:beebox:spec:function:v1"
)

type UnsupportedVersionError struct {
	Path      string
	Value     string
	Supported string
}

func (e *UnsupportedVersionError) Error() string {
	return fmt.Sprintf("%s uses unsupported version %q; supported version is %q", e.Path, e.Value, e.Supported)
}

type Validator struct {
	manifestSchema *jsonschema.Schema
	functionSchema *jsonschema.Schema
}

func NewValidator() (*Validator, error) {
	compiler := jsonschema.NewCompiler()

	for _, resource := range []struct {
		path string
		id   string
	}{
		{path: capabilitySchemaPath, id: capabilitySchemaID},
		{path: functionSchemaPath, id: functionSchemaID},
		{path: manifestSchemaPath, id: manifestSchemaID},
	} {
		doc, err := readSchemaDocument(resource.path)
		if err != nil {
			return nil, err
		}
		if err := compiler.AddResource(resource.id, doc); err != nil {
			return nil, fmt.Errorf("register canonical schema %s: %w", resource.id, err)
		}
	}

	manifestSchema, err := compiler.Compile(manifestSchemaID)
	if err != nil {
		return nil, fmt.Errorf("compile Canonical Manifest schema: %w", err)
	}
	functionSchema, err := compiler.Compile(functionSchemaID)
	if err != nil {
		return nil, fmt.Errorf("compile Function Spec v1 schema: %w", err)
	}

	return &Validator{
		manifestSchema: manifestSchema,
		functionSchema: functionSchema,
	}, nil
}

func Load(path string, validator *Validator) (*Manifest, error) {
	if validator == nil {
		return nil, fmt.Errorf("load Manifest %q: validator is required", path)
	}

	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open Manifest %q: %w", path, err)
	}
	defer func() {
		_ = file.Close()
	}()

	data, err := io.ReadAll(io.LimitReader(file, MaxManifestBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read Manifest %q: %w", path, err)
	}
	if int64(len(data)) > MaxManifestBytes {
		return nil, fmt.Errorf("read Manifest %q: artifact exceeds %d-byte limit", path, MaxManifestBytes)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("read Manifest %q: artifact is empty", path)
	}

	manifest, err := validator.ParseAndValidate(data)
	if err != nil {
		return nil, fmt.Errorf("validate Manifest %q: %w", path, err)
	}
	return manifest, nil
}

func (v *Validator) ParseAndValidate(data []byte) (*Manifest, error) {
	if v == nil || v.manifestSchema == nil || v.functionSchema == nil {
		return nil, fmt.Errorf("canonical Manifest validator is not initialized")
	}

	var raw map[string]any
	if err := decodeJSONPreservingNumbers(data, &raw); err != nil {
		return nil, fmt.Errorf("decode Manifest JSON: %w", err)
	}
	if raw == nil {
		return nil, fmt.Errorf("decode Manifest JSON: root must be an object")
	}

	if err := precheckVersions(raw); err != nil {
		return nil, err
	}

	instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("decode Manifest JSON for schema validation: %w", err)
	}
	if err := v.manifestSchema.Validate(instance); err != nil {
		return nil, fmt.Errorf("validate Manifest/Capability structure: %w", err)
	}

	if err := v.validateNestedFunctionDefinitions(raw); err != nil {
		return nil, err
	}

	var manifest Manifest
	if err := decodeJSONPreservingNumbers(data, &manifest); err != nil {
		return nil, fmt.Errorf("decode validated Manifest: %w", err)
	}
	if err := normalizeCanonicalIntegerDefaults(&manifest); err != nil {
		return nil, err
	}
	if err := validateSemantics(&manifest); err != nil {
		return nil, err
	}

	return &manifest, nil
}

func decodeJSONPreservingNumbers(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(target); err != nil {
		return err
	}

	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return fmt.Errorf("multiple JSON values are not allowed")
		}
		return err
	}
	return nil
}

func normalizeCanonicalIntegerDefaults(manifest *Manifest) error {
	for functionIndex := range manifest.Functions {
		definition := &manifest.Functions[functionIndex].FunctionDefinition
		for fieldIndex := range definition.Fields {
			field := &definition.Fields[fieldIndex]
			if field.Type != "integer" || field.Default == nil {
				continue
			}

			number, ok := field.Default.(json.Number)
			if !ok {
				return fmt.Errorf(
					"function %q (%s): field %q: validated integer default has unexpected Runtime representation %T",
					definition.Name,
					definition.Kind,
					field.Name,
					field.Default,
				)
			}
			value, err := parseCanonicalInteger(number.String())
			if err != nil {
				return fmt.Errorf("function %q (%s): field %q default: %w", definition.Name, definition.Kind, field.Name, err)
			}
			field.Default = value
		}
	}
	return nil
}

func readSchemaDocument(path string) (any, error) {
	data, err := beeboxspecs.Files.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read canonical schema %s: %w", path, err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("decode canonical schema %s: %w", path, err)
	}
	return doc, nil
}

func precheckVersions(raw map[string]any) error {
	if version, ok := raw["manifestVersion"].(string); ok && version != ManifestVersionV1 {
		return &UnsupportedVersionError{Path: "manifestVersion", Value: version, Supported: ManifestVersionV1}
	}

	functions, ok := raw["functions"].([]any)
	if !ok {
		return nil
	}
	for index, value := range functions {
		entry, ok := value.(map[string]any)
		if !ok {
			continue
		}
		if version, ok := entry["specVersion"].(string); ok && version != CapabilityVersionV1 {
			return &UnsupportedVersionError{
				Path:      fmt.Sprintf("functions[%d].specVersion", index),
				Value:     version,
				Supported: CapabilityVersionV1,
			}
		}

		definition, ok := entry["functionDefinition"].(map[string]any)
		if !ok {
			continue
		}
		if version, ok := definition["specVersion"].(string); ok && version != FunctionVersionV1 {
			return &UnsupportedVersionError{
				Path:      fmt.Sprintf("functions[%d].functionDefinition.specVersion", index),
				Value:     version,
				Supported: FunctionVersionV1,
			}
		}
	}
	return nil
}

func (v *Validator) validateNestedFunctionDefinitions(raw map[string]any) error {
	functions, ok := raw["functions"].([]any)
	if !ok {
		return fmt.Errorf("validated Manifest functions has unexpected structure")
	}

	for index, value := range functions {
		entry, ok := value.(map[string]any)
		if !ok {
			return fmt.Errorf("validated functions[%d] has unexpected structure", index)
		}
		definition, ok := entry["functionDefinition"].(map[string]any)
		if !ok {
			return fmt.Errorf("validated functions[%d].functionDefinition has unexpected structure", index)
		}

		data, err := json.Marshal(definition)
		if err != nil {
			return fmt.Errorf("encode functions[%d].functionDefinition: %w", index, err)
		}
		instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			return fmt.Errorf("decode functions[%d].functionDefinition: %w", index, err)
		}
		if err := v.functionSchema.Validate(instance); err != nil {
			return fmt.Errorf("functions[%d].functionDefinition violates %s: %w", index, FunctionVersionV1, err)
		}
	}
	return nil
}

func validateSemantics(manifest *Manifest) error {
	names := make(map[string]struct{}, len(manifest.Functions))
	for index := range manifest.Functions {
		entry := &manifest.Functions[index]
		definition := &entry.FunctionDefinition

		if _, exists := names[definition.Name]; exists {
			return fmt.Errorf("function %q: duplicate logical function name", definition.Name)
		}
		names[definition.Name] = struct{}{}

		if err := validateFunctionSemantics(definition); err != nil {
			return fmt.Errorf("function %q (%s): %w", definition.Name, definition.Kind, err)
		}
		if err := validateCapabilityRequirements(definition, entry.Requires); err != nil {
			return fmt.Errorf("function %q (%s): %w", definition.Name, definition.Kind, err)
		}
	}
	return nil
}

func validateFunctionSemantics(definition *FunctionDefinition) error {
	switch definition.Kind {
	case "beebox.auth.signup", "beebox.crud.entity":
	default:
		return fmt.Errorf("unsupported function kind %q", definition.Kind)
	}

	fields := make(map[string]*Field, len(definition.Fields))
	for index := range definition.Fields {
		field := &definition.Fields[index]
		if _, exists := fields[field.Name]; exists {
			return fmt.Errorf("field %q: duplicate field name", field.Name)
		}
		fields[field.Name] = field

		if field.Enum != nil && field.Default != nil {
			defaultValue, ok := field.Default.(string)
			if !ok {
				return fmt.Errorf("field %q: enum default has unexpected type", field.Name)
			}
			if !contains(field.Enum.Values, defaultValue) {
				return fmt.Errorf("field %q: enum default %q is not a member of enum.values", field.Name, defaultValue)
			}
		}
		if field.Validation != nil && field.Validation.MinLength != nil && field.Validation.MaxLength != nil {
			comparison, err := field.Validation.MinLength.Compare(*field.Validation.MaxLength)
			if err != nil {
				return fmt.Errorf("field %q: compare validation bounds: %w", field.Name, err)
			}
			if comparison > 0 {
				return fmt.Errorf(
					"field %q: validation.minLength %s exceeds validation.maxLength %s",
					field.Name,
					field.Validation.MinLength.String(),
					field.Validation.MaxLength.String(),
				)
			}
		}
	}

	if definition.Verification != nil {
		if definition.Kind == "beebox.crud.entity" {
			return fmt.Errorf("verification is not supported for function kind %q", definition.Kind)
		}

		target, ok := fields[definition.Verification.Field]
		if !ok {
			return fmt.Errorf("verification field %q does not reference a declared field", definition.Verification.Field)
		}
		if definition.Verification.Method == "email_otp" && target.Type != "email" {
			return fmt.Errorf("verification field %q must reference an email field for email_otp", definition.Verification.Field)
		}
	}

	return nil
}

func validateCapabilityRequirements(definition *FunctionDefinition, actual []string) error {
	expected, err := expectedCapabilities(definition)
	if err != nil {
		return err
	}
	actualSet := make(map[string]struct{}, len(actual))
	for _, capability := range actual {
		actualSet[capability] = struct{}{}
	}
	if equalSets(expected, actualSet) {
		return nil
	}

	return fmt.Errorf(
		"capability requirements do not match maintained planning semantics: got %v, want %v",
		sortedSet(actualSet),
		sortedSet(expected),
	)
}

func expectedCapabilities(definition *FunctionDefinition) (map[string]struct{}, error) {
	expected := make(map[string]struct{})
	switch definition.Kind {
	case "beebox.auth.signup":
		expected["beebox.store.identity"] = struct{}{}

		hasPassword := false
		for _, field := range definition.Fields {
			if field.Type == "password" {
				hasPassword = true
				break
			}
		}
		if hasPassword {
			expected["beebox.store.credential"] = struct{}{}
		}
		if definition.Verification != nil {
			expected["beebox.store.verification"] = struct{}{}
			expected["beebox.email.sender"] = struct{}{}
		}
		if hasPassword || definition.Verification != nil {
			expected["beebox.transaction"] = struct{}{}
		}
	case "beebox.crud.entity":
		expected["beebox.store.entity"] = struct{}{}
	default:
		return nil, fmt.Errorf("cannot derive capabilities for unsupported function kind %q", definition.Kind)
	}
	return expected, nil
}

func contains(values []string, candidate string) bool {
	for _, value := range values {
		if value == candidate {
			return true
		}
	}
	return false
}

func equalSets(left, right map[string]struct{}) bool {
	if len(left) != len(right) {
		return false
	}
	for value := range left {
		if _, ok := right[value]; !ok {
			return false
		}
	}
	return true
}

func sortedSet(values map[string]struct{}) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

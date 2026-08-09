package protocolv1_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

func TestManifestExamples(t *testing.T) {
	manifestSchema := compileManifestSchema(t)
	functionSchema := compileFunctionSchemaV1(t)

	for _, path := range []string{
		"examples/auth-signup-manifest.json",
		"examples/crud-entity-manifest.json",
	} {
		t.Run(path, func(t *testing.T) {
			if err := validateKnownManifest(readFile(t, path), manifestSchema, functionSchema); err != nil {
				t.Fatalf("canonical Manifest example must validate: %v", err)
			}
		})
	}
}

func TestManifestSupportsMultipleFunctionKinds(t *testing.T) {
	manifestSchema := compileManifestSchema(t)
	functionSchema := compileFunctionSchemaV1(t)

	auth := decodeObject(t, readFile(t, "examples/auth-signup-manifest.json"))
	crud := decodeObject(t, readFile(t, "examples/crud-entity-manifest.json"))

	doc := map[string]any{
		"manifestVersion": "beebox.manifest/v1",
		"functions": []any{
			firstFunctionEntry(t, auth),
			firstFunctionEntry(t, crud),
		},
	}

	if err := validateKnownManifest(marshalJSON(t, doc), manifestSchema, functionSchema); err != nil {
		t.Fatalf("Manifest v1 must support multiple function kinds: %v", err)
	}
}

func TestReferenceManifestsPreserveMergedContractSemantics(t *testing.T) {
	t.Run("auth signup", func(t *testing.T) {
		manifest := decodeObject(t, readFile(t, "examples/auth-signup-manifest.json"))
		entry := firstFunctionEntry(t, manifest)
		definition := functionDefinition(t, entry)

		if name, _ := definition["name"].(string); name != "signup" {
			t.Fatalf("auth Manifest logical name = %q, want signup", name)
		}

		mergedFunction := decodeObject(t, readFile(t, "../../function/v1/examples/auth-signup.json"))
		assertEquivalentFunctionSemantics(t, definition, mergedFunction)

		mergedRequirements := decodeObject(t, readFile(t, "../../capability/v1/examples/auth-signup-requirements.json"))
		assertEquivalentCapabilitySet(t, entry, mergedRequirements)
	})

	t.Run("crud entity", func(t *testing.T) {
		manifest := decodeObject(t, readFile(t, "examples/crud-entity-manifest.json"))
		entry := firstFunctionEntry(t, manifest)
		definition := functionDefinition(t, entry)

		if name, _ := definition["name"].(string); name != "article" {
			t.Fatalf("CRUD Manifest logical name = %q, want article", name)
		}

		mergedRequirements := decodeObject(t, readFile(t, "../../capability/v1/examples/crud-entity-requirements.json"))
		assertEquivalentFunctionSemantics(t, definition, functionDefinition(t, mergedRequirements))
		assertEquivalentCapabilitySet(t, entry, mergedRequirements)
	})
}

func TestEquivalentFunctionSemanticsTreatsEnumValuesAsUnordered(t *testing.T) {
	canonical := decodeObject(t, readFile(t, "../../function/v1/examples/auth-signup.json"))

	reordered := deepCopyObject(t, canonical)
	reorderedValues := enumValues(t, fieldByName(t, reordered, "status"))
	reorderedValues[0], reorderedValues[2] = reorderedValues[2], reorderedValues[0]
	assertEquivalentFunctionSemantics(t, reordered, canonical)

	different := deepCopyObject(t, canonical)
	differentValues := enumValues(t, fieldByName(t, different, "status"))
	differentValues[0] = "archived"
	if reflect.DeepEqual(normalizedFieldsByName(t, different), normalizedFieldsByName(t, canonical)) {
		t.Fatal("different enum membership must not be semantically equivalent")
	}
}

func TestManifestRejectsInvalidContracts(t *testing.T) {
	manifestSchema := compileManifestSchema(t)
	functionSchema := compileFunctionSchemaV1(t)
	authBase := readFile(t, "examples/auth-signup-manifest.json")
	crudBase := readFile(t, "examples/crud-entity-manifest.json")

	tests := []struct {
		name string
		doc  func(*testing.T) map[string]any
	}{
		{
			name: "missing manifest version",
			doc: func(t *testing.T) map[string]any {
				doc := decodeObject(t, authBase)
				delete(doc, "manifestVersion")
				return doc
			},
		},
		{
			name: "unsupported manifest version",
			doc: func(t *testing.T) map[string]any {
				doc := decodeObject(t, authBase)
				doc["manifestVersion"] = "beebox.manifest/v2"
				return doc
			},
		},
		{
			name: "empty function collection",
			doc: func(t *testing.T) map[string]any {
				doc := decodeObject(t, authBase)
				doc["functions"] = []any{}
				return doc
			},
		},
		{
			name: "missing logical function name",
			doc: func(t *testing.T) map[string]any {
				doc := decodeObject(t, authBase)
				delete(functionDefinition(t, firstFunctionEntry(t, doc)), "name")
				return doc
			},
		},
		{
			name: "malformed Function Spec content",
			doc: func(t *testing.T) map[string]any {
				doc := decodeObject(t, authBase)
				fieldByName(t, functionDefinition(t, firstFunctionEntry(t, doc)), "email")["type"] = "uuid"
				return doc
			},
		},
		{
			name: "unsupported Function Spec version",
			doc: func(t *testing.T) map[string]any {
				doc := decodeObject(t, authBase)
				functionDefinition(t, firstFunctionEntry(t, doc))["specVersion"] = "beebox.function/v2"
				return doc
			},
		},
		{
			name: "malformed capability requirement",
			doc: func(t *testing.T) map[string]any {
				doc := decodeObject(t, authBase)
				requires := requiredCapabilities(t, firstFunctionEntry(t, doc))
				requires[0] = "beebox.database.query"
				return doc
			},
		},
		{
			name: "unsupported Capability Spec version",
			doc: func(t *testing.T) map[string]any {
				doc := decodeObject(t, authBase)
				firstFunctionEntry(t, doc)["specVersion"] = "beebox.capability/v2"
				return doc
			},
		},
		{
			name: "unknown infrastructure field",
			doc: func(t *testing.T) map[string]any {
				doc := decodeObject(t, authBase)
				doc["databaseUrl"] = "postgres://runtime-config-is-not-manifest-data"
				return doc
			},
		},
		{
			name: "request payload values",
			doc: func(t *testing.T) map[string]any {
				doc := decodeObject(t, authBase)
				firstFunctionEntry(t, doc)["input"] = map[string]any{
					"email":    "alice@example.com",
					"password": "request-data-does-not-belong-here",
				}
				return doc
			},
		},
		{
			name: "exact duplicate function entry",
			doc: func(t *testing.T) map[string]any {
				doc := decodeObject(t, authBase)
				entry := firstFunctionEntry(t, doc)
				doc["functions"] = []any{entry, deepCopyObject(t, entry)}
				return doc
			},
		},
		{
			name: "duplicate logical function name",
			doc: func(t *testing.T) map[string]any {
				auth := decodeObject(t, authBase)
				crud := decodeObject(t, crudBase)
				authEntry := firstFunctionEntry(t, auth)
				crudEntry := firstFunctionEntry(t, crud)
				functionDefinition(t, crudEntry)["name"] = "signup"
				return map[string]any{
					"manifestVersion": "beebox.manifest/v1",
					"functions":       []any{authEntry, crudEntry},
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := validateKnownManifest(marshalJSON(t, tt.doc(t)), manifestSchema, functionSchema); err == nil {
				t.Fatal("expected invalid Manifest to be rejected")
			}
		})
	}
}

func compileManifestSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()

	compiler := jsonschema.NewCompiler()
	capabilitySchemaDoc := readJSONValue(t, "../../capability/v1/capability.schema.json")
	if err := compiler.AddResource("urn:beebox:spec:capability:v1", capabilitySchemaDoc); err != nil {
		t.Fatalf("add Capability Spec schema resource: %v", err)
	}

	schema, err := compiler.Compile("manifest.schema.json")
	if err != nil {
		t.Fatalf("compile Manifest v1 schema: %v", err)
	}
	return schema
}

func compileFunctionSchemaV1(t *testing.T) *jsonschema.Schema {
	t.Helper()

	compiler := jsonschema.NewCompiler()
	schema, err := compiler.Compile("../../function/v1/function.schema.json")
	if err != nil {
		t.Fatalf("compile Function Spec v1 schema: %v", err)
	}
	return schema
}

func validateKnownManifest(data []byte, manifestSchema, functionSchemaV1 *jsonschema.Schema) error {
	instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("decode Manifest JSON: %w", err)
	}
	if err := manifestSchema.Validate(instance); err != nil {
		return fmt.Errorf("validate Manifest/Capability structure: %w", err)
	}

	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("decode Manifest object: %w", err)
	}

	functions, ok := doc["functions"].([]any)
	if !ok {
		return fmt.Errorf("Manifest functions has invalid structure")
	}

	names := make(map[string]struct{}, len(functions))
	for i, value := range functions {
		entry, ok := value.(map[string]any)
		if !ok {
			return fmt.Errorf("functions[%d] has invalid structure", i)
		}
		definition, ok := entry["functionDefinition"].(map[string]any)
		if !ok {
			return fmt.Errorf("functions[%d].functionDefinition has invalid structure", i)
		}

		specVersion, ok := definition["specVersion"].(string)
		if !ok {
			return fmt.Errorf("functions[%d].functionDefinition.specVersion is invalid", i)
		}
		if specVersion != "beebox.function/v1" {
			return fmt.Errorf("functions[%d] uses unsupported Function Spec version %q", i, specVersion)
		}

		definitionData, err := json.Marshal(definition)
		if err != nil {
			return fmt.Errorf("encode functions[%d].functionDefinition: %w", i, err)
		}
		definitionInstance, err := jsonschema.UnmarshalJSON(bytes.NewReader(definitionData))
		if err != nil {
			return fmt.Errorf("decode functions[%d].functionDefinition: %w", i, err)
		}
		if err := functionSchemaV1.Validate(definitionInstance); err != nil {
			return fmt.Errorf("functions[%d] violates Function Spec v1: %w", i, err)
		}

		name, ok := definition["name"].(string)
		if !ok {
			return fmt.Errorf("functions[%d].functionDefinition.name is invalid", i)
		}
		if _, exists := names[name]; exists {
			return fmt.Errorf("duplicate logical function name %q", name)
		}
		names[name] = struct{}{}
	}

	return nil
}

func assertEquivalentFunctionSemantics(t *testing.T, got, want map[string]any) {
	t.Helper()

	for _, key := range []string{"specVersion", "kind", "verification"} {
		if !reflect.DeepEqual(got[key], want[key]) {
			t.Fatalf("Function semantic %q differs: got %#v want %#v", key, got[key], want[key])
		}
	}

	gotFields := normalizedFieldsByName(t, got)
	wantFields := normalizedFieldsByName(t, want)
	if !reflect.DeepEqual(gotFields, wantFields) {
		t.Fatalf("Function field semantics differ: got %#v want %#v", gotFields, wantFields)
	}
}

func assertEquivalentCapabilitySet(t *testing.T, got, want map[string]any) {
	t.Helper()

	gotSet := capabilitySet(t, got)
	wantSet := capabilitySet(t, want)
	if !reflect.DeepEqual(gotSet, wantSet) {
		t.Fatalf("Capability requirement set differs: got %#v want %#v", gotSet, wantSet)
	}
}

func firstFunctionEntry(t *testing.T, doc map[string]any) map[string]any {
	t.Helper()

	functions, ok := doc["functions"].([]any)
	if !ok || len(functions) != 1 {
		t.Fatal("reference Manifest must contain exactly one function entry")
	}
	entry, ok := functions[0].(map[string]any)
	if !ok {
		t.Fatal("reference Manifest function entry has invalid structure")
	}
	return entry
}

func functionDefinition(t *testing.T, entry map[string]any) map[string]any {
	t.Helper()

	definition, ok := entry["functionDefinition"].(map[string]any)
	if !ok {
		t.Fatal("Manifest function entry has invalid functionDefinition structure")
	}
	return definition
}

func requiredCapabilities(t *testing.T, entry map[string]any) []any {
	t.Helper()

	requires, ok := entry["requires"].([]any)
	if !ok {
		t.Fatal("Manifest function entry has invalid requires structure")
	}
	return requires
}

func capabilitySet(t *testing.T, entry map[string]any) map[string]struct{} {
	t.Helper()

	set := make(map[string]struct{})
	for _, value := range requiredCapabilities(t, entry) {
		id, ok := value.(string)
		if !ok {
			t.Fatal("capability requirement contains non-string identity")
		}
		set[id] = struct{}{}
	}
	return set
}

func fieldsByName(t *testing.T, definition map[string]any) map[string]any {
	t.Helper()

	fields, ok := definition["fields"].([]any)
	if !ok {
		t.Fatal("Function Definition has invalid fields structure")
	}

	result := make(map[string]any, len(fields))
	for _, value := range fields {
		field, ok := value.(map[string]any)
		if !ok {
			t.Fatal("Function Definition contains invalid field structure")
		}
		name, ok := field["name"].(string)
		if !ok {
			t.Fatal("Function Definition field has invalid name")
		}
		if _, exists := result[name]; exists {
			t.Fatalf("Function Definition contains duplicate field name %q", name)
		}
		result[name] = field
	}
	return result
}

func normalizedFieldsByName(t *testing.T, definition map[string]any) map[string]any {
	t.Helper()

	fields := fieldsByName(t, definition)
	normalized := make(map[string]any, len(fields))
	for name, value := range fields {
		field, ok := value.(map[string]any)
		if !ok {
			t.Fatal("Function Definition contains invalid field structure")
		}

		fieldCopy := deepCopyObject(t, field)
		enumDefinition, ok := fieldCopy["enum"].(map[string]any)
		if ok {
			values := enumValues(t, fieldCopy)
			valueSet := make(map[string]struct{}, len(values))
			for _, value := range values {
				text, ok := value.(string)
				if !ok {
					t.Fatal("Function Definition contains non-string enum value")
				}
				if _, duplicate := valueSet[text]; duplicate {
					t.Fatalf("Function Definition contains duplicate enum value %q", text)
				}
				valueSet[text] = struct{}{}
			}
			enumDefinition["values"] = valueSet
		}
		normalized[name] = fieldCopy
	}
	return normalized
}

func enumValues(t *testing.T, field map[string]any) []any {
	t.Helper()

	enumDefinition, ok := field["enum"].(map[string]any)
	if !ok {
		t.Fatal("Function field has invalid enum structure")
	}
	values, ok := enumDefinition["values"].([]any)
	if !ok {
		t.Fatal("Function field has invalid enum values structure")
	}
	return values
}

func fieldByName(t *testing.T, definition map[string]any, name string) map[string]any {
	t.Helper()

	field, ok := fieldsByName(t, definition)[name].(map[string]any)
	if !ok {
		t.Fatalf("Function Definition does not contain field %q", name)
	}
	return field
}

func readJSONValue(t *testing.T, path string) any {
	t.Helper()

	value, err := jsonschema.UnmarshalJSON(bytes.NewReader(readFile(t, path)))
	if err != nil {
		t.Fatalf("decode JSON value %s: %v", path, err)
	}
	return value
}

func decodeObject(t *testing.T, data []byte) map[string]any {
	t.Helper()

	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("decode JSON object: %v", err)
	}
	return doc
}

func deepCopyObject(t *testing.T, doc map[string]any) map[string]any {
	t.Helper()
	return decodeObject(t, marshalJSON(t, doc))
}

func marshalJSON(t *testing.T, value any) []byte {
	t.Helper()

	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("encode JSON: %v", err)
	}
	return data
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

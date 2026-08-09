package capabilityv1_test

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"sort"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

func TestCapabilitySpecExamples(t *testing.T) {
	schema := compileSchema(t)

	for _, path := range []string{
		"examples/identity-store.json",
		"examples/auth-signup-requirements.json",
		"examples/auth-signup-without-verification-requirements.json",
		"examples/crud-entity-requirements.json",
	} {
		t.Run(path, func(t *testing.T) {
			instance := readInstance(t, path)
			if err := schema.Validate(instance); err != nil {
				t.Fatalf("canonical Capability Spec example must validate: %v", err)
			}
		})
	}
}

func TestCoreCapabilityDefinitions(t *testing.T) {
	schema := compileSchema(t)

	for _, id := range []string{
		"beebox.store.identity",
		"beebox.store.credential",
		"beebox.store.verification",
		"beebox.store.entity",
		"beebox.email.sender",
		"beebox.transaction",
	} {
		t.Run(id, func(t *testing.T) {
			doc := map[string]any{
				"specVersion": "beebox.capability/v1",
				"id":          id,
			}
			if err := schema.Validate(marshalInstance(t, doc)); err != nil {
				t.Fatalf("core capability definition %q must validate: %v", id, err)
			}
		})
	}
}

func TestEmbeddedFunctionDefinitionsValidateAgainstFunctionSpecV1(t *testing.T) {
	functionSchema := compileFunctionSchema(t)

	for _, path := range []string{
		"examples/auth-signup-requirements.json",
		"examples/auth-signup-without-verification-requirements.json",
		"examples/crud-entity-requirements.json",
	} {
		t.Run(path, func(t *testing.T) {
			doc := decodeObject(t, readFile(t, path))
			definition := functionDefinition(t, doc)
			if err := functionSchema.Validate(marshalInstance(t, definition)); err != nil {
				t.Fatalf("embedded Function Definition must validate against Function Spec v1: %v", err)
			}
		})
	}
}

func TestAuthSignupRequirementsTrackConcreteFunctionSemantics(t *testing.T) {
	withVerification := decodeObject(t, readFile(t, "examples/auth-signup-requirements.json"))
	withoutVerification := decodeObject(t, readFile(t, "examples/auth-signup-without-verification-requirements.json"))

	withDefinition := functionDefinition(t, withVerification)
	withoutDefinition := functionDefinition(t, withoutVerification)

	if withDefinition["specVersion"] != withoutDefinition["specVersion"] {
		t.Fatal("reference signup definitions must use the same Function Spec version")
	}
	if withDefinition["kind"] != withoutDefinition["kind"] {
		t.Fatal("reference signup definitions must use the same function kind")
	}
	if _, ok := withDefinition["verification"]; !ok {
		t.Fatal("verified signup reference must contain verification semantics")
	}
	if _, ok := withoutDefinition["verification"]; ok {
		t.Fatal("signup reference without verification must omit verification semantics")
	}

	withRequires := capabilitySet(t, withVerification)
	withoutRequires := capabilitySet(t, withoutVerification)

	for _, id := range []string{"beebox.store.identity", "beebox.store.credential", "beebox.transaction"} {
		if _, ok := withRequires[id]; !ok {
			t.Fatalf("verified signup must require %q", id)
		}
		if _, ok := withoutRequires[id]; !ok {
			t.Fatalf("signup without verification must require %q", id)
		}
	}
	for _, id := range []string{"beebox.store.verification", "beebox.email.sender"} {
		if _, ok := withRequires[id]; !ok {
			t.Fatalf("email-OTP signup must require %q", id)
		}
		if _, ok := withoutRequires[id]; ok {
			t.Fatalf("signup without verification must not require %q solely because of function kind", id)
		}
	}

	canonicalSignup := decodeObject(t, readFile(t, "../../function/v1/examples/auth-signup.json"))
	if !reflect.DeepEqual(
		normalizeFunctionDefinition(t, withDefinition),
		normalizeFunctionDefinition(t, canonicalSignup),
	) {
		t.Fatal("verified signup requirements must be associated with the checked-in canonical auth.signup Function Definition")
	}
}

func TestCapabilitySchemaRejectsInvalidContracts(t *testing.T) {
	schema := compileSchema(t)
	authBase := readFile(t, "examples/auth-signup-requirements.json")

	tests := []struct {
		name string
		doc  func(*testing.T) map[string]any
	}{
		{
			name: "missing capability spec version",
			doc: func(t *testing.T) map[string]any {
				doc := decodeObject(t, authBase)
				delete(doc, "specVersion")
				return doc
			},
		},
		{
			name: "invalid capability identity",
			doc: func(_ *testing.T) map[string]any {
				return map[string]any{
					"specVersion": "beebox.capability/v1",
					"id":          "postgres.identity",
				}
			},
		},
		{
			name: "missing function definition association",
			doc: func(t *testing.T) map[string]any {
				doc := decodeObject(t, authBase)
				delete(doc, "functionDefinition")
				return doc
			},
		},
		{
			name: "missing function spec version",
			doc: func(t *testing.T) map[string]any {
				doc := decodeObject(t, authBase)
				delete(functionDefinition(t, doc), "specVersion")
				return doc
			},
		},
		{
			name: "invalid function spec version",
			doc: func(t *testing.T) map[string]any {
				doc := decodeObject(t, authBase)
				functionDefinition(t, doc)["specVersion"] = "beebox.function-v1"
				return doc
			},
		},
		{
			name: "invalid function kind",
			doc: func(t *testing.T) map[string]any {
				doc := decodeObject(t, authBase)
				functionDefinition(t, doc)["kind"] = "auth.signup"
				return doc
			},
		},
		{
			name: "legacy standalone function kind",
			doc: func(t *testing.T) map[string]any {
				doc := decodeObject(t, authBase)
				delete(doc, "functionDefinition")
				doc["functionKind"] = "beebox.auth.signup"
				return doc
			},
		},
		{
			name: "invalid required capability",
			doc: func(t *testing.T) map[string]any {
				doc := decodeObject(t, authBase)
				requires := requiredCapabilities(t, doc)
				requires[0] = "beebox.database.query"
				return doc
			},
		},
		{
			name: "duplicate required capability",
			doc: func(t *testing.T) map[string]any {
				doc := decodeObject(t, authBase)
				requires := requiredCapabilities(t, doc)
				doc["requires"] = append(requires, requires[0])
				return doc
			},
		},
		{
			name: "empty requirement set",
			doc: func(t *testing.T) map[string]any {
				doc := decodeObject(t, authBase)
				doc["requires"] = []any{}
				return doc
			},
		},
		{
			name: "unknown top level property",
			doc: func(t *testing.T) map[string]any {
				doc := decodeObject(t, authBase)
				doc["provider"] = "postgres"
				return doc
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := schema.Validate(marshalInstance(t, tt.doc(t))); err == nil {
				t.Fatal("expected invalid Capability Spec document to be rejected")
			}
		})
	}
}

func compileSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()

	compiler := jsonschema.NewCompiler()
	schema, err := compiler.Compile("capability.schema.json")
	if err != nil {
		t.Fatalf("compile Capability Spec schema: %v", err)
	}
	return schema
}

func compileFunctionSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()

	compiler := jsonschema.NewCompiler()
	schema, err := compiler.Compile("../../function/v1/function.schema.json")
	if err != nil {
		t.Fatalf("compile Function Spec schema: %v", err)
	}
	return schema
}

func readInstance(t *testing.T, path string) any {
	t.Helper()

	data := readFile(t, path)
	instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("decode JSON instance %s: %v", path, err)
	}
	return instance
}

func marshalInstance(t *testing.T, doc map[string]any) any {
	t.Helper()

	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("encode JSON instance: %v", err)
	}
	instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("decode JSON instance: %v", err)
	}
	return instance
}

func decodeObject(t *testing.T, data []byte) map[string]any {
	t.Helper()

	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("decode canonical example: %v", err)
	}
	return doc
}

func functionDefinition(t *testing.T, doc map[string]any) map[string]any {
	t.Helper()

	definition, ok := doc["functionDefinition"].(map[string]any)
	if !ok {
		t.Fatal("canonical requirements example has invalid functionDefinition structure")
	}
	return definition
}

func requiredCapabilities(t *testing.T, doc map[string]any) []any {
	t.Helper()

	requires, ok := doc["requires"].([]any)
	if !ok {
		t.Fatal("canonical requirements example has invalid requires structure")
	}
	return requires
}

func capabilitySet(t *testing.T, doc map[string]any) map[string]struct{} {
	t.Helper()

	set := make(map[string]struct{})
	for _, value := range requiredCapabilities(t, doc) {
		id, ok := value.(string)
		if !ok {
			t.Fatal("canonical requirements example contains non-string capability identity")
		}
		set[id] = struct{}{}
	}
	return set
}

func normalizeFunctionDefinition(t *testing.T, doc map[string]any) map[string]any {
	t.Helper()

	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("copy Function Definition: %v", err)
	}
	copy := decodeObject(t, data)

	fields, ok := copy["fields"].([]any)
	if !ok {
		t.Fatal("Function Definition has invalid fields structure")
	}
	sort.Slice(fields, func(i, j int) bool {
		return fieldName(t, fields[i]) < fieldName(t, fields[j])
	})

	for _, value := range fields {
		field, ok := value.(map[string]any)
		if !ok {
			t.Fatal("Function Definition contains invalid field structure")
		}
		enum, ok := field["enum"].(map[string]any)
		if !ok {
			continue
		}
		values, ok := enum["values"].([]any)
		if !ok {
			t.Fatal("Function Definition contains invalid enum values structure")
		}
		sort.Slice(values, func(i, j int) bool {
			left, leftOK := values[i].(string)
			right, rightOK := values[j].(string)
			if !leftOK || !rightOK {
				t.Fatal("Function Definition contains non-string enum value")
			}
			return left < right
		})
	}

	return copy
}

func fieldName(t *testing.T, value any) string {
	t.Helper()

	field, ok := value.(map[string]any)
	if !ok {
		t.Fatal("Function Definition contains invalid field structure")
	}
	name, ok := field["name"].(string)
	if !ok {
		t.Fatal("Function Definition field has invalid name structure")
	}
	return name
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

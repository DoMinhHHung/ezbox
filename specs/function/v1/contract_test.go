package functionv1_test

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

func TestCanonicalSignupDefinition(t *testing.T) {
	schema := compileSchema(t)
	instance := readInstance(t, "examples/auth-signup.json")

	if err := schema.Validate(instance); err != nil {
		t.Fatalf("canonical auth.signup definition must validate: %v", err)
	}
}

func TestFunctionDefinitionSchemaRejectsInvalidContracts(t *testing.T) {
	schema := compileSchema(t)
	base := readFile(t, "examples/auth-signup.json")

	tests := []struct {
		name   string
		mutate func(*testing.T, map[string]any)
	}{
		{
			name: "missing kind",
			mutate: func(_ *testing.T, doc map[string]any) {
				delete(doc, "kind")
			},
		},
		{
			name: "invalid semantic field type",
			mutate: func(t *testing.T, doc map[string]any) {
				fieldAt(t, doc, 1)["type"] = "uuid"
			},
		},
		{
			name: "duplicate enum values",
			mutate: func(t *testing.T, doc map[string]any) {
				enum := object(t, fieldAt(t, doc, 4)["enum"])
				enum["values"] = []any{"pending_verification", "active", "active"}
			},
		},
		{
			name: "unknown top level property",
			mutate: func(_ *testing.T, doc map[string]any) {
				doc["resources"] = map[string]any{}
			},
		},
		{
			name: "password not sensitive",
			mutate: func(t *testing.T, doc map[string]any) {
				fieldAt(t, doc, 3)["sensitive"] = false
			},
		},
		{
			name: "unsupported password hash algorithm",
			mutate: func(t *testing.T, doc map[string]any) {
				security := object(t, fieldAt(t, doc, 3)["security"])
				hash := object(t, security["hash"])
				hash["algorithm"] = "bcrypt"
			},
		},
		{
			name: "generated field required from caller",
			mutate: func(t *testing.T, doc map[string]any) {
				fieldAt(t, doc, 0)["required"] = true
			},
		},
		{
			name: "generated UUIDv7 id not unique",
			mutate: func(t *testing.T, doc map[string]any) {
				fieldAt(t, doc, 0)["unique"] = false
			},
		},
		{
			name: "email not sensitive",
			mutate: func(t *testing.T, doc map[string]any) {
				fieldAt(t, doc, 1)["sensitive"] = false
			},
		},
		{
			name: "non-positive OTP TTL",
			mutate: func(t *testing.T, doc map[string]any) {
				verification := object(t, doc["verification"])
				verification["ttlSeconds"] = 0
			},
		},
		{
			name: "required field with default",
			mutate: func(t *testing.T, doc map[string]any) {
				fieldAt(t, doc, 4)["required"] = true
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var doc map[string]any
			if err := json.Unmarshal(base, &doc); err != nil {
				t.Fatalf("decode canonical example: %v", err)
			}

			tt.mutate(t, doc)
			instance := marshalInstance(t, doc)

			if err := schema.Validate(instance); err == nil {
				t.Fatal("expected invalid Function Definition to be rejected")
			}
		})
	}
}

func compileSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()

	compiler := jsonschema.NewCompiler()
	schema, err := compiler.Compile("function.schema.json")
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
		t.Fatalf("encode mutated JSON instance: %v", err)
	}

	instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("decode mutated JSON instance: %v", err)
	}
	return instance
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

func fieldAt(t *testing.T, doc map[string]any, index int) map[string]any {
	t.Helper()

	fields, ok := doc["fields"].([]any)
	if !ok || index < 0 || index >= len(fields) {
		t.Fatalf("canonical example has invalid fields structure")
	}
	return object(t, fields[index])
}

func object(t *testing.T, value any) map[string]any {
	t.Helper()

	obj, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("canonical example contains unexpected JSON structure")
	}
	return obj
}

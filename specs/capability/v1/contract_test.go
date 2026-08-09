package capabilityv1_test

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

func TestCapabilitySpecExamples(t *testing.T) {
	schema := compileSchema(t)

	for _, path := range []string{
		"examples/identity-store.json",
		"examples/auth-signup-requirements.json",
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

func TestCapabilitySchemaRejectsInvalidContracts(t *testing.T) {
	schema := compileSchema(t)
	authBase := readFile(t, "examples/auth-signup-requirements.json")

	tests := []struct {
		name string
		doc  func(*testing.T) map[string]any
	}{
		{
			name: "missing spec version",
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
		{
			name: "invalid function kind",
			doc: func(t *testing.T) map[string]any {
				doc := decodeObject(t, authBase)
				doc["functionKind"] = "auth.signup"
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

func requiredCapabilities(t *testing.T, doc map[string]any) []any {
	t.Helper()

	requires, ok := doc["requires"].([]any)
	if !ok {
		t.Fatal("canonical requirements example has invalid requires structure")
	}
	return requires
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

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

func TestSupportedIDGenerationStrategies(t *testing.T) {
	schema := compileSchema(t)
	base := readFile(t, "examples/auth-signup.json")

	for _, strategy := range []string{"uuidv7", "uuidv4", "ulid"} {
		t.Run(strategy, func(t *testing.T) {
			doc := decodeObject(t, base)
			generated := object(t, fieldByName(t, doc, "id")["generated"])
			generated["strategy"] = strategy

			if err := schema.Validate(marshalInstance(t, doc)); err != nil {
				t.Fatalf("supported ID generation strategy %q must validate: %v", strategy, err)
			}
		})
	}
}

func TestGeneratedIDInvariantsApplyToEveryStrategy(t *testing.T) {
	schema := compileSchema(t)
	base := readFile(t, "examples/auth-signup.json")

	for _, strategy := range []string{"uuidv7", "uuidv4", "ulid"} {
		t.Run(strategy+" required", func(t *testing.T) {
			doc := decodeObject(t, base)
			id := fieldByName(t, doc, "id")
			object(t, id["generated"])["strategy"] = strategy
			id["required"] = true

			if err := schema.Validate(marshalInstance(t, doc)); err == nil {
				t.Fatal("generated ID must remain non-caller-controlled for every supported strategy")
			}
		})

		t.Run(strategy+" default", func(t *testing.T) {
			doc := decodeObject(t, base)
			id := fieldByName(t, doc, "id")
			object(t, id["generated"])["strategy"] = strategy
			id["default"] = "caller-value"

			if err := schema.Validate(marshalInstance(t, doc)); err == nil {
				t.Fatal("generated ID must not accept a caller-provided default")
			}
		})
	}
}

func TestSupportedPasswordHashAlgorithms(t *testing.T) {
	schema := compileSchema(t)
	base := readFile(t, "examples/auth-signup.json")

	for _, algorithm := range []string{"argon2id", "bcrypt", "scrypt"} {
		t.Run(algorithm, func(t *testing.T) {
			doc := decodeObject(t, base)
			passwordHash(t, doc)["algorithm"] = algorithm

			if err := schema.Validate(marshalInstance(t, doc)); err != nil {
				t.Fatalf("supported password hash algorithm %q must validate: %v", algorithm, err)
			}
		})
	}
}

func TestPasswordInvariantsApplyToEveryHashStrategy(t *testing.T) {
	schema := compileSchema(t)
	base := readFile(t, "examples/auth-signup.json")

	for _, algorithm := range []string{"argon2id", "bcrypt", "scrypt"} {
		t.Run(algorithm+" sensitive", func(t *testing.T) {
			doc := decodeObject(t, base)
			password := fieldByName(t, doc, "password")
			passwordHash(t, doc)["algorithm"] = algorithm
			password["sensitive"] = false

			if err := schema.Validate(marshalInstance(t, doc)); err == nil {
				t.Fatal("password must remain sensitive regardless of hash strategy")
			}
		})

		t.Run(algorithm+" default", func(t *testing.T) {
			doc := decodeObject(t, base)
			password := fieldByName(t, doc, "password")
			passwordHash(t, doc)["algorithm"] = algorithm
			password["default"] = "not-allowed"

			if err := schema.Validate(marshalInstance(t, doc)); err == nil {
				t.Fatal("password must not accept a default regardless of hash strategy")
			}
		})
	}
}

func TestRejectsUnsupportedPasswordHashAlgorithms(t *testing.T) {
	schema := compileSchema(t)
	base := readFile(t, "examples/auth-signup.json")

	for _, algorithm := range []string{"md5", "plaintext", "unknown"} {
		t.Run(algorithm, func(t *testing.T) {
			doc := decodeObject(t, base)
			passwordHash(t, doc)["algorithm"] = algorithm

			if err := schema.Validate(marshalInstance(t, doc)); err == nil {
				t.Fatalf("unsupported password hash algorithm %q must be rejected", algorithm)
			}
		})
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
				fieldByName(t, doc, "email")["type"] = "uuid"
			},
		},
		{
			name: "duplicate enum values",
			mutate: func(t *testing.T, doc map[string]any) {
				enum := object(t, fieldByName(t, doc, "status")["enum"])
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
			name: "unsupported ID generation strategy",
			mutate: func(t *testing.T, doc map[string]any) {
				generated := object(t, fieldByName(t, doc, "id")["generated"])
				generated["strategy"] = "random-custom-id-generator"
			},
		},
		{
			name: "generation strategy omitted",
			mutate: func(t *testing.T, doc map[string]any) {
				generated := object(t, fieldByName(t, doc, "id")["generated"])
				delete(generated, "strategy")
			},
		},
		{
			name: "unknown generation strategy field",
			mutate: func(t *testing.T, doc map[string]any) {
				generated := object(t, fieldByName(t, doc, "id")["generated"])
				generated["provider"] = "database"
			},
		},
		{
			name: "password not sensitive",
			mutate: func(t *testing.T, doc map[string]any) {
				fieldByName(t, doc, "password")["sensitive"] = false
			},
		},
		{
			name: "password hash algorithm omitted",
			mutate: func(t *testing.T, doc map[string]any) {
				delete(passwordHash(t, doc), "algorithm")
			},
		},
		{
			name: "unknown password hash field",
			mutate: func(t *testing.T, doc map[string]any) {
				passwordHash(t, doc)["params"] = map[string]any{"cost": 12}
			},
		},
		{
			name: "generated field required from caller",
			mutate: func(t *testing.T, doc map[string]any) {
				fieldByName(t, doc, "id")["required"] = true
			},
		},
		{
			name: "generated id not unique",
			mutate: func(t *testing.T, doc map[string]any) {
				fieldByName(t, doc, "id")["unique"] = false
			},
		},
		{
			name: "generated id with default",
			mutate: func(t *testing.T, doc map[string]any) {
				fieldByName(t, doc, "id")["default"] = "caller-value"
			},
		},
		{
			name: "email not sensitive",
			mutate: func(t *testing.T, doc map[string]any) {
				fieldByName(t, doc, "email")["sensitive"] = false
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
				fieldByName(t, doc, "status")["required"] = true
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc := decodeObject(t, base)
			tt.mutate(t, doc)

			if err := schema.Validate(marshalInstance(t, doc)); err == nil {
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

func decodeObject(t *testing.T, data []byte) map[string]any {
	t.Helper()

	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("decode canonical example: %v", err)
	}
	return doc
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

func fieldByName(t *testing.T, doc map[string]any, name string) map[string]any {
	t.Helper()

	fields, ok := doc["fields"].([]any)
	if !ok {
		t.Fatal("canonical example has invalid fields structure")
	}

	var match map[string]any
	for _, value := range fields {
		field := object(t, value)
		fieldName, ok := field["name"].(string)
		if !ok {
			t.Fatal("canonical example field has invalid name structure")
		}
		if fieldName != name {
			continue
		}
		if match != nil {
			t.Fatalf("canonical example contains duplicate field name %q", name)
		}
		match = field
	}

	if match == nil {
		t.Fatalf("canonical example does not contain field %q", name)
	}
	return match
}

func passwordHash(t *testing.T, doc map[string]any) map[string]any {
	t.Helper()

	security := object(t, fieldByName(t, doc, "password")["security"])
	return object(t, security["hash"])
}

func object(t *testing.T, value any) map[string]any {
	t.Helper()

	obj, ok := value.(map[string]any)
	if !ok {
		t.Fatal("canonical example contains unexpected JSON structure")
	}
	return obj
}

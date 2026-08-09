package manifest

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadCanonicalManifestExamples(t *testing.T) {
	validator := newTestValidator(t)

	for _, name := range []string{"auth-signup-manifest.json", "crud-entity-manifest.json"} {
		t.Run(name, func(t *testing.T) {
			manifest, err := Load(protocolFixture(name), validator)
			if err != nil {
				t.Fatalf("load canonical Manifest: %v", err)
			}
			if len(manifest.Functions) != 1 {
				t.Fatalf("planned input functions = %d, want 1", len(manifest.Functions))
			}
		})
	}
}

func TestParsePreservesExplicitDeveloperStrategies(t *testing.T) {
	validator := newTestValidator(t)
	doc := readObject(t, protocolFixture("auth-signup-manifest.json"))
	definition := rawFunctionDefinition(t, rawFirstEntry(t, doc))
	object(t, rawFieldByName(t, definition, "id")["generated"])["strategy"] = "uuidv4"
	password := rawFieldByName(t, definition, "password")
	object(t, object(t, password["security"])["hash"])["algorithm"] = "bcrypt"

	parsed, err := validator.ParseAndValidate(marshal(t, doc))
	if err != nil {
		t.Fatalf("parse Manifest with supported alternate strategies: %v", err)
	}
	id := typedFieldByName(t, parsed.Functions[0].FunctionDefinition.Fields, "id")
	if id.Generated.Strategy != "uuidv4" {
		t.Fatalf("ID strategy = %q, want uuidv4", id.Generated.Strategy)
	}
	passwordField := typedFieldByName(t, parsed.Functions[0].FunctionDefinition.Fields, "password")
	if passwordField.Security == nil || passwordField.Security.Hash.Algorithm != "bcrypt" {
		t.Fatalf("password hash strategy was not preserved")
	}
}

func TestLoadRejectsFileBoundaryFailures(t *testing.T) {
	validator := newTestValidator(t)

	t.Run("missing file", func(t *testing.T) {
		_, err := Load(filepath.Join(t.TempDir(), "missing.json"), validator)
		if err == nil || !strings.Contains(err.Error(), "open Manifest") {
			t.Fatalf("missing Manifest error = %v", err)
		}
	})

	t.Run("malformed JSON", func(t *testing.T) {
		path := writeTempManifest(t, []byte(`{"manifestVersion":`))
		_, err := Load(path, validator)
		if err == nil || !strings.Contains(err.Error(), "decode Manifest JSON") {
			t.Fatalf("malformed Manifest error = %v", err)
		}
	})

	t.Run("oversized artifact", func(t *testing.T) {
		path := writeTempManifest(t, bytes.Repeat([]byte(" "), int(MaxManifestBytes)+1))
		_, err := Load(path, validator)
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("oversized Manifest error = %v", err)
		}
	})
}

func TestParseRejectsUnsupportedVersions(t *testing.T) {
	validator := newTestValidator(t)

	tests := []struct {
		name     string
		mutate   func(map[string]any)
		wantPath string
	}{
		{
			name: "Manifest version",
			mutate: func(doc map[string]any) {
				doc["manifestVersion"] = "beebox.manifest/v99"
			},
			wantPath: "manifestVersion",
		},
		{
			name: "Capability version",
			mutate: func(doc map[string]any) {
				rawFirstEntry(t, doc)["specVersion"] = "beebox.capability/v99"
			},
			wantPath: "functions[0].specVersion",
		},
		{
			name: "Function version",
			mutate: func(doc map[string]any) {
				rawFunctionDefinition(t, rawFirstEntry(t, doc))["specVersion"] = "beebox.function/v99"
			},
			wantPath: "functions[0].functionDefinition.specVersion",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			doc := readObject(t, protocolFixture("auth-signup-manifest.json"))
			test.mutate(doc)
			_, err := validator.ParseAndValidate(marshal(t, doc))
			if err == nil || !strings.Contains(err.Error(), test.wantPath) || !strings.Contains(err.Error(), "unsupported version") {
				t.Fatalf("unsupported-version error = %v", err)
			}
		})
	}
}

func TestParseRejectsSemanticContradictions(t *testing.T) {
	validator := newTestValidator(t)

	tests := []struct {
		name string
		doc  func(*testing.T) map[string]any
		want string
	}{
		{
			name: "duplicate logical function name",
			doc: func(t *testing.T) map[string]any {
				auth := readObject(t, protocolFixture("auth-signup-manifest.json"))
				crud := readObject(t, protocolFixture("crud-entity-manifest.json"))
				crudEntry := deepCopyObject(t, rawFirstEntry(t, crud))
				rawFunctionDefinition(t, crudEntry)["name"] = "signup"
				auth["functions"] = append(rawFunctions(t, auth), crudEntry)
				return auth
			},
			want: "duplicate logical function name",
		},
		{
			name: "duplicate field name",
			doc: func(t *testing.T) map[string]any {
				doc := readObject(t, protocolFixture("auth-signup-manifest.json"))
				definition := rawFunctionDefinition(t, rawFirstEntry(t, doc))
				duplicate := deepCopyObject(t, rawFieldByName(t, definition, "email"))
				duplicate["required"] = false
				duplicate["unique"] = false
				definition["fields"] = append(rawFields(t, definition), duplicate)
				return doc
			},
			want: "duplicate field name",
		},
		{
			name: "enum default outside values",
			doc: func(t *testing.T) map[string]any {
				doc := readObject(t, protocolFixture("auth-signup-manifest.json"))
				definition := rawFunctionDefinition(t, rawFirstEntry(t, doc))
				rawFieldByName(t, definition, "status")["default"] = "archived"
				return doc
			},
			want: "is not a member of enum.values",
		},
		{
			name: "min length exceeds max length",
			doc: func(t *testing.T) map[string]any {
				doc := readObject(t, protocolFixture("auth-signup-manifest.json"))
				definition := rawFunctionDefinition(t, rawFirstEntry(t, doc))
				rawFieldByName(t, definition, "email")["validation"] = map[string]any{"minLength": 20, "maxLength": 10}
				return doc
			},
			want: "validation.minLength",
		},
		{
			name: "invalid verification target",
			doc: func(t *testing.T) map[string]any {
				doc := readObject(t, protocolFixture("auth-signup-manifest.json"))
				definition := rawFunctionDefinition(t, rawFirstEntry(t, doc))
				object(t, definition["verification"])["field"] = "phoneNumber"
				return doc
			},
			want: "must reference an email field",
		},
		{
			name: "unsupported function kind",
			doc: func(t *testing.T) map[string]any {
				doc := readObject(t, protocolFixture("auth-signup-manifest.json"))
				rawFunctionDefinition(t, rawFirstEntry(t, doc))["kind"] = "beebox.auth.signin"
				return doc
			},
			want: "unsupported function kind",
		},
		{
			name: "capability requirement mismatch",
			doc: func(t *testing.T) map[string]any {
				doc := readObject(t, protocolFixture("auth-signup-manifest.json"))
				entry := rawFirstEntry(t, doc)
				requires := rawRequires(t, entry)
				filtered := make([]any, 0, len(requires)-1)
				for _, value := range requires {
					if value != "beebox.email.sender" {
						filtered = append(filtered, value)
					}
				}
				entry["requires"] = filtered
				return doc
			},
			want: "capability requirements do not match",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := validator.ParseAndValidate(marshal(t, test.doc(t)))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("semantic validation error = %v, want substring %q", err, test.want)
			}
		})
	}
}

func TestParseRejectsUnsupportedStrategyThroughCanonicalSchema(t *testing.T) {
	validator := newTestValidator(t)
	doc := readObject(t, protocolFixture("auth-signup-manifest.json"))
	definition := rawFunctionDefinition(t, rawFirstEntry(t, doc))
	object(t, rawFieldByName(t, definition, "id")["generated"])["strategy"] = "random-custom-id-generator"

	_, err := validator.ParseAndValidate(marshal(t, doc))
	if err == nil || !strings.Contains(err.Error(), "violates beebox.function/v1") {
		t.Fatalf("unsupported strategy error = %v", err)
	}
}

func newTestValidator(t *testing.T) *Validator {
	t.Helper()
	validator, err := NewValidator()
	if err != nil {
		t.Fatalf("create canonical Manifest validator: %v", err)
	}
	return validator
}

func protocolFixture(name string) string {
	return filepath.Join("..", "..", "..", "..", "specs", "protocol", "v1", "examples", name)
}

func readObject(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	return doc
}

func writeTempManifest(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "beebox.manifest.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write temporary Manifest: %v", err)
	}
	return path
}

func marshal(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("encode JSON: %v", err)
	}
	return data
}

func deepCopyObject(t *testing.T, value map[string]any) map[string]any {
	t.Helper()
	var copy map[string]any
	if err := json.Unmarshal(marshal(t, value), &copy); err != nil {
		t.Fatalf("copy JSON object: %v", err)
	}
	return copy
}

func rawFunctions(t *testing.T, doc map[string]any) []any {
	t.Helper()
	values, ok := doc["functions"].([]any)
	if !ok {
		t.Fatal("Manifest has invalid functions structure")
	}
	return values
}

func rawFirstEntry(t *testing.T, doc map[string]any) map[string]any {
	t.Helper()
	values := rawFunctions(t, doc)
	if len(values) != 1 {
		t.Fatalf("reference Manifest functions = %d, want 1", len(values))
	}
	return object(t, values[0])
}

func rawFunctionDefinition(t *testing.T, entry map[string]any) map[string]any {
	t.Helper()
	return object(t, entry["functionDefinition"])
}

func rawFields(t *testing.T, definition map[string]any) []any {
	t.Helper()
	values, ok := definition["fields"].([]any)
	if !ok {
		t.Fatal("Function Definition has invalid fields structure")
	}
	return values
}

func rawFieldByName(t *testing.T, definition map[string]any, name string) map[string]any {
	t.Helper()
	for _, value := range rawFields(t, definition) {
		field := object(t, value)
		if field["name"] == name {
			return field
		}
	}
	t.Fatalf("Function Definition does not contain field %q", name)
	return nil
}

func rawRequires(t *testing.T, entry map[string]any) []any {
	t.Helper()
	values, ok := entry["requires"].([]any)
	if !ok {
		t.Fatal("Manifest entry has invalid requires structure")
	}
	return values
}

func typedFieldByName(t *testing.T, fields []Field, name string) Field {
	t.Helper()
	for _, field := range fields {
		if field.Name == name {
			return field
		}
	}
	t.Fatalf("Function Definition does not contain field %q", name)
	return Field{}
}

func object(t *testing.T, value any) map[string]any {
	t.Helper()
	result, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("unexpected JSON object structure: %#v", value)
	}
	return result
}

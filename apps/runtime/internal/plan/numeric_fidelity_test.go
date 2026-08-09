package plan

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
)

func TestBuildPreservesLargeIntegerDefaultExactly(t *testing.T) {
	const want = "9007199254740993"

	validator := newValidator(t)
	data, err := os.ReadFile(protocolFixture("crud-entity-manifest.json"))
	if err != nil {
		t.Fatalf("read canonical CRUD Manifest: %v", err)
	}

	var doc map[string]any
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&doc); err != nil {
		t.Fatalf("decode canonical CRUD Manifest: %v", err)
	}

	functions, ok := doc["functions"].([]any)
	if !ok || len(functions) != 1 {
		t.Fatalf("canonical CRUD Manifest functions = %#v", doc["functions"])
	}
	entry, ok := functions[0].(map[string]any)
	if !ok {
		t.Fatalf("canonical CRUD Manifest entry = %#v", functions[0])
	}
	definition, ok := entry["functionDefinition"].(map[string]any)
	if !ok {
		t.Fatalf("canonical CRUD Function Definition = %#v", entry["functionDefinition"])
	}
	fields, ok := definition["fields"].([]any)
	if !ok {
		t.Fatalf("canonical CRUD Function fields = %#v", definition["fields"])
	}

	definition["fields"] = append(fields, map[string]any{
		"name":      "revision",
		"type":      "integer",
		"required":  false,
		"generated": false,
		"unique":    false,
		"sensitive": false,
		"default":   json.Number(want),
	})

	encoded, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("encode large-integer Manifest: %v", err)
	}

	parsed, err := validator.ParseAndValidate(encoded)
	if err != nil {
		t.Fatalf("validate large-integer Manifest: %v", err)
	}
	parsedField := fieldByName(t, parsed.Functions[0].FunctionDefinition.Fields, "revision")
	parsedDefault, ok := parsedField.Default.(json.Number)
	if !ok {
		t.Fatalf("typed Manifest integer default type = %T, want json.Number", parsedField.Default)
	}
	if parsedDefault.String() != want {
		t.Fatalf("typed Manifest integer default = %q, want %q", parsedDefault.String(), want)
	}

	result := Build(parsed)
	plannedField := fieldByName(t, result.Functions[0].Fields, "revision")
	plannedDefault, ok := plannedField.Default.(json.Number)
	if !ok {
		t.Fatalf("planned integer default type = %T, want json.Number", plannedField.Default)
	}
	if plannedDefault.String() != want {
		t.Fatalf("planned integer default = %q, want %q", plannedDefault.String(), want)
	}
}

package plan

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/DoMinhHHung/beebox/apps/runtime/internal/manifest"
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
	parsedDefault, ok := parsedField.Default.(manifest.CanonicalInteger)
	if !ok {
		t.Fatalf("typed Manifest integer default type = %T, want manifest.CanonicalInteger", parsedField.Default)
	}
	if parsedDefault.String() != want {
		t.Fatalf("typed Manifest integer default = %q, want %q", parsedDefault.String(), want)
	}

	result := Build(parsed)
	plannedField := fieldByName(t, result.Functions[0].Fields, "revision")
	plannedDefault, ok := plannedField.Default.(manifest.CanonicalInteger)
	if !ok {
		t.Fatalf("planned integer default type = %T, want manifest.CanonicalInteger", plannedField.Default)
	}
	if plannedDefault.String() != want {
		t.Fatalf("planned integer default = %q, want %q", plannedDefault.String(), want)
	}
}

func TestBuildNormalizesEquivalentCanonicalIntegerSpellings(t *testing.T) {
	validator := newValidator(t)
	data, err := os.ReadFile(protocolFixture("auth-signup-manifest.json"))
	if err != nil {
		t.Fatalf("read canonical auth Manifest: %v", err)
	}

	alternate := strings.Replace(string(data), `"ttlSeconds": 600`, `"ttlSeconds": 600.0`, 1)
	alternate = strings.Replace(alternate, `"minLength": 12`, `"minLength": 12.0`, 1)
	if alternate == string(data) {
		t.Fatal("alternate integer spelling mutation did not change canonical JSON")
	}

	canonicalManifest, err := validator.ParseAndValidate(data)
	if err != nil {
		t.Fatalf("validate canonical integer spellings: %v", err)
	}
	alternateManifest, err := validator.ParseAndValidate([]byte(alternate))
	if err != nil {
		t.Fatalf("validate schema-equivalent integral spellings: %v", err)
	}

	canonicalPlan := Build(canonicalManifest)
	alternatePlan := Build(alternateManifest)
	if !reflect.DeepEqual(canonicalPlan, alternatePlan) {
		t.Fatalf("equivalent integer spellings produced different plans:\ncanonical: %#v\nalternate: %#v", canonicalPlan, alternatePlan)
	}

	verification := alternatePlan.Functions[0].Verification
	if verification == nil || verification.TTLSeconds.String() != "600" {
		t.Fatalf("normalized ttlSeconds = %#v, want 600", verification)
	}
	password := fieldByName(t, alternatePlan.Functions[0].Fields, "password")
	if password.Validation == nil || password.Validation.MinLength == nil || password.Validation.MinLength.String() != "12" {
		t.Fatalf("normalized minLength = %#v, want 12", password.Validation)
	}
}

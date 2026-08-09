package plan

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/DoMinhHHung/beebox/apps/runtime/internal/manifest"
)

func TestBuildNormalizesNonSemanticOrdering(t *testing.T) {
	validator := newValidator(t)
	authA := loadFixture(t, validator, "auth-signup-manifest.json")
	authB := loadFixture(t, validator, "auth-signup-manifest.json")
	crudA := loadFixture(t, validator, "crud-entity-manifest.json")
	crudB := loadFixture(t, validator, "crud-entity-manifest.json")

	reverseFields(authB.Functions[0].FunctionDefinition.Fields)
	reverseStrings(authB.Functions[0].Requires)
	for index := range authB.Functions[0].FunctionDefinition.Fields {
		field := &authB.Functions[0].FunctionDefinition.Fields[index]
		if field.Enum != nil {
			reverseStrings(field.Enum.Values)
		}
	}

	first := &manifest.Manifest{
		ManifestVersion: authA.ManifestVersion,
		Functions: []manifest.FunctionEntry{
			authA.Functions[0],
			crudA.Functions[0],
		},
	}
	second := &manifest.Manifest{
		ManifestVersion: authB.ManifestVersion,
		Functions: []manifest.FunctionEntry{
			crudB.Functions[0],
			authB.Functions[0],
		},
	}

	firstPlan := Build(first)
	secondPlan := Build(second)
	if !reflect.DeepEqual(firstPlan, secondPlan) {
		t.Fatalf("semantically equivalent Manifests produced different plans:\nfirst: %#v\nsecond: %#v", firstPlan, secondPlan)
	}
}

func TestBuildPreservesExplicitStrategiesAndCapabilities(t *testing.T) {
	validator := newValidator(t)
	data, err := os.ReadFile(protocolFixture("auth-signup-manifest.json"))
	if err != nil {
		t.Fatalf("read canonical auth Manifest: %v", err)
	}
	mutated := strings.Replace(string(data), `"strategy": "uuidv7"`, `"strategy": "ulid"`, 1)
	mutated = strings.Replace(mutated, `"algorithm": "argon2id"`, `"algorithm": "scrypt"`, 1)

	// Raw string literals above intentionally contain JSON quotes, not escaped
	// JSON data. Guard the mutation so this test cannot silently exercise the
	// canonical strategies instead of the alternates.
	if mutated == string(data) {
		t.Fatal("alternate strategy fixture mutation did not change canonical JSON")
	}

	parsed, err := validator.ParseAndValidate([]byte(mutated))
	if err != nil {
		t.Fatalf("validate supported alternate strategies: %v", err)
	}
	result := Build(parsed)
	if len(result.Functions) != 1 {
		t.Fatalf("plan functions = %d, want 1", len(result.Functions))
	}

	planned := result.Functions[0]
	id := fieldByName(t, planned.Fields, "id")
	if id.Generated.Strategy != "ulid" {
		t.Fatalf("planned ID strategy = %q, want ulid", id.Generated.Strategy)
	}
	password := fieldByName(t, planned.Fields, "password")
	if password.Security == nil || password.Security.Hash.Algorithm != "scrypt" {
		t.Fatal("planned password hash strategy was not preserved")
	}

	wantCapabilities := []string{
		"beebox.email.sender",
		"beebox.store.credential",
		"beebox.store.identity",
		"beebox.store.verification",
		"beebox.transaction",
	}
	if !reflect.DeepEqual(planned.RequiredCapabilities, wantCapabilities) {
		t.Fatalf("planned capabilities = %v, want %v", planned.RequiredCapabilities, wantCapabilities)
	}
}

func newValidator(t *testing.T) *manifest.Validator {
	t.Helper()
	validator, err := manifest.NewValidator()
	if err != nil {
		t.Fatalf("create validator: %v", err)
	}
	return validator
}

func loadFixture(t *testing.T, validator *manifest.Validator, name string) *manifest.Manifest {
	t.Helper()
	loaded, err := manifest.Load(protocolFixture(name), validator)
	if err != nil {
		t.Fatalf("load %s: %v", name, err)
	}
	return loaded
}

func protocolFixture(name string) string {
	return filepath.Join("..", "..", "..", "..", "specs", "protocol", "v1", "examples", name)
}

func fieldByName(t *testing.T, fields []manifest.Field, name string) manifest.Field {
	t.Helper()
	for _, field := range fields {
		if field.Name == name {
			return field
		}
	}
	t.Fatalf("planned function does not contain field %q", name)
	return manifest.Field{}
}

func reverseFields(values []manifest.Field) {
	for left, right := 0, len(values)-1; left < right; left, right = left+1, right-1 {
		values[left], values[right] = values[right], values[left]
	}
}

func reverseStrings(values []string) {
	for left, right := 0, len(values)-1; left < right; left, right = left+1, right-1 {
		values[left], values[right] = values[right], values[left]
	}
}

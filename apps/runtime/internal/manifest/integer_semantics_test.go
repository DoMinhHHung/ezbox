package manifest

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestParseComparesLargeValidationIntegersExactly(t *testing.T) {
	const (
		min = "9007199254740993"
		max = "9007199254740992"
	)

	validator := newTestValidator(t)
	doc := readObject(t, protocolFixture("auth-signup-manifest.json"))
	definition := rawFunctionDefinition(t, rawFirstEntry(t, doc))
	rawFieldByName(t, definition, "email")["validation"] = map[string]any{
		"minLength": json.Number(min),
		"maxLength": json.Number(max),
	}

	_, err := validator.ParseAndValidate(marshal(t, doc))
	if err == nil {
		t.Fatal("exact minLength > maxLength must fail semantic validation")
	}
	for _, want := range []string{"validation.minLength", min, max} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("exact validation-bound error = %v, want substring %q", err, want)
		}
	}
}

func TestParsePreservesLargeVerificationIntegers(t *testing.T) {
	validator := newTestValidator(t)
	data, err := os.ReadFile(protocolFixture("auth-signup-manifest.json"))
	if err != nil {
		t.Fatalf("read canonical auth Manifest: %v", err)
	}

	mutated := strings.Replace(string(data), `"ttlSeconds": 600`, `"ttlSeconds": 9007199254740993`, 1)
	mutated = strings.Replace(mutated, `"maxAttempts": 5`, `"maxAttempts": 9007199254740994`, 1)
	if mutated == string(data) {
		t.Fatal("large verification integer mutation did not change canonical JSON")
	}

	parsed, err := validator.ParseAndValidate([]byte(mutated))
	if err != nil {
		t.Fatalf("validate large verification integers: %v", err)
	}
	verification := parsed.Functions[0].FunctionDefinition.Verification
	if verification == nil {
		t.Fatal("parsed verification is nil")
	}
	if verification.TTLSeconds.String() != "9007199254740993" {
		t.Fatalf("ttlSeconds = %q", verification.TTLSeconds.String())
	}
	if verification.MaxAttempts.String() != "9007199254740994" {
		t.Fatalf("maxAttempts = %q", verification.MaxAttempts.String())
	}
}

func TestPositiveVerificationConstraintRemainsSchemaOwned(t *testing.T) {
	validator := newTestValidator(t)
	data, err := os.ReadFile(protocolFixture("auth-signup-manifest.json"))
	if err != nil {
		t.Fatalf("read canonical auth Manifest: %v", err)
	}
	mutated := strings.Replace(string(data), `"ttlSeconds": 600`, `"ttlSeconds": 0.0`, 1)
	if mutated == string(data) {
		t.Fatal("non-positive ttlSeconds mutation did not change canonical JSON")
	}

	_, err = validator.ParseAndValidate([]byte(mutated))
	if err == nil || !strings.Contains(err.Error(), "violates beebox.function/v1") {
		t.Fatalf("non-positive ttlSeconds schema error = %v", err)
	}
}

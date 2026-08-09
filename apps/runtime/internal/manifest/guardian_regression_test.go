package manifest

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestNestedFunctionValidationKeepsLargeIntegerExact(t *testing.T) {
	const want = "9007199254740993"

	validator := newTestValidator(t)
	doc := readObject(t, protocolFixture("crud-entity-manifest.json"))
	definition := rawFunctionDefinition(t, rawFirstEntry(t, doc))
	definition["fields"] = append(rawFields(t, definition), map[string]any{
		"name":      "revision",
		"type":      "integer",
		"required":  false,
		"generated": false,
		"unique":    false,
		"sensitive": false,
		"default":   json.Number(want),
	})

	data := marshal(t, doc)
	var raw map[string]any
	if err := decodeJSONPreservingNumbers(data, &raw); err != nil {
		t.Fatalf("decode Manifest with exact integers: %v", err)
	}
	decodedDefinition := rawFunctionDefinition(t, rawFirstEntry(t, raw))
	definitionJSON, err := json.Marshal(decodedDefinition)
	if err != nil {
		t.Fatalf("encode nested Function Definition: %v", err)
	}
	if !bytes.Contains(definitionJSON, []byte(`"default":`+want)) {
		t.Fatalf("nested Function validation input lost integer fidelity: %s", definitionJSON)
	}
	if err := validator.validateNestedFunctionDefinitions(raw); err != nil {
		t.Fatalf("validate exact nested Function Definition: %v", err)
	}
}

func TestParseRejectsVerificationForCRUDEntity(t *testing.T) {
	validator := newTestValidator(t)
	doc := readObject(t, protocolFixture("crud-entity-manifest.json"))
	definition := rawFunctionDefinition(t, rawFirstEntry(t, doc))

	definition["fields"] = append(rawFields(t, definition), map[string]any{
		"name":      "ownerEmail",
		"type":      "email",
		"required":  false,
		"generated": false,
		"unique":    false,
		"sensitive": true,
	})
	definition["verification"] = map[string]any{
		"method":      "email_otp",
		"field":       "ownerEmail",
		"ttlSeconds":  600,
		"maxAttempts": 5,
	}

	_, err := validator.ParseAndValidate(marshal(t, doc))
	if err == nil {
		t.Fatal("CRUD verification semantics must be rejected")
	}
	for _, want := range []string{
		`function "article" (beebox.crud.entity)`,
		`verification is not supported for function kind "beebox.crud.entity"`,
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("CRUD verification error = %v, want substring %q", err, want)
		}
	}
}

func TestParseRejectsUnsupportedHashThroughCanonicalSchema(t *testing.T) {
	validator := newTestValidator(t)
	doc := readObject(t, protocolFixture("auth-signup-manifest.json"))
	definition := rawFunctionDefinition(t, rawFirstEntry(t, doc))
	password := rawFieldByName(t, definition, "password")
	object(t, object(t, password["security"])["hash"])["algorithm"] = "sha256"

	_, err := validator.ParseAndValidate(marshal(t, doc))
	if err == nil || !strings.Contains(err.Error(), "violates beebox.function/v1") {
		t.Fatalf("unsupported hash algorithm error = %v", err)
	}
}

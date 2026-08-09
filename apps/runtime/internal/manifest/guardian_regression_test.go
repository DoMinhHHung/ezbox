package manifest

import (
	"strings"
	"testing"
)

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

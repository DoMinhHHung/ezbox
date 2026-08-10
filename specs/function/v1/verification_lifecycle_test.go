package functionv1_test

import (
	"encoding/json"
	"testing"
)

func TestVerificationLifecycleRemainsOptionalAndExact(t *testing.T) {
	schema := compileSchema(t)
	base := readFile(t, "examples/auth-signup.json")

	var definition struct {
		Verification *struct {
			Method      string `json:"method"`
			Field       string `json:"field"`
			TTLSeconds  int64  `json:"ttlSeconds"`
			MaxAttempts int64  `json:"maxAttempts"`
		} `json:"verification"`
	}
	if err := json.Unmarshal(base, &definition); err != nil {
		t.Fatalf("decode canonical signup verification: %v", err)
	}
	if definition.Verification == nil {
		t.Fatal("canonical verified signup must contain verification semantics")
	}
	if definition.Verification.Method != "email_otp" || definition.Verification.Field != "email" {
		t.Fatalf("verification method/field = %q/%q", definition.Verification.Method, definition.Verification.Field)
	}
	if definition.Verification.TTLSeconds != 600 || definition.Verification.MaxAttempts != 5 {
		t.Fatalf(
			"verification ttl/maxAttempts = %d/%d, want 600/5",
			definition.Verification.TTLSeconds,
			definition.Verification.MaxAttempts,
		)
	}

	withoutVerification := decodeObject(t, base)
	delete(withoutVerification, "verification")
	if err := schema.Validate(marshalInstance(t, withoutVerification)); err != nil {
		t.Fatalf("auth.signup without verification must remain structurally valid: %v", err)
	}
}

func TestVerificationBoundsMustBePositive(t *testing.T) {
	schema := compileSchema(t)
	base := readFile(t, "examples/auth-signup.json")

	for _, test := range []struct {
		name  string
		field string
	}{
		{name: "ttlSeconds", field: "ttlSeconds"},
		{name: "maxAttempts", field: "maxAttempts"},
	} {
		t.Run(test.name, func(t *testing.T) {
			doc := decodeObject(t, base)
			verification := object(t, doc["verification"])
			verification[test.field] = 0
			if err := schema.Validate(marshalInstance(t, doc)); err == nil {
				t.Fatalf("verification.%s = 0 must be rejected", test.field)
			}
		})
	}
}

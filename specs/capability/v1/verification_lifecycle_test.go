package capabilityv1_test

import "testing"

func TestPasswordlessVerifiedSignupRequiresAtomicLifecycleCapabilities(t *testing.T) {
	const path = "examples/auth-signup-passwordless-with-verification-requirements.json"

	doc := decodeObject(t, readFile(t, path))
	if err := compileSchema(t).Validate(marshalInstance(t, doc)); err != nil {
		t.Fatalf("passwordless verified Capability example must validate: %v", err)
	}
	if err := compileFunctionSchema(t).Validate(marshalInstance(t, functionDefinition(t, doc))); err != nil {
		t.Fatalf("embedded passwordless verified Function Definition must validate: %v", err)
	}

	requires := capabilitySet(t, doc)
	for _, id := range []string{
		"beebox.store.identity",
		"beebox.store.verification",
		"beebox.email.sender",
		"beebox.transaction",
	} {
		if _, ok := requires[id]; !ok {
			t.Fatalf("passwordless verified signup must require %q", id)
		}
	}
	if _, ok := requires["beebox.store.credential"]; ok {
		t.Fatal("passwordless verified signup must not invent Credential Store")
	}
	if len(requires) != 4 {
		t.Fatalf("passwordless verified signup requirements = %v, want exactly four capabilities", requires)
	}
}

func TestDeveloperStatusFieldDoesNotImplyVerificationLifecycle(t *testing.T) {
	doc := decodeObject(t, readFile(t, "examples/auth-signup-without-verification-requirements.json"))
	definition := functionDefinition(t, doc)
	if _, ok := definition["verification"]; ok {
		t.Fatal("no-verification reference must omit verification semantics")
	}
	if !hasCanonicalField(t, definition, "status") {
		t.Fatal("regression fixture must retain the developer-defined status field")
	}

	requires := capabilitySet(t, doc)
	for _, id := range []string{"beebox.store.verification", "beebox.email.sender"} {
		if _, ok := requires[id]; ok {
			t.Fatalf("developer status field must not imply %q", id)
		}
	}
}

func hasCanonicalField(t *testing.T, definition map[string]any, name string) bool {
	t.Helper()
	fields, ok := definition["fields"].([]any)
	if !ok {
		t.Fatal("Function Definition has invalid fields structure")
	}
	for _, value := range fields {
		field, ok := value.(map[string]any)
		if !ok {
			t.Fatal("Function Definition field has invalid object structure")
		}
		if field["name"] == name {
			return true
		}
	}
	return false
}

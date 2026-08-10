package manifest

import (
	"strings"
	"testing"
)

func TestPasswordlessVerifiedSignupRequiresTransaction(t *testing.T) {
	validator := newTestValidator(t)
	doc := passwordlessVerifiedSignupManifest(t)

	parsed, err := validator.ParseAndValidate(marshal(t, doc))
	if err != nil {
		t.Fatalf("passwordless verified signup must validate with atomic lifecycle requirements: %v", err)
	}

	got := parsed.Functions[0].Requires
	want := map[string]struct{}{
		"beebox.store.identity":     {},
		"beebox.store.verification": {},
		"beebox.email.sender":       {},
		"beebox.transaction":        {},
	}
	if len(got) != len(want) {
		t.Fatalf("passwordless verified requirements = %v", got)
	}
	for _, capability := range got {
		if _, ok := want[capability]; !ok {
			t.Fatalf("unexpected passwordless verified capability %q in %v", capability, got)
		}
	}
}

func TestPasswordlessVerifiedSignupRejectsMissingTransaction(t *testing.T) {
	validator := newTestValidator(t)
	doc := passwordlessVerifiedSignupManifest(t)
	entry := rawFirstEntry(t, doc)
	entry["requires"] = []any{
		"beebox.store.identity",
		"beebox.store.verification",
		"beebox.email.sender",
	}

	_, err := validator.ParseAndValidate(marshal(t, doc))
	if err == nil || !strings.Contains(err.Error(), "capability requirements do not match") {
		t.Fatalf("missing verified-signup transaction error = %v", err)
	}
}

func passwordlessVerifiedSignupManifest(t *testing.T) map[string]any {
	t.Helper()
	doc := readObject(t, protocolFixture("auth-signup-manifest.json"))
	entry := rawFirstEntry(t, doc)
	definition := rawFunctionDefinition(t, entry)

	fields := rawFields(t, definition)
	filtered := make([]any, 0, len(fields)-1)
	for _, value := range fields {
		field := object(t, value)
		if field["type"] != "password" {
			filtered = append(filtered, field)
		}
	}
	definition["fields"] = filtered
	entry["requires"] = []any{
		"beebox.store.identity",
		"beebox.store.verification",
		"beebox.email.sender",
		"beebox.transaction",
	}
	return doc
}

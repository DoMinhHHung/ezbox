package auth

import (
	"context"
	"math/big"
	"strings"
	"testing"
)

func TestExecuteSignupTextLengthUsesUnicodeCodePoints(t *testing.T) {
	t.Run("multibyte text with exactly three code points is accepted", func(t *testing.T) {
		backend := newFakeBackend()
		definition := SignupDefinition{Name: "unicode-three", Fields: []FieldDefinition{
			{Name: "displayName", Type: "string", Required: true, MinLength: big.NewInt(3), MaxLength: big.NewInt(3)},
		}}

		result, err := ExecuteSignup(
			context.Background(),
			definition,
			Dependencies{Identities: backend},
			map[string]any{"displayName": "a😀b"},
		)
		if err != nil {
			t.Fatalf("execute three-code-point signup: %v", err)
		}
		if result.Identity["displayName"] != "a😀b" {
			t.Fatal("accepted Unicode text was not preserved exactly")
		}
		if len(backend.identities) != 1 {
			t.Fatalf("committed identities = %d, want 1", len(backend.identities))
		}
	})

	t.Run("single emoji satisfies maximum length one", func(t *testing.T) {
		backend := newFakeBackend()
		definition := SignupDefinition{Name: "unicode-one", Fields: []FieldDefinition{
			{Name: "displayName", Type: "string", Required: true, MaxLength: big.NewInt(1)},
		}}

		if _, err := ExecuteSignup(
			context.Background(),
			definition,
			Dependencies{Identities: backend},
			map[string]any{"displayName": "😀"},
		); err != nil {
			t.Fatalf("single Unicode code point must satisfy maxLength=1: %v", err)
		}
		if len(backend.identities) != 1 {
			t.Fatalf("committed identities = %d, want 1", len(backend.identities))
		}
	})

	t.Run("single emoji fails minimum length two", func(t *testing.T) {
		backend := newFakeBackend()
		definition := SignupDefinition{Name: "unicode-too-short", Fields: []FieldDefinition{
			{Name: "displayName", Type: "string", Required: true, MinLength: big.NewInt(2)},
		}}

		_, err := ExecuteSignup(
			context.Background(),
			definition,
			Dependencies{Identities: backend},
			map[string]any{"displayName": "😀"},
		)
		if err == nil || !strings.Contains(err.Error(), "length must be at least 2") {
			t.Fatalf("single-code-point minimum-length error = %v", err)
		}
		if len(backend.identities) != 0 {
			t.Fatal("invalid Unicode length must fail before persistence")
		}
	})
}

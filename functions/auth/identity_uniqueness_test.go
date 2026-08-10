package auth

import (
	"context"
	"errors"
	"math/big"
	"testing"
)

func TestExecuteSignupIdentityStoreDomainUniquenessCrossesLogicalFunctions(t *testing.T) {
	backend := newFakeBackend()
	first := SignupDefinition{Name: "signupCustomer", Fields: []FieldDefinition{{Name: "email", Type: "email", Required: true, Unique: true}}}
	second := SignupDefinition{Name: "signupAdmin", Fields: []FieldDefinition{{Name: "email", Type: "email", Required: true, Unique: true}}}

	if _, err := ExecuteSignup(context.Background(), first, Dependencies{Identities: backend}, map[string]any{"email": "shared@example.com"}); err != nil {
		t.Fatalf("seed identity: %v", err)
	}
	before := len(backend.identities)

	_, err := ExecuteSignup(context.Background(), second, Dependencies{Identities: backend}, map[string]any{"email": "shared@example.com"})
	var conflict *IdentityConflictError
	if !errors.As(err, &conflict) || conflict.Field != "email" {
		t.Fatalf("cross-function identity-domain conflict = %T %v", err, err)
	}
	if len(backend.identities) != before {
		t.Fatal("cross-function uniqueness conflict overwrote or appended identity state")
	}
}

func TestExecuteSignupIdentityStoreDomainUniquenessPreservesFieldAndValueType(t *testing.T) {
	backend := newFakeBackend()

	byEmail := SignupDefinition{Name: "signupEmail", Fields: []FieldDefinition{{Name: "email", Type: "string", Required: true, Unique: true}}}
	byHandle := SignupDefinition{Name: "signupHandle", Fields: []FieldDefinition{{Name: "handle", Type: "string", Required: true, Unique: true}}}
	if _, err := ExecuteSignup(context.Background(), byEmail, Dependencies{Identities: backend}, map[string]any{"email": "same-raw-value"}); err != nil {
		t.Fatalf("persist email unique value: %v", err)
	}
	if _, err := ExecuteSignup(context.Background(), byHandle, Dependencies{Identities: backend}, map[string]any{"handle": "same-raw-value"}); err != nil {
		t.Fatalf("different field identity collided on raw text: %v", err)
	}

	stringSubject := SignupDefinition{Name: "signupString", Fields: []FieldDefinition{{Name: "subject", Type: "string", Required: true, Unique: true}}}
	integerSubject := SignupDefinition{Name: "signupInteger", Fields: []FieldDefinition{{Name: "subject", Type: "integer", Required: true, Unique: true}}}
	if _, err := ExecuteSignup(context.Background(), stringSubject, Dependencies{Identities: backend}, map[string]any{"subject": "1"}); err != nil {
		t.Fatalf("persist string subject: %v", err)
	}
	if _, err := ExecuteSignup(context.Background(), integerSubject, Dependencies{Identities: backend}, map[string]any{"subject": big.NewInt(1)}); err != nil {
		t.Fatalf("integer 1 collided with string 1: %v", err)
	}

	if len(backend.identities) != 4 {
		t.Fatalf("identity count = %d, want 4", len(backend.identities))
	}
}

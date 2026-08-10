package postgres

import (
	"context"
	"errors"
	"math/big"
	"testing"

	auth "github.com/DoMinhHHung/beebox/functions/auth"
)

func TestPostgresIntegrationIdentityStoreDomainUniquenessCrossesLogicalFunctions(t *testing.T) {
	h := newPostgresIntegrationHarness(t)
	first := postgresSignupDefinition("signupCustomer", false, false, big.NewInt(0), big.NewInt(0))
	second := postgresSignupDefinition("signupAdmin", false, false, big.NewInt(0), big.NewInt(0))

	if _, err := auth.ExecuteSignup(context.Background(), first, auth.Dependencies{Identities: h.adapter}, map[string]any{"email": "shared-domain@example.com"}); err != nil {
		t.Fatalf("seed identity: %v", err)
	}
	_, err := auth.ExecuteSignup(context.Background(), second, auth.Dependencies{Identities: h.adapter}, map[string]any{"email": "shared-domain@example.com"})
	var conflict *auth.IdentityConflictError
	if !errors.As(err, &conflict) || conflict.Field != "email" {
		t.Fatalf("cross-function identity-domain conflict = %T %v", err, err)
	}

	var identities int
	if err := h.pool.QueryRow(context.Background(), `SELECT count(*) FROM beebox_auth_identities`).Scan(&identities); err != nil {
		t.Fatalf("count identities after cross-function conflict: %v", err)
	}
	if identities != 1 {
		t.Fatalf("identity count after cross-function conflict = %d, want 1", identities)
	}
}

func TestPostgresIntegrationIdentityStoreDomainUniquenessPreservesFieldAndValueType(t *testing.T) {
	h := newPostgresIntegrationHarness(t)

	byEmail := auth.SignupDefinition{Name: "signupEmail", Fields: []auth.FieldDefinition{{Name: "email", Type: "string", Required: true, Unique: true}}}
	byHandle := auth.SignupDefinition{Name: "signupHandle", Fields: []auth.FieldDefinition{{Name: "handle", Type: "string", Required: true, Unique: true}}}
	if _, err := auth.ExecuteSignup(context.Background(), byEmail, auth.Dependencies{Identities: h.adapter}, map[string]any{"email": "same-raw-value"}); err != nil {
		t.Fatalf("persist email unique value: %v", err)
	}
	if _, err := auth.ExecuteSignup(context.Background(), byHandle, auth.Dependencies{Identities: h.adapter}, map[string]any{"handle": "same-raw-value"}); err != nil {
		t.Fatalf("different field identity collided on raw text: %v", err)
	}

	stringSubject := auth.SignupDefinition{Name: "signupString", Fields: []auth.FieldDefinition{{Name: "subject", Type: "string", Required: true, Unique: true}}}
	integerSubject := auth.SignupDefinition{Name: "signupInteger", Fields: []auth.FieldDefinition{{Name: "subject", Type: "integer", Required: true, Unique: true}}}
	if _, err := auth.ExecuteSignup(context.Background(), stringSubject, auth.Dependencies{Identities: h.adapter}, map[string]any{"subject": "1"}); err != nil {
		t.Fatalf("persist string subject: %v", err)
	}
	if _, err := auth.ExecuteSignup(context.Background(), integerSubject, auth.Dependencies{Identities: h.adapter}, map[string]any{"subject": big.NewInt(1)}); err != nil {
		t.Fatalf("integer 1 collided with string 1: %v", err)
	}

	var identities int
	if err := h.pool.QueryRow(context.Background(), `SELECT count(*) FROM beebox_auth_identities`).Scan(&identities); err != nil {
		t.Fatalf("count distinct semantic unique identities: %v", err)
	}
	if identities != 4 {
		t.Fatalf("identity count = %d, want 4", identities)
	}
}

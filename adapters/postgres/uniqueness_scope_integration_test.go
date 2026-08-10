package postgres

import (
	"context"
	"errors"
	"math/big"
	"testing"

	auth "github.com/DoMinhHHung/beebox/functions/auth"
)

// TestPostgresIntegrationIdentityUniquenessScopeIsExplicitAndUnfrozen proves
// only a provider property: PostgreSQL can enforce one supplied semantic scope
// without deciding what that scope means. Function Spec / Capability Spec must
// define the authoritative domain before Runtime wiring supplies this value.
func TestPostgresIntegrationIdentityUniquenessScopeIsExplicitAndUnfrozen(t *testing.T) {
	h := newPostgresIntegrationHarnessWithScope(t, "proof-scope-a")
	definition := postgresSignupDefinition("first", false, false, big.NewInt(0), big.NewInt(0))
	input := map[string]any{"email": "scope-proof@example.com"}

	if _, err := auth.ExecuteSignup(
		context.Background(),
		definition,
		auth.Dependencies{Identities: h.adapter},
		input,
	); err != nil {
		t.Fatalf("seed scoped identity: %v", err)
	}

	sameScope, err := New(h.pool, "proof-scope-a")
	if err != nil {
		t.Fatalf("construct same-scope PostgreSQL adapter: %v", err)
	}
	secondFunction := definition
	secondFunction.Name = "second"
	_, err = auth.ExecuteSignup(
		context.Background(),
		secondFunction,
		auth.Dependencies{Identities: sameScope},
		input,
	)
	var conflict *auth.IdentityConflictError
	if !errors.As(err, &conflict) || conflict.Field != "email" {
		t.Fatalf("same supplied uniqueness scope conflict = %T %v", err, err)
	}

	otherScope, err := New(h.pool, "proof-scope-b")
	if err != nil {
		t.Fatalf("construct different-scope PostgreSQL adapter: %v", err)
	}
	if _, err := auth.ExecuteSignup(
		context.Background(),
		secondFunction,
		auth.Dependencies{Identities: otherScope},
		input,
	); err != nil {
		t.Fatalf("provider schema froze independent supplied scope: %v", err)
	}

	var identities, scopes int
	if err := h.pool.QueryRow(context.Background(), `SELECT count(*) FROM beebox_auth_identities`).Scan(&identities); err != nil {
		t.Fatalf("count scoped identities: %v", err)
	}
	if err := h.pool.QueryRow(context.Background(), `SELECT count(DISTINCT scope_key) FROM beebox_auth_identity_unique_values`).Scan(&scopes); err != nil {
		t.Fatalf("count provider uniqueness scopes: %v", err)
	}
	if identities != 2 || scopes != 2 {
		t.Fatalf("scoped identity/provider-scope counts = %d/%d, want 2/2", identities, scopes)
	}
}

func TestPostgresIntegrationRejectsMissingIdentityUniquenessScope(t *testing.T) {
	h := newPostgresIntegrationHarness(t)
	if _, err := New(h.pool, ""); err == nil {
		t.Fatal("PostgreSQL adapter accepted an implicit identity uniqueness scope")
	}
}

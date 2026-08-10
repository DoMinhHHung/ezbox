package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestExecuteSignupRejectsMissingRequiredPasswordBeforePersistence(t *testing.T) {
	backend := newFakeBackend()
	_, err := ExecuteSignup(
		context.Background(),
		referenceSignup("uuidv7", "argon2id"),
		Dependencies{Transactions: backend},
		map[string]any{"email": "missing-password@example.com"},
	)
	if err == nil || !strings.Contains(err.Error(), `field "password"`) || !strings.Contains(err.Error(), "required field is missing") {
		t.Fatalf("missing password error = %v", err)
	}
	if len(backend.identities) != 0 || len(backend.credentials) != 0 || backend.commits != 0 {
		t.Fatal("missing required password must fail before persistence")
	}
}

func TestExecuteSignupIdentityConflictInsideTransactionDoesNotPersistCredential(t *testing.T) {
	backend := newFakeBackend()
	seed := SignupDefinition{Name: "seed", Fields: []FieldDefinition{
		{Name: "email", Type: "email", Required: true, Unique: true},
	}}
	if _, err := ExecuteSignup(
		context.Background(),
		seed,
		Dependencies{Identities: backend},
		map[string]any{"email": "transaction-conflict@example.com"},
	); err != nil {
		t.Fatalf("seed conflicting identity: %v", err)
	}

	beforeIdentities := len(backend.identities)
	beforeCredentials := len(backend.credentials)
	beforeCommits := backend.commits

	_, err := ExecuteSignup(
		context.Background(),
		referenceSignup("uuidv4", "bcrypt"),
		Dependencies{Transactions: backend},
		map[string]any{
			"email":    "transaction-conflict@example.com",
			"password": testPassword,
		},
	)
	var conflict *IdentityConflictError
	if !errors.As(err, &conflict) || conflict.Field != "email" {
		t.Fatalf("transactional identity conflict error = %v", err)
	}
	if len(backend.identities) != beforeIdentities {
		t.Fatal("transactional identity conflict changed committed identity state")
	}
	if len(backend.credentials) != beforeCredentials {
		t.Fatal("credential persistence ran after identity creation failed")
	}
	if backend.commits != beforeCommits {
		t.Fatal("transactional identity conflict committed partial signup state")
	}
}

func TestExecuteSignupRequiresSemanticDependencies(t *testing.T) {
	t_, err := ExecuteSignup(
		context.Background(),
		referenceSignup("uuidv7", "scrypt"),
		Dependencies{},
		map[string]any{
			"email":    "dependency@example.com",
			"password": testPassword,
		},
	)
	var dependency *DependencyError
	if !errors.As(err, &dependency) || dependency.Dependency != "atomic signup transaction" {
		t.Fatalf("password signup dependency error = %v", err)
	}

	passwordless := SignupDefinition{Name: "passwordless-dependency", Fields: []FieldDefinition{
		{Name: "email", Type: "email", Required: true, Unique: true},
	}}
	_, err = ExecuteSignup(
		context.Background(),
		passwordless,
		Dependencies{},
		map[string]any{"email": "passwordless-dependency@example.com"},
	)
	dependency = nil
	if !errors.As(err, &dependency) || dependency.Dependency != "identity store" {
		t.Fatalf("passwordless signup dependency error = %v", err)
	}
}

package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestExecuteSignupSanitizesCredentialPersistenceBackendError(t *testing.T) {
	const secret = "SECRET-CREDENTIAL-HASH"
	backend := newFakeBackend()
	backend.failCredential = errors.New(secret + ": provider-secret")

	_, err := ExecuteSignup(
		context.Background(),
		referenceSignup("uuidv7", "argon2id"),
		Dependencies{Transactions: backend},
		map[string]any{
			"email":    "credential-secret@example.com",
			"password": testPassword,
		},
	)
	if err == nil {
		t.Fatal("expected credential persistence failure")
	}
	if !strings.Contains(err.Error(), "credential persistence failed") {
		t.Fatalf("credential persistence error lost safe operation context: %v", err)
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "provider-secret") {
		t.Fatalf("credential persistence error leaked backend details: %v", err)
	}
	if len(backend.identities) != 0 || len(backend.credentials) != 0 || backend.commits != 0 {
		t.Fatal("credential persistence failure committed partial signup state")
	}
}

func TestExecuteSignupSanitizesVerificationChallengePersistenceBackendError(t *testing.T) {
	const secret = "SECRET-VERIFIER-MATERIAL"
	backend := newVerificationTestBackend()
	backend.failChallenge = errors.New(secret + ": provider-secret")
	emails := &verificationTestEmailSender{backend: backend}

	_, err := ExecuteSignup(
		context.Background(),
		verifiedSignupDefinition(false),
		Dependencies{
			Transactions:    backend,
			Emails:          emails,
			VerificationKey: testVerificationKey,
		},
		map[string]any{"email": "verification-secret@example.com"},
	)
	if err == nil {
		t.Fatal("expected verification challenge persistence failure")
	}
	if !strings.Contains(err.Error(), "verification challenge persistence failed") {
		t.Fatalf("challenge persistence error lost safe operation context: %v", err)
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "provider-secret") {
		t.Fatalf("challenge persistence error leaked backend details: %v", err)
	}
	assertNoVerifiedSignupSideEffects(t, backend, emails)
}

func TestExecuteSignupSanitizesTransactionManagerBackendError(t *testing.T) {
	const secret = "PROVIDER-SECRET-TRANSACTION"
	manager := transactionFailureManager{err: errors.New(secret)}

	_, err := ExecuteSignup(
		context.Background(),
		referenceSignup("uuidv7", "argon2id"),
		Dependencies{Transactions: manager},
		map[string]any{
			"email":    "transaction-secret@example.com",
			"password": testPassword,
		},
	)
	if err == nil {
		t.Fatal("expected signup transaction failure")
	}
	if !strings.Contains(err.Error(), "signup transaction failed") {
		t.Fatalf("transaction error lost safe operation context: %v", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("transaction error leaked backend details: %v", err)
	}
}

func TestExecuteSignupPreservesSafeIdentityConflictClassificationAfterSanitization(t *testing.T) {
	backend := newFakeBackend()
	seed := SignupDefinition{Name: "seed-safe-conflict", Fields: []FieldDefinition{
		{Name: "email", Type: "email", Required: true, Unique: true},
	}}
	if _, err := ExecuteSignup(
		context.Background(),
		seed,
		Dependencies{Identities: backend},
		map[string]any{"email": "safe-conflict@example.com"},
	); err != nil {
		t.Fatalf("seed identity: %v", err)
	}

	_, err := ExecuteSignup(
		context.Background(),
		referenceSignup("uuidv4", "bcrypt"),
		Dependencies{Transactions: backend},
		map[string]any{
			"email":    "safe-conflict@example.com",
			"password": testPassword,
		},
	)
	var conflict *IdentityConflictError
	if !errors.As(err, &conflict) || conflict.Field != "email" {
		t.Fatalf("safe identity conflict classification = %T %v", err, err)
	}
}

type transactionFailureManager struct {
	err error
}

func (m transactionFailureManager) WithinTransaction(
	context.Context,
	func(context.Context, TransactionStore) error,
) error {
	return m.err
}

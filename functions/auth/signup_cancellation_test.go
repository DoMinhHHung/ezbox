package auth

import (
	"context"
	"errors"
	"testing"
)

func TestExecuteSignupPreservesSuccessWhenContextCanceledAfterTransactionCommit(t *testing.T) {
	backend := newFakeBackend()
	ctx, cancel := context.WithCancel(context.Background())
	manager := &postCommitCancelTransactionManager{backend: backend, cancel: cancel}

	result, err := ExecuteSignup(
		ctx,
		referenceSignup("uuidv7", "argon2id"),
		Dependencies{Transactions: manager},
		map[string]any{
			"email":    "post-commit@example.com",
			"password": testPassword,
		},
	)
	if err != nil {
		t.Fatalf("execute signup after committed transaction: %v", err)
	}
	if !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatalf("context state = %v, want canceled after commit", ctx.Err())
	}
	if backend.transactionCalls != 1 || backend.commits != 1 {
		t.Fatalf("transaction calls/commits = %d/%d, want 1/1", backend.transactionCalls, backend.commits)
	}
	if len(backend.identities) != 1 || len(backend.credentials) != 1 {
		t.Fatalf("committed identity/credential counts = %d/%d, want 1/1", len(backend.identities), len(backend.credentials))
	}
	if _, ok := result.Identity["password"]; ok {
		t.Fatal("committed signup result must not expose plaintext password")
	}
}

func TestExecuteSignupPreservesPasswordlessSuccessWhenContextCanceledAfterIdentityCommit(t *testing.T) {
	backend := newFakeBackend()
	ctx, cancel := context.WithCancel(context.Background())
	store := &postCommitCancelIdentityStore{backend: backend, cancel: cancel}
	definition := SignupDefinition{Name: "passwordless-post-commit", Fields: []FieldDefinition{
		{Name: "email", Type: "email", Required: true, Unique: true},
	}}

	result, err := ExecuteSignup(
		ctx,
		definition,
		Dependencies{Identities: store},
		map[string]any{"email": "passwordless-post-commit@example.com"},
	)
	if err != nil {
		t.Fatalf("execute passwordless signup after committed identity: %v", err)
	}
	if !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatalf("context state = %v, want canceled after identity commit", ctx.Err())
	}
	if len(backend.identities) != 1 {
		t.Fatalf("committed identities = %d, want 1", len(backend.identities))
	}
	if len(backend.credentials) != 0 || backend.transactionCalls != 0 {
		t.Fatal("passwordless post-commit path must not invent credential or transaction behavior")
	}
	if result.Identity["email"] != "passwordless-post-commit@example.com" {
		t.Fatal("passwordless committed result lost identity state")
	}
}

type postCommitCancelTransactionManager struct {
	backend *fakeBackend
	cancel  context.CancelFunc
}

func (m *postCommitCancelTransactionManager) WithinTransaction(
	ctx context.Context,
	fn func(context.Context, TransactionStore) error,
) error {
	m.backend.mu.Lock()
	m.backend.transactionCalls++
	m.backend.mu.Unlock()

	stage := newFakeTransactionStore(m.backend)
	if err := fn(ctx, stage); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	stage.commit()
	m.cancel()
	return nil
}

type postCommitCancelIdentityStore struct {
	backend *fakeBackend
	cancel  context.CancelFunc
}

func (s *postCommitCancelIdentityStore) CreateIdentity(
	ctx context.Context,
	identity Identity,
) (IdentityRef, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}

	stage := newFakeTransactionStore(s.backend)
	ref, err := stage.CreateIdentity(ctx, identity)
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}

	stage.commit()
	s.cancel()
	return ref, nil
}

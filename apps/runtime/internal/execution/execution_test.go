package execution

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DoMinhHHung/beebox/apps/runtime/internal/manifest"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/plan"
	authfunction "github.com/DoMinhHHung/beebox/functions/auth"
)

func TestCanonicalManifestToMaintainedSignupExecution(t *testing.T) {
	data := signupManifestWithoutVerification(t, false)
	validator := newExecutionValidator(t)
	canonical, err := validator.ParseAndValidate(data)
	if err != nil {
		t.Fatalf("validate signup Manifest without verification: %v", err)
	}
	runtimePlan := plan.Build(canonical)

	capabilities := &recordingCapabilities{}
	executor := New(runtimePlan, authfunction.Dependencies{Transactions: capabilities})
	result, err := executor.Execute(context.Background(), "signup", map[string]any{
		"email":    "runtime@example.com",
		"password": "runtime-password-strong",
	})
	if err != nil {
		t.Fatalf("execute planned signup: %v", err)
	}

	if capabilities.transactionCalls != 1 || capabilities.commits != 1 {
		t.Fatalf("transaction calls/commits = %d/%d, want 1/1", capabilities.transactionCalls, capabilities.commits)
	}
	if len(capabilities.identities) != 1 || len(capabilities.credentials) != 1 {
		t.Fatalf("committed identity/credential counts = %d/%d, want 1/1", len(capabilities.identities), len(capabilities.credentials))
	}
	identity := capabilities.identities[0]
	if identity.Fields["email"] != "runtime@example.com" {
		t.Fatal("planned signup did not persist caller email")
	}
	if identity.Fields["status"] != "pending_verification" {
		t.Fatalf("planned explicit default = %v", identity.Fields["status"])
	}
	if _, ok := identity.Fields["id"].(string); !ok {
		t.Fatal("planned generated ID was not executed")
	}
	if _, ok := identity.Fields["password"]; ok {
		t.Fatal("identity store received plaintext password")
	}
	if _, ok := result.Identity["password"]; ok {
		t.Fatal("execution result exposed plaintext password")
	}
	if capabilities.credentials[0].Algorithm != "argon2id" {
		t.Fatalf("planned hash algorithm = %q, want argon2id", capabilities.credentials[0].Algorithm)
	}
}

func TestVerifiedSignupRemainsDefinitionValidButExecutionUnsupported(t *testing.T) {
	data, err := os.ReadFile(protocolFixture("auth-signup-manifest.json"))
	if err != nil {
		t.Fatalf("read verified signup Manifest: %v", err)
	}
	validator := newExecutionValidator(t)
	canonical, err := validator.ParseAndValidate(data)
	if err != nil {
		t.Fatalf("verified signup must remain valid on definition plane: %v", err)
	}
	runtimePlan := plan.Build(canonical)

	capabilities := &recordingCapabilities{}
	executor := New(runtimePlan, authfunction.Dependencies{Identities: capabilities, Transactions: capabilities})
	_, err = executor.Execute(context.Background(), "signup", map[string]any{
		"email":    "verified@example.com",
		"password": "verified-password-strong",
	})
	var unsupported *authfunction.UnsupportedExecutionError
	if !errors.As(err, &unsupported) || !strings.Contains(unsupported.Feature, "email_otp") {
		t.Fatalf("verified signup execution error = %v", err)
	}
	if len(capabilities.identities) != 0 || len(capabilities.credentials) != 0 || capabilities.transactionCalls != 0 {
		t.Fatal("unsupported verification semantics must not execute as unverified signup")
	}
}

func TestValidatedPasswordlessSignupUsesOnlyIdentityStore(t *testing.T) {
	data := signupManifestWithoutVerification(t, true)
	validator := newExecutionValidator(t)
	canonical, err := validator.ParseAndValidate(data)
	if err != nil {
		t.Fatalf("validate passwordless signup Manifest: %v", err)
	}
	runtimePlan := plan.Build(canonical)
	if got := runtimePlan.Functions[0].RequiredCapabilities; len(got) != 1 || got[0] != "beebox.store.identity" {
		t.Fatalf("passwordless planned capabilities = %v, want identity store only", got)
	}

	capabilities := &recordingCapabilities{}
	executor := New(runtimePlan, authfunction.Dependencies{Identities: capabilities})
	if _, err := executor.Execute(context.Background(), "signup", map[string]any{"email": "passwordless@example.com"}); err != nil {
		t.Fatalf("execute passwordless signup: %v", err)
	}
	if capabilities.transactionCalls != 0 || len(capabilities.credentials) != 0 || len(capabilities.identities) != 1 {
		t.Fatal("passwordless signup invented credential or transaction behavior")
	}
}

func TestExecutorDoesNotImplementCRUDExecutionYet(t *testing.T) {
	data, err := os.ReadFile(protocolFixture("crud-entity-manifest.json"))
	if err != nil {
		t.Fatalf("read CRUD Manifest: %v", err)
	}
	validator := newExecutionValidator(t)
	canonical, err := validator.ParseAndValidate(data)
	if err != nil {
		t.Fatalf("validate CRUD Manifest: %v", err)
	}
	executor := New(plan.Build(canonical), authfunction.Dependencies{})
	_, err = executor.Execute(context.Background(), "article", map[string]any{"title": "not executed"})
	var unsupported *UnsupportedFunctionError
	if !errors.As(err, &unsupported) || unsupported.Kind != "beebox.crud.entity" {
		t.Fatalf("CRUD execution error = %v", err)
	}
}

func signupManifestWithoutVerification(t *testing.T, passwordless bool) []byte {
	t.Helper()
	data, err := os.ReadFile(protocolFixture("auth-signup-manifest.json"))
	if err != nil {
		t.Fatalf("read canonical signup Manifest: %v", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var doc map[string]any
	if err := decoder.Decode(&doc); err != nil {
		t.Fatalf("decode canonical signup Manifest: %v", err)
	}
	entry := firstEntry(t, doc)
	definition := functionDefinition(t, entry)
	delete(definition, "verification")

	requirements := []any{"beebox.store.identity", "beebox.store.credential", "beebox.transaction"}
	if passwordless {
		fields := fields(t, definition)
		filtered := make([]any, 0, len(fields)-1)
		for _, value := range fields {
			field := object(t, value)
			if field["type"] != "password" {
				filtered = append(filtered, field)
			}
		}
		definition["fields"] = filtered
		requirements = []any{"beebox.store.identity"}
	}
	entry["requires"] = requirements

	encoded, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("encode execution Manifest: %v", err)
	}
	return encoded
}

func newExecutionValidator(t *testing.T) *manifest.Validator {
	t.Helper()
	validator, err := manifest.NewValidator()
	if err != nil {
		t.Fatalf("create Runtime validator: %v", err)
	}
	return validator
}

func protocolFixture(name string) string {
	return filepath.Join("..", "..", "..", "..", "specs", "protocol", "v1", "examples", name)
}

func firstEntry(t *testing.T, doc map[string]any) map[string]any {
	t.Helper()
	functions, ok := doc["functions"].([]any)
	if !ok || len(functions) != 1 {
		t.Fatal("reference Manifest must contain exactly one function")
	}
	return object(t, functions[0])
}

func functionDefinition(t *testing.T, entry map[string]any) map[string]any {
	t.Helper()
	return object(t, entry["functionDefinition"])
}

func fields(t *testing.T, definition map[string]any) []any {
	t.Helper()
	values, ok := definition["fields"].([]any)
	if !ok {
		t.Fatal("reference Function Definition has invalid fields")
	}
	return values
}

func object(t *testing.T, value any) map[string]any {
	t.Helper()
	object, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("unexpected JSON object representation %T", value)
	}
	return object
}

type recordingCapabilities struct {
	identities       []authfunction.Identity
	credentials      []authfunction.Credential
	transactionCalls int
	commits          int
}

func (c *recordingCapabilities) CreateIdentity(ctx context.Context, identity authfunction.Identity) (authfunction.IdentityRef, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	c.identities = append(c.identities, copyIdentity(identity))
	return authfunction.IdentityRef("identity-direct"), nil
}

func (c *recordingCapabilities) WithinTransaction(ctx context.Context, fn func(context.Context, authfunction.TransactionStore) error) error {
	c.transactionCalls++
	stage := &recordingTransaction{}
	if err := fn(ctx, stage); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	c.identities = append(c.identities, stage.identities...)
	c.credentials = append(c.credentials, stage.credentials...)
	c.commits++
	return nil
}

type recordingTransaction struct {
	identities  []authfunction.Identity
	credentials []authfunction.Credential
}

func (t *recordingTransaction) CreateIdentity(ctx context.Context, identity authfunction.Identity) (authfunction.IdentityRef, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	t.identities = append(t.identities, copyIdentity(identity))
	return authfunction.IdentityRef("identity-transaction"), nil
}

func (t *recordingTransaction) StoreCredential(ctx context.Context, _ authfunction.IdentityRef, credential authfunction.Credential) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	t.credentials = append(t.credentials, credential)
	return nil
}

func copyIdentity(identity authfunction.Identity) authfunction.Identity {
	copy := authfunction.Identity{
		Fields:       make(map[string]any, len(identity.Fields)),
		UniqueFields: append([]string(nil), identity.UniqueFields...),
	}
	for key, value := range identity.Fields {
		copy.Fields[key] = value
	}
	return copy
}

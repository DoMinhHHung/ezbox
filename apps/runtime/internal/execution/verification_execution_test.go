package execution

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/DoMinhHHung/beebox/apps/runtime/internal/manifest"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/plan"
	authfunction "github.com/DoMinhHHung/beebox/functions/auth"
)

var runtimeVerificationKey = []byte("0123456789abcdef0123456789abcdef")

func TestValidatedPasswordlessVerifiedSignupExecutesAtomically(t *testing.T) {
	data := passwordlessVerifiedManifest(t)
	validator := newExecutionValidator(t)
	canonical, err := validator.ParseAndValidate(data)
	if err != nil {
		t.Fatalf("validate passwordless verified Manifest: %v", err)
	}
	runtimePlan := plan.Build(canonical)

	capabilities := &verificationExecutionCapabilities{}
	executor := New(runtimePlan, authfunction.Dependencies{
		Transactions:    capabilities,
		Emails:          capabilities,
		VerificationKey: runtimeVerificationKey,
	})
	result, err := executor.Execute(
		context.Background(),
		"signup",
		map[string]any{"email": "passwordless-runtime@example.com"},
	)
	if err != nil {
		t.Fatalf("execute passwordless verified signup: %v", err)
	}
	if capabilities.transactionCalls != 1 || capabilities.commits != 1 {
		t.Fatalf("transaction calls/commits = %d/%d, want 1/1", capabilities.transactionCalls, capabilities.commits)
	}
	if len(capabilities.identities) != 1 || len(capabilities.challenges) != 1 {
		t.Fatalf("committed identity/challenge counts = %d/%d, want 1/1", len(capabilities.identities), len(capabilities.challenges))
	}
	if len(capabilities.credentials) != 0 {
		t.Fatal("passwordless verified Runtime execution invented a credential")
	}
	if len(capabilities.messages) != 1 || capabilities.emailBeforeCommit {
		t.Fatal("passwordless verified email was not submitted strictly after commit")
	}
	if result.Verification == nil || result.Verification.ChallengeID != capabilities.challenges[0].ChallengeID {
		t.Fatal("Runtime result lost opaque verified-signup challenge correlation")
	}
}

func TestCompileSignupRejectsUnsupportedVerificationMethodExplicitly(t *testing.T) {
	planned := plan.Function{
		Name:                 "unsupported-verification",
		Kind:                 "beebox.auth.signup",
		RequiredCapabilities: []string{"beebox.store.identity", "beebox.store.verification", "beebox.email.sender", "beebox.transaction"},
		Verification: &manifest.Verification{
			Method:      "sms_otp",
			Field:       "email",
			TTLSeconds:  manifest.CanonicalInteger("600"),
			MaxAttempts: manifest.CanonicalInteger("5"),
		},
	}
	_, err := compileSignup(planned)
	var unsupported *authfunction.UnsupportedExecutionError
	if !errors.As(err, &unsupported) || !strings.Contains(unsupported.Feature, "sms_otp") {
		t.Fatalf("unsupported verification compile error = %v", err)
	}
}

func passwordlessVerifiedManifest(t *testing.T) []byte {
	t.Helper()
	data, err := json.Marshal(readVerifiedManifestObject(t))
	if err != nil {
		t.Fatalf("encode passwordless verified Manifest: %v", err)
	}
	return data
}

func readVerifiedManifestObject(t *testing.T) map[string]any {
	t.Helper()
	data, err := osReadFile(protocolFixture("auth-signup-manifest.json"))
	if err != nil {
		t.Fatalf("read canonical verified signup Manifest: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("decode canonical verified signup Manifest: %v", err)
	}
	entry := firstEntry(t, doc)
	definition := functionDefinition(t, entry)
	values := fields(t, definition)
	filtered := make([]any, 0, len(values)-1)
	for _, value := range values {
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

// osReadFile exists only to keep the verified test helper easy to override in
// compiler diagnostics without changing production code.
var osReadFile = func(path string) ([]byte, error) {
	return os.ReadFile(path)
}

type verificationExecutionCapabilities struct {
	identities       []authfunction.Identity
	credentials      []authfunction.Credential
	challenges       []authfunction.VerificationChallenge
	messages         []authfunction.EmailMessage
	transactionCalls int
	commits          int
	emailBeforeCommit bool
}

func (c *verificationExecutionCapabilities) WithinTransaction(
	ctx context.Context,
	fn func(context.Context, authfunction.TransactionStore) error,
) error {
	c.transactionCalls++
	stage := &verificationExecutionTransaction{}
	if err := fn(ctx, stage); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	c.identities = append(c.identities, stage.identities...)
	c.credentials = append(c.credentials, stage.credentials...)
	c.challenges = append(c.challenges, stage.challenges...)
	c.commits++
	return nil
}

func (c *verificationExecutionCapabilities) Submit(ctx context.Context, message authfunction.EmailMessage) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.commits == 0 {
		c.emailBeforeCommit = true
	}
	c.messages = append(c.messages, message)
	return nil
}

type verificationExecutionTransaction struct {
	identities  []authfunction.Identity
	credentials []authfunction.Credential
	challenges  []authfunction.VerificationChallenge
}

func (t *verificationExecutionTransaction) CreateIdentity(
	ctx context.Context,
	identity authfunction.Identity,
) (authfunction.IdentityRef, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	t.identities = append(t.identities, copyIdentity(identity))
	return authfunction.IdentityRef("runtime-identity-subject"), nil
}

func (t *verificationExecutionTransaction) StoreCredential(
	ctx context.Context,
	_ authfunction.IdentityRef,
	credential authfunction.Credential,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	t.credentials = append(t.credentials, credential)
	return nil
}

func (t *verificationExecutionTransaction) CreateVerificationChallenge(
	ctx context.Context,
	challenge authfunction.VerificationChallenge,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	copy := challenge
	copy.Verifier = append([]byte(nil), challenge.Verifier...)
	if challenge.TTLSeconds != nil {
		copy.TTLSeconds = new(big.Int).Set(challenge.TTLSeconds)
	}
	if challenge.MaxAttempts != nil {
		copy.MaxAttempts = new(big.Int).Set(challenge.MaxAttempts)
	}
	t.challenges = append(t.challenges, copy)
	return nil
}

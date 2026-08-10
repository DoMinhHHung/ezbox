package invocation

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/DoMinhHHung/beebox/apps/runtime/internal/manifest"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/plan"
	auth "github.com/DoMinhHHung/beebox/functions/auth"
)

func TestInvocationBridgeDoesNotSerializeActualCredentialHash(t *testing.T) {
	function := signupFunction("signup", []manifest.Field{
		generatedIDField(),
		{
			Name:      "password",
			Type:      "password",
			Required:  true,
			Sensitive: true,
			Security:  &manifest.Security{Hash: manifest.Hash{Algorithm: "argon2id"}},
		},
	}, nil, []string{"beebox.store.identity", "beebox.store.credential", "beebox.transaction"})
	store := &credentialLeakStore{}
	handler := mustHandler(t, plan.Plan{ManifestVersion: manifest.ManifestVersionV1, Functions: []plan.Function{function}}, auth.Dependencies{
		Transactions: store,
	})

	const rawPassword = "SECRET-RAW-PASSWORD-CREDENTIAL-TEST"
	data := handle(t, handler, `{"protocolVersion":"beebox.invocation/v1","operation":"invoke","function":"signup","input":{"password":"`+rawPassword+`"}}`)
	assertErrorCode(t, data, CodeInternalError)

	if store.credential.Encoded == "" {
		t.Fatal("maintained credential hash was not captured")
	}
	if store.credential.Encoded == rawPassword {
		t.Fatal("captured credential material unexpectedly equals the raw password")
	}
	for _, secret := range []string{
		store.credential.Encoded,
		credentialHashProviderSentinel,
		rawPassword,
		"credential provider rejected",
	} {
		if bytes.Contains(data, []byte(secret)) {
			t.Fatalf("Invocation response leaked credential material %q: %s", secret, data)
		}
	}
	assertNoSerializedResult(t, data)
}

func TestInvocationBridgeDoesNotSerializeActualVerificationVerifier(t *testing.T) {
	function := verifiedSignupFunction("signup")
	store := &verifierLeakStore{}
	sender := &captureEmailSender{}
	verificationKey := []byte("SECRET-VERIFICATION-KEY-MATERIAL-123456")
	handler := mustHandler(t, plan.Plan{ManifestVersion: manifest.ManifestVersionV1, Functions: []plan.Function{function}}, auth.Dependencies{
		Transactions:    store,
		Emails:          sender,
		VerificationKey: verificationKey,
	})

	const rawPassword = "SECRET-RAW-PASSWORD-VERIFIER-TEST"
	data := handle(t, handler, `{"protocolVersion":"beebox.invocation/v1","operation":"invoke","function":"signup","input":{"email":"verifier@example.com","password":"`+rawPassword+`"}}`)
	assertErrorCode(t, data, CodeInternalError)

	if len(store.challenge.Verifier) == 0 {
		t.Fatal("maintained verification verifier was not captured")
	}
	verifierText := base64.RawStdEncoding.EncodeToString(store.challenge.Verifier)
	if verifierText == "" {
		t.Fatal("encoded captured verification verifier is empty")
	}
	for _, secret := range []string{
		verifierText,
		verifierMaterialProviderSentinel,
		string(verificationKey),
		rawPassword,
		"verification provider rejected",
		"Your BeeBox verification code is",
	} {
		if bytes.Contains(data, []byte(secret)) {
			t.Fatalf("Invocation response leaked verification material %q: %s", secret, data)
		}
	}
	if len(sender.messages) != 0 {
		t.Fatalf("EmailSender calls = %d, want 0 after pre-commit verification persistence failure", len(sender.messages))
	}
	assertNoSerializedResult(t, data)
}

const (
	credentialHashProviderSentinel    = "SECRET-CREDENTIAL-HASH-PROVIDER"
	verifierMaterialProviderSentinel = "SECRET-VERIFIER-MATERIAL-PROVIDER"
)

type credentialLeakStore struct {
	credential auth.Credential
}

func (s *credentialLeakStore) CreateIdentity(context.Context, auth.Identity) (auth.IdentityRef, error) {
	return auth.IdentityRef("identity-credential-leak-test"), nil
}

func (s *credentialLeakStore) StoreCredential(_ context.Context, _ auth.IdentityRef, credential auth.Credential) error {
	s.credential = credential
	return fmt.Errorf(
		"credential provider rejected derived material %s: %s",
		credential.Encoded,
		credentialHashProviderSentinel,
	)
}

func (s *credentialLeakStore) WithinTransaction(ctx context.Context, fn func(context.Context, auth.TransactionStore) error) error {
	return fn(ctx, s)
}

type verifierLeakStore struct {
	challenge auth.VerificationChallenge
}

func (s *verifierLeakStore) CreateIdentity(context.Context, auth.Identity) (auth.IdentityRef, error) {
	return auth.IdentityRef("identity-verifier-leak-test"), nil
}

func (s *verifierLeakStore) StoreCredential(context.Context, auth.IdentityRef, auth.Credential) error {
	return nil
}

func (s *verifierLeakStore) CreateVerificationChallenge(_ context.Context, challenge auth.VerificationChallenge) error {
	s.challenge = challenge
	encoded := base64.RawStdEncoding.EncodeToString(challenge.Verifier)
	return fmt.Errorf(
		"verification provider rejected verifier %s: %s",
		encoded,
		verifierMaterialProviderSentinel,
	)
}

func (s *verifierLeakStore) WithinTransaction(ctx context.Context, fn func(context.Context, auth.TransactionStore) error) error {
	return fn(ctx, s)
}

func assertNoSerializedResult(t *testing.T, data []byte) {
	t.Helper()
	var document map[string]json.RawMessage
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatalf("decode Invocation response document: %v", err)
	}
	if _, exists := document["result"]; exists {
		t.Fatalf("pre-commit failure unexpectedly serialized a result: %s", data)
	}
}

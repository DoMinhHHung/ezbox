package invocation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/DoMinhHHung/beebox/apps/runtime/internal/execution"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/manifest"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/plan"
	auth "github.com/DoMinhHHung/beebox/functions/auth"
)

func TestCodecRejectsInvalidInvocationRequests(t *testing.T) {
	codec := mustCodec(t)
	tests := []struct {
		name string
		doc  string
	}{
		{"malformed JSON", `{"protocolVersion":`},
		{"unsupported version", `{"protocolVersion":"beebox.invocation/v2","operation":"invoke","function":"signup","input":{}}`},
		{"latest version alias", `{"protocolVersion":"beebox.invocation/latest","operation":"invoke","function":"signup","input":{}}`},
		{"unknown operation", `{"protocolVersion":"beebox.invocation/v1","operation":"execute","function":"signup","input":{}}`},
		{"unknown envelope field", `{"protocolVersion":"beebox.invocation/v1","operation":"invoke","function":"signup","input":{},"providerId":"postgres-main"}`},
		{"missing function", `{"protocolVersion":"beebox.invocation/v1","operation":"invoke","input":{}}`},
		{"malformed function", `{"protocolVersion":"beebox.invocation/v1","operation":"invoke","function":"9 bad","input":{}}`},
		{"mixed operation payload", `{"protocolVersion":"beebox.invocation/v1","operation":"invoke","function":"signup","input":{},"verification":{"method":"email_otp","challengeId":"c","candidate":"1"}}`},
		{"verification provider field", `{"protocolVersion":"beebox.invocation/v1","operation":"verify","function":"signup","verification":{"method":"email_otp","challengeId":"c","candidate":"1","providerId":"postgres-main"}}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := codec.ParseRequest([]byte(tt.doc)); err == nil {
				t.Fatal("expected request rejection")
			}
		})
	}

	_, err := codec.ParseRequest([]byte(`{"protocolVersion":"beebox.invocation/v2","operation":"invoke","function":"signup","input":{}}`))
	var version *UnsupportedVersionError
	if !errors.As(err, &version) || version.Value != "beebox.invocation/v2" {
		t.Fatalf("unsupported version error = %T %v", err, err)
	}
}

func TestInvocationBridgeSignupSuccessFiltersSensitiveFields(t *testing.T) {
	function := signupFunction("signup", []manifest.Field{
		generatedIDField(),
		{Name: "displayName", Type: "string", Required: true, Sensitive: false},
		{Name: "secretNote", Type: "string", Required: true, Sensitive: true},
	}, nil, []string{"beebox.store.identity"})
	store := newMemoryStore()
	handler := mustHandler(t, plan.Plan{ManifestVersion: manifest.ManifestVersionV1, Functions: []plan.Function{function}}, auth.Dependencies{Identities: store})

	data := handle(t, handler, `{
		"protocolVersion":"beebox.invocation/v1",
		"operation":"invoke",
		"function":"signup",
		"input":{"displayName":"Alice","secretNote":"SECRET-PASSWORD"}
	}`)
	response := decodeResponse(t, data)
	if response.Error != nil || !response.OK {
		t.Fatalf("signup response = %#v", response)
	}
	result := response.Result.(map[string]any)
	identity := result["identity"].(map[string]any)
	if identity["displayName"] != "Alice" || identity["id"] == "" {
		t.Fatalf("public identity = %#v", identity)
	}
	if _, ok := identity["secretNote"]; ok {
		t.Fatal("sensitive field escaped Invocation success result")
	}
	if bytes.Contains(data, []byte("SECRET-PASSWORD")) {
		t.Fatal("sensitive input escaped serialized response")
	}
}

func TestInvocationBridgeNeverReturnsPassword(t *testing.T) {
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
	store := newMemoryStore()
	handler := mustHandler(t, plan.Plan{ManifestVersion: manifest.ManifestVersionV1, Functions: []plan.Function{function}}, auth.Dependencies{Transactions: store})

	data := handle(t, handler, `{"protocolVersion":"beebox.invocation/v1","operation":"invoke","function":"signup","input":{"password":"SECRET-PASSWORD-12345"}}`)
	if bytes.Contains(data, []byte("SECRET-PASSWORD-12345")) || bytes.Contains(data, []byte("argon2")) {
		t.Fatalf("password/credential material escaped response: %s", data)
	}
	response := decodeResponse(t, data)
	if !response.OK {
		t.Fatalf("password signup failed: %#v", response)
	}
}

func TestInvocationBridgePreservesExactIntegerInputAndOutput(t *testing.T) {
	function := signupFunction("signup", []manifest.Field{
		generatedIDField(),
		{Name: "revision", Type: "integer", Required: true, Sensitive: false},
	}, nil, []string{"beebox.store.identity"})
	store := newMemoryStore()
	handler := mustHandler(t, plan.Plan{ManifestVersion: manifest.ManifestVersionV1, Functions: []plan.Function{function}}, auth.Dependencies{Identities: store})
	const exact = "900719925474099312345678901234567890123456789"

	data := handle(t, handler, `{"protocolVersion":"beebox.invocation/v1","operation":"invoke","function":"signup","input":{"revision":`+exact+`}}`)
	var raw map[string]any
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&raw); err != nil {
		t.Fatalf("decode exact-integer response: %v", err)
	}
	result := raw["result"].(map[string]any)
	identity := result["identity"].(map[string]any)
	number, ok := identity["revision"].(json.Number)
	if !ok || number.String() != exact {
		t.Fatalf("exact integer response = %T %v, want %s", identity["revision"], identity["revision"], exact)
	}
	stored, ok := store.identities[0].Fields["revision"].(*big.Int)
	if !ok || stored.String() != exact {
		t.Fatalf("maintained integer = %T %v, want %s", store.identities[0].Fields["revision"], store.identities[0].Fields["revision"], exact)
	}

	fractional := handle(t, handler, `{"protocolVersion":"beebox.invocation/v1","operation":"invoke","function":"signup","input":{"revision":1.5}}`)
	assertErrorCode(t, fractional, CodeInvalidRequest)
}

func TestInvocationBridgeMapsInputAndIdentityErrors(t *testing.T) {
	function := signupFunction("signup", []manifest.Field{
		generatedIDField(),
		{Name: "email", Type: "email", Required: true, Unique: true, Sensitive: true},
	}, nil, []string{"beebox.store.identity"})
	store := newMemoryStore()
	handler := mustHandler(t, plan.Plan{ManifestVersion: manifest.ManifestVersionV1, Functions: []plan.Function{function}}, auth.Dependencies{Identities: store})

	missing := handle(t, handler, `{"protocolVersion":"beebox.invocation/v1","operation":"invoke","function":"signup","input":{}}`)
	response := decodeResponse(t, missing)
	if response.Error == nil || response.Error.Code != CodeInvalidRequest || len(response.Error.Issues) != 1 || response.Error.Issues[0].Reason != "required" {
		t.Fatalf("missing-field response = %#v", response)
	}

	wrongType := handle(t, handler, `{"protocolVersion":"beebox.invocation/v1","operation":"invoke","function":"signup","input":{"email":12}}`)
	response = decodeResponse(t, wrongType)
	if response.Error == nil || len(response.Error.Issues) != 1 || response.Error.Issues[0].Reason != "invalid_type" {
		t.Fatalf("invalid-type response = %#v", response)
	}

	unknown := handle(t, handler, `{"protocolVersion":"beebox.invocation/v1","operation":"invoke","function":"signup","input":{"email":"a@example.com","extra":"x"}}`)
	response = decodeResponse(t, unknown)
	if response.Error == nil || len(response.Error.Issues) != 1 || response.Error.Issues[0].Reason != "unknown_field" {
		t.Fatalf("unknown-field response = %#v", response)
	}

	first := handle(t, handler, `{"protocolVersion":"beebox.invocation/v1","operation":"invoke","function":"signup","input":{"email":"same@example.com"}}`)
	if !decodeResponse(t, first).OK {
		t.Fatalf("first identity creation failed: %s", first)
	}
	conflict := handle(t, handler, `{"protocolVersion":"beebox.invocation/v1","operation":"invoke","function":"signup","input":{"email":"same@example.com"}}`)
	response = decodeResponse(t, conflict)
	if response.Error == nil || response.Error.Code != CodeIdentityConflict || response.Error.Field != "email" {
		t.Fatalf("identity conflict response = %#v", response)
	}
	if bytes.Contains(conflict, []byte("same@example.com")) {
		t.Fatal("identity conflict leaked conflicting value")
	}
}

func TestInvocationBridgeDistinguishesFunctionAndOperationSupport(t *testing.T) {
	noVerification := signupFunction("signupBasic", []manifest.Field{generatedIDField()}, nil, []string{"beebox.store.identity"})
	crud := plan.Function{Name: "article", Kind: "beebox.crud.entity", FunctionSpecVersion: manifest.FunctionVersionV1}
	runtimePlan := plan.Plan{ManifestVersion: manifest.ManifestVersionV1, Functions: []plan.Function{noVerification, crud}}
	handler := mustHandler(t, runtimePlan, auth.Dependencies{Identities: newMemoryStore()})

	assertErrorCode(t, handle(t, handler, `{"protocolVersion":"beebox.invocation/v1","operation":"invoke","function":"missing","input":{}}`), CodeFunctionNotFound)
	assertErrorCode(t, handle(t, handler, `{"protocolVersion":"beebox.invocation/v1","operation":"invoke","function":"article","input":{}}`), CodeUnsupportedFunction)
	assertErrorCode(t, handle(t, handler, `{"protocolVersion":"beebox.invocation/v1","operation":"verify","function":"signupBasic","verification":{"method":"email_otp","challengeId":"c","candidate":"1"}}`), CodeUnsupportedOperation)
}

func TestInvocationBridgeVerificationLifecycleMappings(t *testing.T) {
	function := verifiedSignupFunction("signup")
	tests := []struct {
		name    string
		outcome auth.VerificationAttemptOutcome
		code    string
		ok      bool
	}{
		{"success", auth.VerificationAttemptSucceeded, "", true},
		{"invalid", auth.VerificationAttemptInvalid, CodeVerificationInvalid, false},
		{"expired", auth.VerificationAttemptExpired, CodeVerificationExpired, false},
		{"exhausted", auth.VerificationAttemptExhausted, CodeVerificationExhausted, false},
		{"consumed", auth.VerificationAttemptConsumed, CodeVerificationConsumed, false},
		{"not found", auth.VerificationAttemptNotFound, CodeVerificationChallengeNotFound, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := &outcomeVerificationStore{outcome: tt.outcome}
			handler := mustHandler(t, plan.Plan{ManifestVersion: manifest.ManifestVersionV1, Functions: []plan.Function{function}}, auth.Dependencies{
				Verifications:   store,
				VerificationKey: bytes.Repeat([]byte{7}, 32),
			})
			data := handle(t, handler, `{"protocolVersion":"beebox.invocation/v1","operation":"verify","function":"signup","verification":{"method":"email_otp","challengeId":"challenge-1","candidate":"not-six-digits"}}`)
			response := decodeResponse(t, data)
			if response.OK != tt.ok {
				t.Fatalf("verification response = %#v", response)
			}
			if tt.ok {
				result := response.Result.(map[string]any)
				if result["challengeId"] != "challenge-1" {
					t.Fatalf("verification success result = %#v", result)
				}
			} else if response.Error == nil || response.Error.Code != tt.code {
				t.Fatalf("verification error = %#v, want %s", response.Error, tt.code)
			}
			if store.calls != 1 {
				t.Fatalf("verification store calls = %d, want 1", store.calls)
			}
		})
	}
}

func TestInvocationBridgePostCommitDispatchFailurePreservesDurableResult(t *testing.T) {
	function := verifiedSignupFunction("signup")
	store := newMemoryStore()
	sender := &captureEmailSender{err: errors.New("SECRET-GMAIL-APP-PASSWORD SECRET-SMTP-RESPONSE")}
	verificationKey := []byte("SECRET-VERIFIER-KEY-0123456789-ABCDE")
	handler := mustHandler(t, plan.Plan{ManifestVersion: manifest.ManifestVersionV1, Functions: []plan.Function{function}}, auth.Dependencies{
		Transactions:    store,
		Emails:          sender,
		VerificationKey: verificationKey,
	})
	const password = "SECRET-PASSWORD-EXAMPLE"
	data := handle(t, handler, `{"protocolVersion":"beebox.invocation/v1","operation":"invoke","function":"signup","input":{"email":"sensitive@example.com","password":"`+password+`"}}`)
	response := decodeResponse(t, data)
	if response.OK || response.Error == nil || response.Error.Code != CodeVerificationDispatchFailed {
		t.Fatalf("dispatch failure response = %#v", response)
	}
	result := response.Result.(map[string]any)
	identity := result["identity"].(map[string]any)
	if _, ok := identity["email"]; ok {
		t.Fatal("sensitive email escaped partial durable result")
	}
	if _, ok := identity["password"]; ok {
		t.Fatal("password escaped partial durable result")
	}
	verification := result["verification"].(map[string]any)
	if verification["challengeId"] == "" {
		t.Fatalf("dispatch failure lost durable challenge correlation: %#v", result)
	}
	if len(store.identities) != 1 || len(store.challenges) != 1 {
		t.Fatalf("durable state identity/challenge = %d/%d, want 1/1", len(store.identities), len(store.challenges))
	}
	if len(sender.messages) != 1 {
		t.Fatalf("EmailSender calls = %d, want 1", len(sender.messages))
	}
	otp := extractOTP(t, sender.messages[0].Body)
	for _, secret := range []string{password, otp, string(verificationKey), "SECRET-GMAIL-APP-PASSWORD", "SECRET-SMTP-RESPONSE", "sensitive@example.com"} {
		if bytes.Contains(data, []byte(secret)) {
			t.Fatalf("dispatch response leaked secret %q: %s", secret, data)
		}
	}
}

func TestInvocationBridgeSanitizesUnknownExecutionErrors(t *testing.T) {
	function := signupFunction("signup", []manifest.Field{generatedIDField()}, nil, []string{"beebox.store.identity"})
	handler := mustHandler(t, plan.Plan{ManifestVersion: manifest.ManifestVersionV1, Functions: []plan.Function{function}}, auth.Dependencies{
		Identities: failingIdentityStore{err: errors.New("SECRET-DB-DSN beebox_auth_identities postgres.Error")},
	})
	data := handle(t, handler, `{"protocolVersion":"beebox.invocation/v1","operation":"invoke","function":"signup","input":{}}`)
	assertErrorCode(t, data, CodeInternalError)
	for _, sentinel := range []string{"SECRET-DB-DSN", "beebox_auth_identities", "postgres.Error"} {
		if bytes.Contains(data, []byte(sentinel)) {
			t.Fatalf("internal error leaked %q: %s", sentinel, data)
		}
	}
}

func TestInvalidEnvelopeMapsToPublicInvalidRequest(t *testing.T) {
	function := signupFunction("signup", []manifest.Field{generatedIDField()}, nil, []string{"beebox.store.identity"})
	handler := mustHandler(t, plan.Plan{ManifestVersion: manifest.ManifestVersionV1, Functions: []plan.Function{function}}, auth.Dependencies{Identities: newMemoryStore()})
	data := handle(t, handler, `{"protocolVersion":"beebox.invocation/v1","operation":"invoke","function":"signup","input":{},"smtpHost":"SECRET-GMAIL"}`)
	assertErrorCode(t, data, CodeInvalidRequest)
	if bytes.Contains(data, []byte("SECRET-GMAIL")) {
		t.Fatal("invalid envelope echoed rejected provider value")
	}
}

func mustCodec(t *testing.T) *Codec {
	t.Helper()
	codec, err := NewCodec()
	if err != nil {
		t.Fatalf("construct Invocation codec: %v", err)
	}
	return codec
}

func mustHandler(t *testing.T, runtimePlan plan.Plan, dependencies auth.Dependencies) *Handler {
	t.Helper()
	executor := execution.New(runtimePlan, dependencies)
	handler, err := NewHandler(runtimePlan, executor)
	if err != nil {
		t.Fatalf("construct Invocation handler: %v", err)
	}
	return handler
}

func handle(t *testing.T, handler *Handler, document string) []byte {
	t.Helper()
	data, err := handler.HandleJSON(context.Background(), []byte(document))
	if err != nil {
		t.Fatalf("handle Invocation document: %v", err)
	}
	return data
}

func decodeResponse(t *testing.T, data []byte) Response {
	t.Helper()
	var raw struct {
		ProtocolVersion string         `json:"protocolVersion"`
		OK              bool           `json:"ok"`
		Result          map[string]any `json:"result"`
		Error           *ProtocolError `json:"error"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&raw); err != nil {
		t.Fatalf("decode Invocation response: %v", err)
	}
	return Response{ProtocolVersion: raw.ProtocolVersion, OK: raw.OK, Result: raw.Result, Error: raw.Error}
}

func assertErrorCode(t *testing.T, data []byte, code string) {
	t.Helper()
	response := decodeResponse(t, data)
	if response.OK || response.Error == nil || response.Error.Code != code {
		t.Fatalf("Invocation response = %#v, want error code %s", response, code)
	}
}

func signupFunction(name string, fields []manifest.Field, verification *manifest.Verification, capabilities []string) plan.Function {
	return plan.Function{
		Name:                 name,
		Kind:                 "beebox.auth.signup",
		FunctionSpecVersion:  manifest.FunctionVersionV1,
		Fields:               fields,
		Verification:         verification,
		RequiredCapabilities: capabilities,
	}
}

func verifiedSignupFunction(name string) plan.Function {
	verification := &manifest.Verification{
		Method:      "email_otp",
		Field:       "email",
		TTLSeconds:  manifest.CanonicalInteger("600"),
		MaxAttempts: manifest.CanonicalInteger("5"),
	}
	return signupFunction(name, []manifest.Field{
		generatedIDField(),
		{Name: "email", Type: "email", Required: true, Unique: true, Sensitive: true},
		{
			Name:      "password",
			Type:      "password",
			Required:  true,
			Sensitive: true,
			Security:  &manifest.Security{Hash: manifest.Hash{Algorithm: "argon2id"}},
		},
		{
			Name:      "status",
			Type:      "enum",
			Required:  false,
			Sensitive: false,
			Default:   "pending_verification",
			Enum:      &manifest.EnumDefinition{Values: []string{"pending_verification", "active"}},
		},
	}, verification, []string{
		"beebox.store.identity",
		"beebox.store.credential",
		"beebox.store.verification",
		"beebox.email.sender",
		"beebox.transaction",
	})
}

func generatedIDField() manifest.Field {
	return manifest.Field{
		Name:      "id",
		Type:      "id",
		Required:  false,
		Generated: manifest.Generation{Strategy: "uuidv7"},
		Unique:    true,
		Sensitive: false,
	}
}

type memoryStore struct {
	identities []auth.Identity
	unique     map[string]struct{}
	challenges map[string]auth.VerificationChallenge
}

func newMemoryStore() *memoryStore {
	return &memoryStore{unique: make(map[string]struct{}), challenges: make(map[string]auth.VerificationChallenge)}
}

func (s *memoryStore) CreateIdentity(_ context.Context, identity auth.Identity) (auth.IdentityRef, error) {
	for _, field := range identity.UniqueFields {
		value, ok := identity.Fields[field]
		if !ok {
			continue
		}
		key := field + "\x00" + fmt.Sprint(value)
		if _, exists := s.unique[key]; exists {
			return "", &auth.IdentityConflictError{Field: field}
		}
	}
	for _, field := range identity.UniqueFields {
		if value, ok := identity.Fields[field]; ok {
			s.unique[field+"\x00"+fmt.Sprint(value)] = struct{}{}
		}
	}
	s.identities = append(s.identities, identity)
	return auth.IdentityRef(fmt.Sprintf("identity-%d", len(s.identities))), nil
}

func (s *memoryStore) StoreCredential(context.Context, auth.IdentityRef, auth.Credential) error {
	return nil
}

func (s *memoryStore) CreateVerificationChallenge(_ context.Context, challenge auth.VerificationChallenge) error {
	s.challenges[challenge.ChallengeID] = challenge
	return nil
}

func (s *memoryStore) WithinTransaction(ctx context.Context, fn func(context.Context, auth.TransactionStore) error) error {
	return fn(ctx, s)
}

type failingIdentityStore struct {
	err error
}

func (s failingIdentityStore) CreateIdentity(context.Context, auth.Identity) (auth.IdentityRef, error) {
	return "", s.err
}

type captureEmailSender struct {
	err      error
	messages []auth.EmailMessage
}

func (s *captureEmailSender) Submit(_ context.Context, message auth.EmailMessage) error {
	s.messages = append(s.messages, message)
	return s.err
}

type outcomeVerificationStore struct {
	outcome auth.VerificationAttemptOutcome
	calls   int
}

func (s *outcomeVerificationStore) ApplyVerificationAttempt(_ context.Context, _ auth.VerificationAttempt) (auth.VerificationAttemptResult, error) {
	s.calls++
	return auth.VerificationAttemptResult{Outcome: s.outcome}, nil
}

func extractOTP(t *testing.T, body string) string {
	t.Helper()
	const prefix = "Your BeeBox verification code is "
	if !strings.HasPrefix(body, prefix) || !strings.HasSuffix(body, ".") {
		t.Fatalf("unexpected verification email body %q", body)
	}
	return strings.TrimSuffix(strings.TrimPrefix(body, prefix), ".")
}

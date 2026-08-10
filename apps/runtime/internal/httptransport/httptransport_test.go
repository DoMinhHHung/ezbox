package httptransport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/DoMinhHHung/beebox/apps/runtime/internal/execution"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/invocation"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/manifest"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/plan"
	auth "github.com/DoMinhHHung/beebox/functions/auth"
)

func TestHTTPInvocationSuccessAndSemanticFailureUse200(t *testing.T) {
	store := newMemoryStore()
	function := basicSignupFunction("signup", []manifest.Field{
		generatedIDField(),
		{Name: "email", Type: "email", Required: true, Unique: true, Sensitive: true},
	})
	server := httptest.NewServer(mustTransport(t, plan.Plan{ManifestVersion: manifest.ManifestVersionV1, Functions: []plan.Function{function}}, auth.Dependencies{Identities: store}))
	defer server.Close()

	first := postInvocation(t, server.URL, `{"protocolVersion":"beebox.invocation/v1","operation":"invoke","function":"signup","input":{"email":"alice@example.com"}}`)
	if first.StatusCode != http.StatusOK {
		t.Fatalf("signup HTTP status = %d, want 200", first.StatusCode)
	}
	firstBody := readBody(t, first)
	var success invocation.Response
	if err := json.Unmarshal(firstBody, &success); err != nil || !success.OK {
		t.Fatalf("signup response = %s, err=%v", firstBody, err)
	}
	if bytes.Contains(firstBody, []byte("alice@example.com")) {
		t.Fatalf("sensitive email leaked in HTTP response: %s", firstBody)
	}

	conflict := postInvocation(t, server.URL, `{"protocolVersion":"beebox.invocation/v1","operation":"invoke","function":"signup","input":{"email":"alice@example.com"}}`)
	if conflict.StatusCode != http.StatusOK {
		t.Fatalf("identity conflict HTTP status = %d, want 200", conflict.StatusCode)
	}
	assertInvocationError(t, readBody(t, conflict), invocation.CodeIdentityConflict)
}

func TestHTTPMalformedInvocationRemainsSemanticInvalidRequest(t *testing.T) {
	server := httptest.NewServer(mustTransport(t, plan.Plan{ManifestVersion: manifest.ManifestVersionV1, Functions: []plan.Function{basicSignupFunction("signup", []manifest.Field{generatedIDField()})}}, auth.Dependencies{Identities: newMemoryStore()}))
	defer server.Close()

	response := postInvocation(t, server.URL, `{"protocolVersion":`)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("malformed Invocation HTTP status = %d, want 200", response.StatusCode)
	}
	assertInvocationError(t, readBody(t, response), invocation.CodeInvalidRequest)
}

func TestHTTPTransportOnlyFailuresDoNotInvoke(t *testing.T) {
	store := newMemoryStore()
	server := httptest.NewServer(mustTransport(t, plan.Plan{ManifestVersion: manifest.ManifestVersionV1, Functions: []plan.Function{basicSignupFunction("signup", []manifest.Field{generatedIDField()})}}, auth.Dependencies{Identities: store}))
	defer server.Close()

	response := doRequest(t, http.MethodGet, server.URL+"/invocations", "", "")
	if response.StatusCode != http.StatusMethodNotAllowed || response.Header.Get("Allow") != http.MethodPost {
		t.Fatalf("GET /invocations status/Allow = %d/%q", response.StatusCode, response.Header.Get("Allow"))
	}
	_ = readBody(t, response)

	response = doRequest(t, http.MethodPost, server.URL+"/invocations", "text/plain", `{"protocolVersion":"beebox.invocation/v1"}`)
	if response.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("unsupported media HTTP status = %d, want 415", response.StatusCode)
	}
	_ = readBody(t, response)

	response = doRequest(t, http.MethodPost, server.URL+"/invocations", "application/json", strings.Repeat("x", int(MaxInvocationBodyBytes)+1))
	if response.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized HTTP status = %d, want 413", response.StatusCode)
	}
	_ = readBody(t, response)

	response = doRequest(t, http.MethodPost, server.URL+"/unknown", "application/json", `{}`)
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown path HTTP status = %d, want 404", response.StatusCode)
	}
	_ = readBody(t, response)
	if len(store.identities) != 0 {
		t.Fatalf("transport-level rejection executed Invocation: identities=%d", len(store.identities))
	}
}

func TestHTTPAcceptsJSONMediaTypeParameters(t *testing.T) {
	server := httptest.NewServer(mustTransport(t, plan.Plan{ManifestVersion: manifest.ManifestVersionV1, Functions: []plan.Function{basicSignupFunction("signup", []manifest.Field{generatedIDField()})}}, auth.Dependencies{Identities: newMemoryStore()}))
	defer server.Close()
	response := doRequest(t, http.MethodPost, server.URL+"/invocations", "application/json; charset=utf-8", `{"protocolVersion":"beebox.invocation/v1","operation":"invoke","function":"signup","input":{}}`)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("JSON media type parameter status = %d, want 200", response.StatusCode)
	}
	_ = readBody(t, response)
}

func TestHTTPPreservesExactInteger(t *testing.T) {
	store := newMemoryStore()
	function := basicSignupFunction("signup", []manifest.Field{
		generatedIDField(),
		{Name: "revision", Type: "integer", Required: true, Sensitive: false},
	})
	server := httptest.NewServer(mustTransport(t, plan.Plan{ManifestVersion: manifest.ManifestVersionV1, Functions: []plan.Function{function}}, auth.Dependencies{Identities: store}))
	defer server.Close()
	const exact = "900719925474099312345678901234567890123456789"

	response := postInvocation(t, server.URL, `{"protocolVersion":"beebox.invocation/v1","operation":"invoke","function":"signup","input":{"revision":`+exact+`}}`)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("exact integer HTTP status = %d", response.StatusCode)
	}
	body := readBody(t, response)
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	var document map[string]any
	if err := decoder.Decode(&document); err != nil {
		t.Fatalf("decode exact integer response: %v", err)
	}
	identity := document["result"].(map[string]any)["identity"].(map[string]any)
	if number, ok := identity["revision"].(json.Number); !ok || number.String() != exact {
		t.Fatalf("HTTP exact integer result = %T %v", identity["revision"], identity["revision"])
	}
	stored, ok := store.identities[0].Fields["revision"].(*big.Int)
	if !ok || stored.String() != exact {
		t.Fatalf("maintained exact integer = %T %v", store.identities[0].Fields["revision"], store.identities[0].Fields["revision"])
	}
}

func TestHTTPVerificationLifecycleUses200(t *testing.T) {
	function := verifiedSignupFunction("signup")
	for _, tt := range []struct {
		name    string
		outcome auth.VerificationAttemptOutcome
		code    string
		ok      bool
	}{
		{name: "success", outcome: auth.VerificationAttemptSucceeded, ok: true},
		{name: "invalid", outcome: auth.VerificationAttemptInvalid, code: invocation.CodeVerificationInvalid},
		{name: "expired", outcome: auth.VerificationAttemptExpired, code: invocation.CodeVerificationExpired},
		{name: "consumed", outcome: auth.VerificationAttemptConsumed, code: invocation.CodeVerificationConsumed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(mustTransport(t, plan.Plan{ManifestVersion: manifest.ManifestVersionV1, Functions: []plan.Function{function}}, auth.Dependencies{
				Verifications:   &outcomeVerificationStore{outcome: tt.outcome},
				VerificationKey: bytes.Repeat([]byte{7}, 32),
			}))
			defer server.Close()
			response := postInvocation(t, server.URL, `{"protocolVersion":"beebox.invocation/v1","operation":"verify","function":"signup","verification":{"method":"email_otp","challengeId":"challenge-1","candidate":"SECRET-OTP-CANDIDATE"}}`)
			if response.StatusCode != http.StatusOK {
				t.Fatalf("verification HTTP status = %d, want 200", response.StatusCode)
			}
			body := readBody(t, response)
			if tt.ok {
				var semantic invocation.Response
				if err := json.Unmarshal(body, &semantic); err != nil || !semantic.OK {
					t.Fatalf("verification success response = %s, err=%v", body, err)
				}
			} else {
				assertInvocationError(t, body, tt.code)
			}
			if bytes.Contains(body, []byte("SECRET-OTP-CANDIDATE")) {
				t.Fatalf("OTP candidate leaked over HTTP: %s", body)
			}
		})
	}
}

func TestHTTPPostCommitDispatchFailureStays200WithDurableResult(t *testing.T) {
	function := verifiedSignupFunction("signup")
	store := newMemoryStore()
	sender := &captureEmailSender{err: errors.New("SECRET-SMTP-PROVIDER-ERROR")}
	verificationKey := bytes.Repeat([]byte{9}, 32)
	server := httptest.NewServer(mustTransport(t, plan.Plan{ManifestVersion: manifest.ManifestVersionV1, Functions: []plan.Function{function}}, auth.Dependencies{
		Transactions:    store,
		Emails:          sender,
		VerificationKey: verificationKey,
	}))
	defer server.Close()
	const password = "SECRET-PASSWORD-FOR-HTTP-TEST"

	response := postInvocation(t, server.URL, `{"protocolVersion":"beebox.invocation/v1","operation":"invoke","function":"signup","input":{"email":"sensitive@example.com","password":"`+password+`"}}`)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("dispatch failure HTTP status = %d, want 200", response.StatusCode)
	}
	body := readBody(t, response)
	assertInvocationError(t, body, invocation.CodeVerificationDispatchFailed)
	var document map[string]any
	if err := json.Unmarshal(body, &document); err != nil {
		t.Fatalf("decode dispatch response: %v", err)
	}
	result, ok := document["result"].(map[string]any)
	if !ok || result["verification"] == nil {
		t.Fatalf("dispatch failure lost durable result: %s", body)
	}
	if len(store.identities) != 1 || len(store.challenges) != 1 || len(sender.messages) != 1 {
		t.Fatalf("durable identity/challenge/email calls = %d/%d/%d", len(store.identities), len(store.challenges), len(sender.messages))
	}
	otp := extractOTP(t, sender.messages[0].Body)
	for _, secret := range []string{password, "sensitive@example.com", otp, string(verificationKey), "SECRET-SMTP-PROVIDER-ERROR"} {
		if bytes.Contains(body, []byte(secret)) {
			t.Fatalf("HTTP dispatch response leaked %q: %s", secret, body)
		}
	}
}

func TestHTTPHealthAndShutdownReadiness(t *testing.T) {
	transport := mustTransport(t, plan.Plan{ManifestVersion: manifest.ManifestVersionV1, Functions: []plan.Function{basicSignupFunction("signup", []manifest.Field{generatedIDField()})}}, auth.Dependencies{Identities: newMemoryStore()})
	server := httptest.NewServer(transport)
	defer server.Close()

	for _, path := range []string{"/health/live", "/health/ready"} {
		response := doRequest(t, http.MethodGet, server.URL+path, "", "")
		if response.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", path, response.StatusCode)
		}
		_ = readBody(t, response)
	}
	transport.BeginShutdown()
	ready := doRequest(t, http.MethodGet, server.URL+"/health/ready", "", "")
	if ready.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("shutdown readiness status = %d, want 503", ready.StatusCode)
	}
	_ = readBody(t, ready)
	live := doRequest(t, http.MethodGet, server.URL+"/health/live", "", "")
	if live.StatusCode != http.StatusOK {
		t.Fatalf("shutdown liveness status = %d, want 200", live.StatusCode)
	}
	_ = readBody(t, live)
}

func TestHTTPServerUsesExplicitTimeouts(t *testing.T) {
	server := NewServer(":8080", http.NotFoundHandler())
	if server.ReadHeaderTimeout != ReadHeaderTimeout || server.ReadTimeout != ReadTimeout || server.WriteTimeout != WriteTimeout || server.IdleTimeout != IdleTimeout || server.MaxHeaderBytes != MaxHeaderBytes {
		t.Fatalf("HTTP server timeout/header configuration = %#v", server)
	}
}

func mustTransport(t *testing.T, runtimePlan plan.Plan, dependencies auth.Dependencies) *Transport {
	t.Helper()
	executor := execution.New(runtimePlan, dependencies)
	handler, err := invocation.NewHandler(runtimePlan, executor)
	if err != nil {
		t.Fatalf("construct Invocation handler: %v", err)
	}
	transport, err := New(handler)
	if err != nil {
		t.Fatalf("construct HTTP transport: %v", err)
	}
	return transport
}

func postInvocation(t *testing.T, baseURL, body string) *http.Response {
	t.Helper()
	return doRequest(t, http.MethodPost, baseURL+"/invocations", "application/json", body)
}

func doRequest(t *testing.T, method, url, contentType, body string) *http.Response {
	t.Helper()
	request, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatalf("construct HTTP request: %v", err)
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("perform HTTP request: %v", err)
	}
	return response
}

func readBody(t *testing.T, response *http.Response) []byte {
	t.Helper()
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read HTTP response: %v", err)
	}
	return body
}

func assertInvocationError(t *testing.T, body []byte, code string) {
	t.Helper()
	var response invocation.Response
	if err := json.Unmarshal(body, &response); err != nil {
		t.Fatalf("decode Invocation response: %v", err)
	}
	if response.OK || response.Error == nil || response.Error.Code != code {
		t.Fatalf("Invocation response = %s, want code %s", body, code)
	}
}

func basicSignupFunction(name string, fields []manifest.Field) plan.Function {
	return plan.Function{
		Name:                 name,
		Kind:                 "beebox.auth.signup",
		FunctionSpecVersion:  manifest.FunctionVersionV1,
		Fields:               fields,
		RequiredCapabilities: []string{"beebox.store.identity"},
	}
}

func verifiedSignupFunction(name string) plan.Function {
	verification := &manifest.Verification{Method: "email_otp", Field: "email", TTLSeconds: manifest.CanonicalInteger("600"), MaxAttempts: manifest.CanonicalInteger("5")}
	return plan.Function{
		Name:                 name,
		Kind:                 "beebox.auth.signup",
		FunctionSpecVersion:  manifest.FunctionVersionV1,
		Fields: []manifest.Field{
			generatedIDField(),
			{Name: "email", Type: "email", Required: true, Unique: true, Sensitive: true},
			{Name: "password", Type: "password", Required: true, Sensitive: true, Security: &manifest.Security{Hash: manifest.Hash{Algorithm: "argon2id"}}},
			{Name: "status", Type: "enum", Default: "pending_verification", Enum: &manifest.EnumDefinition{Values: []string{"pending_verification", "active"}}},
		},
		Verification:         verification,
		RequiredCapabilities: []string{"beebox.store.identity", "beebox.store.credential", "beebox.store.verification", "beebox.email.sender", "beebox.transaction"},
	}
}

func generatedIDField() manifest.Field {
	return manifest.Field{Name: "id", Type: "id", Generated: manifest.Generation{Strategy: "uuidv7"}, Unique: true}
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
		if value, ok := identity.Fields[field]; ok {
			key := field + "\x00" + fmt.Sprint(value)
			if _, exists := s.unique[key]; exists {
				return "", &auth.IdentityConflictError{Field: field}
			}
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
}

func (s *outcomeVerificationStore) ApplyVerificationAttempt(context.Context, auth.VerificationAttempt) (auth.VerificationAttemptResult, error) {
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

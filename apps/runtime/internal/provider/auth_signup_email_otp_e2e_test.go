package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DoMinhHHung/beebox/adapters/gmail"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/config"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/execution"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/httptransport"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/invocation"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/manifest"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/plan"
	auth "github.com/DoMinhHHung/beebox/functions/auth"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	authE2EFunctionName = "auth-e2e-signup"
	authE2EProviderID   = "postgres-main"
	authE2EEmailID      = "gmail-main"
	authE2EEmail        = "alice.auth-e2e@example.test"
	authE2EPassword     = "AUTH-E2E-SECRET-PASSWORD"
)

var sixDigitOTPPattern = regexp.MustCompile(`\b[0-9]{6}\b`)

func TestAuthSignupEmailOTPE2E(t *testing.T) {
	manifestPath := os.Getenv("BEEBOX_AUTH_E2E_MANIFEST_PATH")
	runtimeConfigPath := os.Getenv("BEEBOX_AUTH_E2E_RUNTIME_CONFIG_PATH")
	dsn := os.Getenv("BEEBOX_E2E_POSTGRES_DSN")
	if manifestPath == "" || runtimeConfigPath == "" || dsn == "" {
		t.Skip("auth product-semantic E2E environment is not configured")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	validator, err := manifest.NewValidator()
	if err != nil {
		t.Fatal("initialize canonical Manifest validator")
	}
	canonicalManifest, err := manifest.Load(manifestPath, validator)
	if err != nil {
		t.Fatal("load Node-generated canonical Manifest")
	}
	runtimePlan := plan.Build(canonicalManifest)
	if len(runtimePlan.Functions) != 1 || runtimePlan.Functions[0].Name != authE2EFunctionName {
		t.Fatal("auth E2E Manifest did not produce the expected single Runtime function")
	}

	runtimeConfig, err := config.LoadRuntime(runtimeConfigPath)
	if err != nil {
		t.Fatal("load auth E2E Runtime WHERE config")
	}
	resolved, err := Bootstrap(ctx, runtimePlan, runtimeConfig)
	if err != nil {
		t.Fatal("bootstrap auth E2E Runtime providers")
	}
	defer resolved.Close()

	for _, capability := range []string{
		capabilityIdentity,
		capabilityCredential,
		capabilityVerification,
		capabilityTransaction,
	} {
		providerID, ok := resolved.ProviderID(authE2EFunctionName, capability)
		if !ok || providerID != authE2EProviderID {
			t.Fatalf("capability %q did not resolve to the expected PostgreSQL provider", capability)
		}
	}
	if providerID, ok := resolved.ProviderID(authE2EFunctionName, capabilityEmail); !ok || providerID != authE2EEmailID {
		t.Fatal("email sender capability did not resolve to the configured Gmail provider")
	}

	dependency := resolved.authDependencies[authE2EFunctionName]
	if _, ok := dependency.Emails.(*gmail.Adapter); !ok {
		t.Fatal("production Bootstrap did not construct the real Gmail adapter before the test-only sender substitution")
	}

	auditPool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal("construct independent auth E2E PostgreSQL audit pool")
	}
	defer auditPool.Close()
	if err := auditPool.Ping(ctx); err != nil {
		t.Fatal("connect independent auth E2E PostgreSQL audit pool")
	}

	captured := &capturingEmailSender{
		pool:              auditPool,
		providerDomain:    authE2EProviderID,
		functionName:      authE2EFunctionName,
		expectedRecipient: authE2EEmail,
		expectedPassword:  authE2EPassword,
	}
	// This is a same-package _test.go seam only. Production Bootstrap above has
	// already resolved capabilities and constructed the real Gmail adapter. The
	// test replaces only the resolved EmailSender before Executor construction so
	// maintained auth can be exercised without a live Gmail network call.
	dependency.Emails = captured
	resolved.authDependencies[authE2EFunctionName] = dependency

	executor := execution.NewResolved(runtimePlan, resolved.AuthDependencies())
	handler, err := invocation.NewHandler(runtimePlan, executor)
	if err != nil {
		t.Fatal("construct auth E2E Invocation handler")
	}
	transport, err := httptransport.New(handler)
	if err != nil {
		t.Fatal("construct auth E2E HTTP transport")
	}
	server := httptest.NewServer(transport)
	defer server.Close()

	signup := runNodeSignup(t, server.URL, authE2EEmail, authE2EPassword)
	if signup.IdentityID == "" || signup.ChallengeID == "" {
		t.Fatal("Node signup did not return safe identity/challenge correlation")
	}

	message, otp, calls, committedBeforeSubmit := captured.snapshot()
	if calls != 1 {
		t.Fatalf("email submission calls = %d, want exactly 1", calls)
	}
	if !committedBeforeSubmit {
		t.Fatal("EmailSender Submit did not observe committed identity/credential/challenge state")
	}
	if message.Recipient != authE2EEmail {
		t.Fatal("captured verification email recipient did not match signup input")
	}
	if message.Subject != "BeeBox verification code" {
		t.Fatal("captured verification email subject did not match maintained semantics")
	}
	if strings.Contains(message.Body, authE2EPassword) {
		t.Fatal("captured verification email body contained the signup password")
	}
	if !sixDigitOTPPattern.MatchString(otp) || len(otp) != 6 {
		t.Fatal("captured maintained OTP did not have the current six-digit shape")
	}

	initial := readAuthE2EDurableState(t, ctx, auditPool, signup.ChallengeID)
	if initial.IdentityID != signup.IdentityID {
		t.Fatal("public generated identity id did not match durable identity state")
	}
	email, ok := initial.IdentityFields["email"]
	if !ok || email.Type != "string" || email.Value != authE2EEmail {
		t.Fatal("durable identity email did not match signup input")
	}
	for _, forbidden := range []string{"password", "verified", "emailVerified", "active", "status"} {
		if _, ok := initial.IdentityFields[forbidden]; ok {
			t.Fatalf("durable identity unexpectedly contains inferred/sensitive field %q", forbidden)
		}
	}
	if initial.CredentialAlgorithm != "argon2id" {
		t.Fatalf("durable credential algorithm = %q, want argon2id", initial.CredentialAlgorithm)
	}
	if initial.CredentialEncoded == "" || initial.CredentialEncoded == authE2EPassword || strings.Contains(initial.CredentialEncoded, authE2EPassword) {
		t.Fatal("durable credential did not safely contain a derived password encoding")
	}
	if len(initial.Verifier) == 0 || bytes.Contains(initial.Verifier, []byte(otp)) {
		t.Fatal("durable verification challenge did not contain non-plaintext verifier material")
	}
	if initial.FailedAttempts != "0" || initial.Consumed {
		t.Fatal("new verification challenge did not start active with zero failed attempts")
	}
	if countAuthE2ECompletions(t, ctx, auditPool, signup.ChallengeID) != 0 {
		t.Fatal("verification completion existed before successful OTP consumption")
	}

	wrongOTP := "000000"
	if otp == wrongOTP {
		wrongOTP = "000001"
	}
	wrong := runNodeVerify(t, server.URL, signup.ChallengeID, wrongOTP)
	if wrong.OK || wrong.Code != invocation.CodeVerificationInvalid {
		t.Fatalf("wrong OTP result = ok:%v code:%q, want verification_invalid", wrong.OK, wrong.Code)
	}
	wrongState := readAuthE2EDurableState(t, ctx, auditPool, signup.ChallengeID)
	if wrongState.FailedAttempts != "1" || wrongState.Consumed {
		t.Fatal("wrong OTP did not account exactly one failed attempt while keeping challenge active")
	}
	if countAuthE2ECompletions(t, ctx, auditPool, signup.ChallengeID) != 0 {
		t.Fatal("wrong OTP created a verification completion")
	}

	correct := runNodeVerify(t, server.URL, signup.ChallengeID, otp)
	if !correct.OK || correct.ChallengeID != signup.ChallengeID {
		t.Fatal("correct OTP did not return successful matching challenge correlation")
	}
	verifiedState := readAuthE2EDurableState(t, ctx, auditPool, signup.ChallengeID)
	if !verifiedState.Consumed || verifiedState.FailedAttempts != "1" {
		t.Fatal("successful verification did not consume challenge while preserving the prior failed-attempt count")
	}
	completion := readAuthE2ECompletion(t, ctx, auditPool, signup.ChallengeID)
	if completion.Count != 1 || completion.ProviderDomain != authE2EProviderID || completion.FunctionName != authE2EFunctionName || completion.ChallengeID != signup.ChallengeID || completion.IdentityRef != verifiedState.IdentityRef {
		t.Fatal("durable verification completion correlation is inconsistent")
	}

	replay := runNodeVerify(t, server.URL, signup.ChallengeID, otp)
	if replay.OK || replay.Code != invocation.CodeVerificationConsumed {
		t.Fatalf("replay result = ok:%v code:%q, want verification_consumed", replay.OK, replay.Code)
	}
	if countAuthE2ECompletions(t, ctx, auditPool, signup.ChallengeID) != 1 {
		t.Fatal("verification replay changed durable completion cardinality")
	}
	_, _, finalCalls, _ := captured.snapshot()
	if finalCalls != 1 {
		t.Fatalf("verification flow unexpectedly submitted %d email messages, want exactly 1", finalCalls)
	}
}

type capturingEmailSender struct {
	pool              *pgxpool.Pool
	providerDomain    string
	functionName      string
	expectedRecipient string
	expectedPassword  string

	mu                    sync.Mutex
	message               auth.EmailMessage
	otp                   string
	calls                 int
	committedBeforeSubmit bool
}

func (s *capturingEmailSender) Submit(ctx context.Context, message auth.EmailMessage) error {
	if message.Recipient != s.expectedRecipient || message.Subject != "BeeBox verification code" {
		return errors.New("auth E2E email message metadata is invalid")
	}
	if strings.Contains(message.Body, s.expectedPassword) {
		return errors.New("auth E2E email message contains forbidden password material")
	}
	matches := sixDigitOTPPattern.FindAllString(message.Body, -1)
	if len(matches) != 1 {
		return errors.New("auth E2E email message does not contain exactly one six-digit OTP")
	}

	var identityCount, challengeCount, credentialCount int64
	if err := s.pool.QueryRow(ctx, `
		SELECT
			(SELECT count(*)
			 FROM beebox_auth_verification_challenges c
			 WHERE c.provider_domain = $1 AND c.function_name = $2 AND c.target_value = $3),
			(SELECT count(*)
			 FROM beebox_auth_identities i
			 WHERE EXISTS (
				 SELECT 1 FROM beebox_auth_verification_challenges c
				 WHERE c.identity_ref = i.identity_ref
				   AND c.provider_domain = $1 AND c.function_name = $2 AND c.target_value = $3
			 )),
			(SELECT count(*)
			 FROM beebox_auth_credentials cr
			 WHERE EXISTS (
				 SELECT 1 FROM beebox_auth_verification_challenges c
				 WHERE c.identity_ref = cr.identity_ref
				   AND c.provider_domain = $1 AND c.function_name = $2 AND c.target_value = $3
			 ))`,
		s.providerDomain,
		s.functionName,
		message.Recipient,
	).Scan(&challengeCount, &identityCount, &credentialCount); err != nil {
		return errors.New("auth E2E post-commit visibility query failed")
	}
	if identityCount != 1 || challengeCount != 1 || credentialCount != 1 {
		return errors.New("auth E2E email dispatch began before committed signup state was visible")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if s.calls != 1 {
		return errors.New("auth E2E received more than one verification email submission")
	}
	s.message = message
	s.otp = matches[0]
	s.committedBeforeSubmit = true
	return nil
}

func (s *capturingEmailSender) snapshot() (auth.EmailMessage, string, int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.message, s.otp, s.calls, s.committedBeforeSubmit
}

type nodeSignupResult struct {
	IdentityID  string `json:"identityId"`
	ChallengeID string `json:"challengeId"`
}

type nodeVerifyResult struct {
	OK          bool   `json:"ok"`
	Code        string `json:"code"`
	ChallengeID string `json:"challengeId"`
}

func runNodeSignup(t *testing.T, runtimeURL, email, password string) nodeSignupResult {
	t.Helper()
	input, err := json.Marshal(map[string]string{"email": email, "password": password})
	if err != nil {
		t.Fatal("encode auth E2E signup input")
	}
	var result nodeSignupResult
	runNodeAuthE2EHelper(t, "signup", []string{runtimeURL}, string(input), &result)
	return result
}

func runNodeVerify(t *testing.T, runtimeURL, challengeID, candidate string) nodeVerifyResult {
	t.Helper()
	var result nodeVerifyResult
	runNodeAuthE2EHelper(t, "verify", []string{runtimeURL, challengeID}, candidate, &result)
	return result
}

func runNodeAuthE2EHelper(t *testing.T, mode string, args []string, stdin string, target any) {
	t.Helper()
	_, sourceFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve auth E2E repository root")
	}
	repositoryRoot := filepath.Clean(filepath.Join(filepath.Dir(sourceFile), "../../../.."))
	helperPath := filepath.Join(repositoryRoot, "sdk", "node", "test", "auth-e2e.mjs")
	commandArgs := append([]string{helperPath, mode}, args...)
	cmd := exec.Command("node", commandArgs...)
	cmd.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("Node auth E2E helper %q failed without exposing child diagnostics", mode)
	}
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), target); err != nil {
		t.Fatalf("Node auth E2E helper %q returned invalid safe machine output", mode)
	}
}

type authE2EStoredIdentityValue struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type authE2EDurableState struct {
	IdentityRef         string
	IdentityID          string
	IdentityFields      map[string]authE2EStoredIdentityValue
	CredentialAlgorithm string
	CredentialEncoded   string
	Verifier            []byte
	FailedAttempts      string
	Consumed            bool
}

func readAuthE2EDurableState(t *testing.T, ctx context.Context, pool *pgxpool.Pool, challengeID string) authE2EDurableState {
	t.Helper()
	var state authE2EDurableState
	var fieldsJSON string
	if err := pool.QueryRow(ctx, `
		SELECT c.identity_ref::text, i.fields::text, c.verifier, c.failed_attempts, c.consumed_at IS NOT NULL
		FROM beebox_auth_verification_challenges c
		JOIN beebox_auth_identities i ON i.identity_ref = c.identity_ref
		WHERE c.provider_domain = $1 AND c.function_name = $2 AND c.challenge_id = $3`,
		authE2EProviderID,
		authE2EFunctionName,
		challengeID,
	).Scan(&state.IdentityRef, &fieldsJSON, &state.Verifier, &state.FailedAttempts, &state.Consumed); err != nil {
		t.Fatal("read auth E2E durable identity/challenge state")
	}
	if err := json.Unmarshal([]byte(fieldsJSON), &state.IdentityFields); err != nil {
		t.Fatal("decode auth E2E durable identity fields")
	}
	identityID, ok := state.IdentityFields["id"]
	if !ok || identityID.Type != "string" || identityID.Value == "" {
		t.Fatal("durable auth E2E identity is missing generated id")
	}
	state.IdentityID = identityID.Value
	if err := pool.QueryRow(ctx, `
		SELECT algorithm, encoded
		FROM beebox_auth_credentials
		WHERE identity_ref = $1::uuid AND field_name = 'password'`,
		state.IdentityRef,
	).Scan(&state.CredentialAlgorithm, &state.CredentialEncoded); err != nil {
		t.Fatal("read auth E2E durable credential state")
	}
	return state
}

type authE2ECompletion struct {
	Count          int64
	ProviderDomain string
	FunctionName   string
	ChallengeID    string
	IdentityRef    string
}

func readAuthE2ECompletion(t *testing.T, ctx context.Context, pool *pgxpool.Pool, challengeID string) authE2ECompletion {
	t.Helper()
	var completion authE2ECompletion
	if err := pool.QueryRow(ctx, `
		SELECT count(*), min(provider_domain), min(function_name), min(challenge_id), min(identity_ref::text)
		FROM beebox_auth_verification_completions
		WHERE provider_domain = $1 AND function_name = $2 AND challenge_id = $3`,
		authE2EProviderID,
		authE2EFunctionName,
		challengeID,
	).Scan(
		&completion.Count,
		&completion.ProviderDomain,
		&completion.FunctionName,
		&completion.ChallengeID,
		&completion.IdentityRef,
	); err != nil {
		t.Fatal("read auth E2E durable verification completion")
	}
	return completion
}

func countAuthE2ECompletions(t *testing.T, ctx context.Context, pool *pgxpool.Pool, challengeID string) int64 {
	t.Helper()
	var count int64
	if err := pool.QueryRow(ctx, `
		SELECT count(*)
		FROM beebox_auth_verification_completions
		WHERE provider_domain = $1 AND function_name = $2 AND challenge_id = $3`,
		authE2EProviderID,
		authE2EFunctionName,
		challengeID,
	).Scan(&count); err != nil {
		t.Fatal("count auth E2E durable verification completions")
	}
	return count
}

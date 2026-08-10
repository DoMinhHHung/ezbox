package auth

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"strings"
	"testing"
)

var testVerificationKey = []byte("0123456789abcdef0123456789abcdef")

func TestExecuteSignupIssuesEmailOTPAfterAtomicPasswordSignup(t *testing.T) {
	backend := newVerificationTestBackend()
	emails := &verificationTestEmailSender{backend: backend}
	definition := verifiedSignupDefinition(true)

	result, err := ExecuteSignup(
		context.Background(),
		definition,
		Dependencies{
			Transactions:    backend,
			Emails:          emails,
			VerificationKey: testVerificationKey,
		},
		map[string]any{
			"email":    "verified@example.com",
			"password": testPassword,
		},
	)
	if err != nil {
		t.Fatalf("execute verified signup: %v", err)
	}

	if backend.transactionCalls != 1 || backend.commits != 1 {
		t.Fatalf("transaction calls/commits = %d/%d, want 1/1", backend.transactionCalls, backend.commits)
	}
	if len(backend.identities) != 1 || len(backend.credentials) != 1 || len(backend.challenges) != 1 {
		t.Fatalf(
			"committed identity/credential/challenge counts = %d/%d/%d, want 1/1/1",
			len(backend.identities),
			len(backend.credentials),
			len(backend.challenges),
		)
	}
	if len(emails.messages) != 1 || emails.calledBeforeCommit {
		t.Fatalf("email messages/before-commit = %d/%v, want 1/false", len(emails.messages), emails.calledBeforeCommit)
	}
	if got := backend.events; !reflect.DeepEqual(got, []string{"commit", "email"}) {
		t.Fatalf("storage/email ordering = %v, want [commit email]", got)
	}

	identity := backend.identities[0]
	if identity.Fields["status"] != "pending_verification" {
		t.Fatalf("developer status field changed during issuance: %v", identity.Fields["status"])
	}
	if _, ok := identity.Fields["password"]; ok {
		t.Fatal("identity storage received plaintext password")
	}

	challenge := backend.challenges[0]
	if challenge.Function != "signup" || challenge.Identity != "identity-1" {
		t.Fatalf("challenge function/subject = %q/%q", challenge.Function, challenge.Identity)
	}
	if challenge.TargetField != "email" || challenge.TargetValue != "verified@example.com" {
		t.Fatalf("challenge target = %q/%q", challenge.TargetField, challenge.TargetValue)
	}
	if challenge.TTLSeconds == nil || challenge.TTLSeconds.String() != "600" {
		t.Fatalf("challenge ttlSeconds = %v, want 600", challenge.TTLSeconds)
	}
	if challenge.MaxAttempts == nil || challenge.MaxAttempts.String() != "5" {
		t.Fatalf("challenge maxAttempts = %v, want 5", challenge.MaxAttempts)
	}
	if result.Verification == nil || result.Verification.ChallengeID != challenge.ChallengeID {
		t.Fatalf("result challenge correlation = %#v, stored = %q", result.Verification, challenge.ChallengeID)
	}

	message := emails.messages[0]
	if message.Recipient != "verified@example.com" || message.Subject != "BeeBox verification code" {
		t.Fatalf("email recipient/subject = %q/%q", message.Recipient, message.Subject)
	}
	otp := verificationCodeFromMessage(t, message)
	assertChallengeDoesNotPersistPlaintextOTP(t, challenge, otp)
	wantVerifier := deriveEmailOTPVerifier(
		testVerificationKey,
		challenge.Function,
		challenge.ChallengeID,
		challenge.TargetField,
		challenge.TargetValue,
		otp,
	)
	if !bytes.Equal(challenge.Verifier, wantVerifier) {
		t.Fatal("stored challenge verifier does not match maintained keyed construction")
	}
	if result.Verification.ChallengeID == otp {
		t.Fatal("execution result exposed OTP instead of opaque challenge identity")
	}
}

func TestExecuteSignupIssuesPasswordlessEmailOTPWithoutCredential(t *testing.T) {
	backend := newVerificationTestBackend()
	emails := &verificationTestEmailSender{backend: backend}
	definition := verifiedSignupDefinition(false)

	result, err := ExecuteSignup(
		context.Background(),
		definition,
		Dependencies{Transactions: backend, Emails: emails, VerificationKey: testVerificationKey},
		map[string]any{"email": "passwordless-verified@example.com"},
	)
	if err != nil {
		t.Fatalf("execute passwordless verified signup: %v", err)
	}
	if backend.commits != 1 || len(backend.identities) != 1 || len(backend.challenges) != 1 {
		t.Fatalf("passwordless verified committed state = commits:%d identities:%d challenges:%d", backend.commits, len(backend.identities), len(backend.challenges))
	}
	if len(backend.credentials) != 0 {
		t.Fatal("passwordless verified signup invented a credential")
	}
	if len(emails.messages) != 1 || result.Verification == nil {
		t.Fatal("passwordless verified signup did not issue challenge/email correlation")
	}
}

func TestExecuteSignupRequiresVerifierKeyBeforeStorageMutation(t *testing.T) {
	backend := newVerificationTestBackend()
	emails := &verificationTestEmailSender{backend: backend}

	_, err := ExecuteSignup(
		context.Background(),
		verifiedSignupDefinition(false),
		Dependencies{Transactions: backend, Emails: emails},
		map[string]any{"email": "missing-key@example.com"},
	)
	var dependency *DependencyError
	if !errors.As(err, &dependency) || !strings.Contains(dependency.Dependency, "verification verifier key") {
		t.Fatalf("missing verifier key error = %v", err)
	}
	assertNoVerifiedSignupSideEffects(t, backend, emails)
}

func TestExecuteSignupVerifiedStorageFailuresRollbackAndSkipEmail(t *testing.T) {
	tests := []struct {
		name      string
		configure func(*verificationTestBackend, context.CancelFunc)
		withPass  bool
	}{
		{
			name: "identity failure",
			configure: func(backend *verificationTestBackend, _ context.CancelFunc) {
				backend.failIdentity = errors.New("identity backend unavailable")
			},
		},
		{
			name:     "credential failure",
			withPass: true,
			configure: func(backend *verificationTestBackend, _ context.CancelFunc) {
				backend.failCredential = errors.New("credential backend unavailable")
			},
		},
		{
			name: "challenge failure",
			configure: func(backend *verificationTestBackend, _ context.CancelFunc) {
				backend.failChallenge = errors.New("verification backend unavailable")
			},
		},
		{
			name: "cancellation before commit",
			configure: func(backend *verificationTestBackend, cancel context.CancelFunc) {
				backend.cancelAfterChallenge = cancel
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend := newVerificationTestBackend()
			emails := &verificationTestEmailSender{backend: backend}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			tt.configure(backend, cancel)

			input := map[string]any{"email": "rollback-verified@example.com"}
			if tt.withPass {
				input["password"] = testPassword
			}
			_, err := ExecuteSignup(
				ctx,
				verifiedSignupDefinition(tt.withPass),
				Dependencies{Transactions: backend, Emails: emails, VerificationKey: testVerificationKey},
				input,
			)
			if err == nil {
				t.Fatal("expected verified signup failure")
			}
			assertNoVerifiedSignupSideEffects(t, backend, emails)
		})
	}
}

func TestExecuteSignupEmailFailureReturnsCommittedResultAndTypedError(t *testing.T) {
	backend := newVerificationTestBackend()
	emails := &verificationTestEmailSender{
		backend: backend,
		fail:    errors.New("provider-secret: outbound body and credentials must stay hidden"),
	}

	result, err := ExecuteSignup(
		context.Background(),
		verifiedSignupDefinition(false),
		Dependencies{Transactions: backend, Emails: emails, VerificationKey: testVerificationKey},
		map[string]any{"email": "dispatch-failure@example.com"},
	)
	var dispatch *PostCommitVerificationDispatchError
	if !errors.As(err, &dispatch) {
		t.Fatalf("post-commit email error type = %T %v", err, err)
	}
	if backend.commits != 1 || len(backend.identities) != 1 || len(backend.challenges) != 1 {
		t.Fatal("email failure incorrectly rolled back durable signup/challenge state")
	}
	if len(emails.messages) != 1 || emails.calledBeforeCommit {
		t.Fatal("email failure path did not submit strictly after commit")
	}
	if result.Verification == nil || result.Verification.ChallengeID != dispatch.ChallengeID {
		t.Fatal("post-commit error lost committed challenge correlation")
	}
	if strings.Contains(err.Error(), "provider-secret") || strings.Contains(err.Error(), emails.messages[0].Body) {
		t.Fatal("post-commit dispatch error exposed provider/message-sensitive details")
	}
	if !strings.Contains(err.Error(), "committed signup state was not rolled back") {
		t.Fatalf("post-commit error does not distinguish durable state: %v", err)
	}
}

func TestExecuteSignupCancellationAfterCommitIsPostCommitDispatchFailure(t *testing.T) {
	backend := newVerificationTestBackend()
	ctx, cancel := context.WithCancel(context.Background())
	backend.cancelAfterCommit = cancel
	emails := &verificationTestEmailSender{backend: backend}

	result, err := ExecuteSignup(
		ctx,
		verifiedSignupDefinition(false),
		Dependencies{Transactions: backend, Emails: emails, VerificationKey: testVerificationKey},
		map[string]any{"email": "post-commit-cancel@example.com"},
	)
	var dispatch *PostCommitVerificationDispatchError
	if !errors.As(err, &dispatch) {
		t.Fatalf("post-commit cancellation error = %T %v", err, err)
	}
	if backend.commits != 1 || len(backend.challenges) != 1 || result.Verification == nil {
		t.Fatal("post-commit cancellation lost durable signup/challenge state")
	}
	if len(emails.messages) != 0 {
		t.Fatal("canceled context should not start email submission after commit")
	}
}

func TestExecuteSignupRejectsUnsupportedVerificationWithoutFallback(t *testing.T) {
	backend := newVerificationTestBackend()
	emails := &verificationTestEmailSender{backend: backend}
	definition := verifiedSignupDefinition(false)
	definition.Verification.Method = "sms_otp"

	_, err := ExecuteSignup(
		context.Background(),
		definition,
		Dependencies{Transactions: backend, Emails: emails, VerificationKey: testVerificationKey},
		map[string]any{"email": "unsupported@example.com"},
	)
	var unsupported *UnsupportedExecutionError
	if !errors.As(err, &unsupported) || !strings.Contains(unsupported.Feature, "sms_otp") {
		t.Fatalf("unsupported verification error = %v", err)
	}
	assertNoVerifiedSignupSideEffects(t, backend, emails)
}

func TestEmailOTPVerifierBindsKeyAndChallengeContext(t *testing.T) {
	otp := "123456"
	base := deriveEmailOTPVerifier(testVerificationKey, "signup", "challenge-a", "email", "a@example.com", otp)
	if bytes.Equal(base, []byte(otp)) {
		t.Fatal("verifier equals plaintext OTP")
	}

	otherKey := []byte("abcdef0123456789abcdef0123456789")
	cases := [][]byte{
		deriveEmailOTPVerifier(otherKey, "signup", "challenge-a", "email", "a@example.com", otp),
		deriveEmailOTPVerifier(testVerificationKey, "signup", "challenge-b", "email", "a@example.com", otp),
		deriveEmailOTPVerifier(testVerificationKey, "other", "challenge-a", "email", "a@example.com", otp),
		deriveEmailOTPVerifier(testVerificationKey, "signup", "challenge-a", "email", "b@example.com", otp),
	}
	for index, candidate := range cases {
		if bytes.Equal(base, candidate) {
			t.Fatalf("verifier did not bind context variant %d", index)
		}
	}
}

func TestMaintainedEmailOTPRandomMaterialHasExpectedOpaqueShape(t *testing.T) {
	otp, err := generateEmailOTP()
	if err != nil {
		t.Fatalf("generate OTP from crypto/rand: %v", err)
	}
	if len(otp) != emailOTPDigits {
		t.Fatalf("OTP length = %d, want %d", len(otp), emailOTPDigits)
	}
	for _, digit := range otp {
		if digit < '0' || digit > '9' {
			t.Fatalf("OTP contains non-decimal character %q", digit)
		}
	}

	challengeID, err := generateVerificationChallengeID()
	if err != nil {
		t.Fatalf("generate challenge identity from crypto/rand: %v", err)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(challengeID)
	if err != nil {
		t.Fatalf("decode opaque challenge identity: %v", err)
	}
	if len(decoded) != verificationChallengeIDBytes {
		t.Fatalf("challenge entropy bytes = %d, want %d", len(decoded), verificationChallengeIDBytes)
	}
}

func TestExecuteSignupRequiresConcreteVerificationTarget(t *testing.T) {
	backend := newVerificationTestBackend()
	emails := &verificationTestEmailSender{backend: backend}
	definition := verifiedSignupDefinition(false)
	for index := range definition.Fields {
		if definition.Fields[index].Name == "email" {
			definition.Fields[index].Required = false
		}
	}

	_, err := ExecuteSignup(
		context.Background(),
		definition,
		Dependencies{Transactions: backend, Emails: emails, VerificationKey: testVerificationKey},
		map[string]any{},
	)
	var inputErr *InputError
	if !errors.As(err, &inputErr) || inputErr.Field != "email" {
		t.Fatalf("missing concrete verification target error = %v", err)
	}
	assertNoVerifiedSignupSideEffects(t, backend, emails)
}

func verifiedSignupDefinition(withPassword bool) SignupDefinition {
	fields := []FieldDefinition{
		{Name: "id", Type: "id", Unique: true, GeneratedBy: "uuidv7"},
		{Name: "email", Type: "email", Required: true, Unique: true},
		{Name: "status", Type: "enum", HasDefault: true, Default: "pending_verification", EnumValues: []string{"pending_verification", "active"}},
	}
	if withPassword {
		fields = append(fields, FieldDefinition{
			Name:          "password",
			Type:          "password",
			Required:      true,
			MinLength:     big.NewInt(12),
			HashAlgorithm: "argon2id",
		})
	}
	return SignupDefinition{
		Name:          "signup",
		Fields:        fields,
		Verification:  &VerificationDefinition{Method: "email_otp", Field: "email", TTLSeconds: big.NewInt(600), MaxAttempts: big.NewInt(5)},
		AtomicStorage: true,
	}
}

func verificationCodeFromMessage(t *testing.T, message EmailMessage) string {
	t.Helper()
	const prefix = "Your BeeBox verification code is "
	if !strings.HasPrefix(message.Body, prefix) || !strings.HasSuffix(message.Body, ".") {
		t.Fatalf("unexpected maintained email body shape %q", message.Body)
	}
	otp := strings.TrimSuffix(strings.TrimPrefix(message.Body, prefix), ".")
	if len(otp) != emailOTPDigits {
		t.Fatalf("email OTP length = %d, want %d", len(otp), emailOTPDigits)
	}
	for _, digit := range otp {
		if digit < '0' || digit > '9' {
			t.Fatalf("email OTP contains non-decimal character %q", digit)
		}
	}
	return otp
}

func assertChallengeDoesNotPersistPlaintextOTP(t *testing.T, challenge VerificationChallenge, otp string) {
	t.Helper()
	value := reflect.ValueOf(challenge)
	typeOf := value.Type()
	for index := 0; index < value.NumField(); index++ {
		field := value.Field(index)
		if field.Kind() == reflect.String && field.String() == otp {
			t.Fatalf("challenge string field %q persisted plaintext OTP", typeOf.Field(index).Name)
		}
	}
	if bytes.Equal(challenge.Verifier, []byte(otp)) {
		t.Fatal("challenge verifier persisted plaintext OTP bytes")
	}
}

func assertNoVerifiedSignupSideEffects(t *testing.T, backend *verificationTestBackend, emails *verificationTestEmailSender) {
	t.Helper()
	if backend.commits != 0 || len(backend.identities) != 0 || len(backend.credentials) != 0 || len(backend.challenges) != 0 {
		t.Fatalf(
			"unexpected committed state commits:%d identities:%d credentials:%d challenges:%d",
			backend.commits,
			len(backend.identities),
			len(backend.credentials),
			len(backend.challenges),
		)
	}
	if len(emails.messages) != 0 {
		t.Fatalf("email submissions = %d, want 0", len(emails.messages))
	}
}

type verificationStoredCredential struct {
	identity   IdentityRef
	credential Credential
}

type verificationTestBackend struct {
	identities           []Identity
	credentials          []verificationStoredCredential
	challenges           []VerificationChallenge
	transactionCalls     int
	commits              int
	failIdentity         error
	failCredential       error
	failChallenge        error
	cancelAfterChallenge context.CancelFunc
	cancelAfterCommit    context.CancelFunc
	events               []string
}

func newVerificationTestBackend() *verificationTestBackend {
	return &verificationTestBackend{}
}

func (b *verificationTestBackend) WithinTransaction(
	ctx context.Context,
	fn func(context.Context, TransactionStore) error,
) error {
	b.transactionCalls++
	stage := &verificationTestTransaction{backend: b}
	if err := fn(ctx, stage); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	b.identities = append(b.identities, stage.identities...)
	b.credentials = append(b.credentials, stage.credentials...)
	for _, challenge := range stage.challenges {
		b.challenges = append(b.challenges, cloneVerificationChallenge(challenge))
	}
	b.commits++
	b.events = append(b.events, "commit")
	if b.cancelAfterCommit != nil {
		b.cancelAfterCommit()
	}
	return nil
}

type verificationTestTransaction struct {
	backend     *verificationTestBackend
	identities  []Identity
	credentials []verificationStoredCredential
	challenges  []VerificationChallenge
}

func (s *verificationTestTransaction) CreateIdentity(ctx context.Context, identity Identity) (IdentityRef, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if s.backend.failIdentity != nil {
		return "", s.backend.failIdentity
	}
	ref := IdentityRef(fmt.Sprintf("identity-%d", len(s.backend.identities)+len(s.identities)+1))
	s.identities = append(s.identities, cloneIdentity(identity))
	return ref, nil
}

func (s *verificationTestTransaction) StoreCredential(ctx context.Context, identity IdentityRef, credential Credential) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.backend.failCredential != nil {
		return s.backend.failCredential
	}
	s.credentials = append(s.credentials, verificationStoredCredential{identity: identity, credential: credential})
	return nil
}

func (s *verificationTestTransaction) CreateVerificationChallenge(ctx context.Context, challenge VerificationChallenge) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.backend.failChallenge != nil {
		return s.backend.failChallenge
	}
	s.challenges = append(s.challenges, cloneVerificationChallenge(challenge))
	if s.backend.cancelAfterChallenge != nil {
		s.backend.cancelAfterChallenge()
	}
	return nil
}

type verificationTestEmailSender struct {
	backend            *verificationTestBackend
	messages           []EmailMessage
	fail               error
	calledBeforeCommit bool
}

func (s *verificationTestEmailSender) Submit(ctx context.Context, message EmailMessage) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.backend.commits == 0 {
		s.calledBeforeCommit = true
	}
	s.messages = append(s.messages, message)
	s.backend.events = append(s.backend.events, "email")
	if s.fail != nil {
		return s.fail
	}
	return nil
}

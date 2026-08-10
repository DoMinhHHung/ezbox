package auth

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestVerifyEmailOTPConsumesIssuedChallengeAndRecordsCompletion(t *testing.T) {
	store := newConsumptionTestStore()
	signupResult, otp := issueConsumptionTestSignup(t, store, true)
	challengeID := signupResult.Verification.ChallengeID

	result, err := VerifyEmailOTP(
		context.Background(),
		"signup",
		challengeID,
		otp,
		Dependencies{Verifications: store, VerificationKey: testVerificationKey},
	)
	if err != nil {
		t.Fatalf("verify issued email OTP: %v", err)
	}
	if result.ChallengeID != challengeID {
		t.Fatalf("verification result challenge = %q, want %q", result.ChallengeID, challengeID)
	}

	snapshot := store.challengeSnapshot(t, "signup", challengeID)
	if !snapshot.consumed || snapshot.failedAttempts.Sign() != 0 {
		t.Fatalf("successful challenge state consumed=%v failedAttempts=%s", snapshot.consumed, snapshot.failedAttempts)
	}
	if store.successTransitions != 1 || len(store.completions) != 1 {
		t.Fatalf("success transitions/completions = %d/%d, want 1/1", store.successTransitions, len(store.completions))
	}
	completion := store.completions[0]
	if completion.Function != "signup" || completion.ChallengeID != challengeID || completion.Identity != snapshot.challenge.Identity {
		t.Fatalf("completion correlation = %#v", completion)
	}
	if completion.TargetField != "email" || completion.TargetValue != "consumption@example.com" {
		t.Fatalf("completion target = %q/%q", completion.TargetField, completion.TargetValue)
	}
	if got := store.identities[0].Fields["status"]; got != "pending_verification" {
		t.Fatalf("developer status mutated by verification consumption: %v", got)
	}

	assertChallengeDoesNotPersistPlaintextOTP(t, snapshot.challenge, otp)
	if strings.Contains(fmt.Sprint(result), otp) {
		t.Fatal("successful verification result exposed OTP")
	}
	if strings.Contains(fmt.Sprint(result), string(testVerificationKey)) {
		t.Fatal("successful verification result exposed verification key")
	}
	if strings.Contains(fmt.Sprint(result), base64.RawStdEncoding.EncodeToString(snapshot.challenge.Verifier)) {
		t.Fatal("successful verification result exposed verifier material")
	}
}

func TestVerifyEmailOTPConsumesPasswordlessIssuedChallenge(t *testing.T) {
	store := newConsumptionTestStore()
	signupResult, otp := issueConsumptionTestSignup(t, store, false)
	if len(store.credentials) != 0 {
		t.Fatal("passwordless verified issuance invented credential state")
	}

	_, err := VerifyEmailOTP(
		context.Background(),
		"signup",
		signupResult.Verification.ChallengeID,
		otp,
		Dependencies{Verifications: store, VerificationKey: testVerificationKey},
	)
	if err != nil {
		t.Fatalf("consume passwordless issued challenge: %v", err)
	}
	if store.successTransitions != 1 || len(store.completions) != 1 {
		t.Fatal("passwordless challenge did not durably complete verification")
	}
}

func TestVerifyEmailOTPInvalidCandidateAccountsExactlyOneFailure(t *testing.T) {
	store := newConsumptionTestStore()
	challenge := store.seedChallenge("signup", "challenge-invalid", "123456", 5, 600, testVerificationKey)
	candidate := "654321"

	_, err := VerifyEmailOTP(
		context.Background(),
		"signup",
		challenge.ChallengeID,
		candidate,
		Dependencies{Verifications: store, VerificationKey: testVerificationKey},
	)
	var invalid *VerificationInvalidError
	if !errors.As(err, &invalid) {
		t.Fatalf("invalid candidate error = %T %v", err, err)
	}

	snapshot := store.challengeSnapshot(t, "signup", challenge.ChallengeID)
	if snapshot.failedAttempts.String() != "1" || snapshot.consumed {
		t.Fatalf("invalid challenge state failedAttempts=%s consumed=%v", snapshot.failedAttempts, snapshot.consumed)
	}
	if len(store.completions) != 0 {
		t.Fatal("invalid OTP recorded verification completion")
	}
	if strings.Contains(err.Error(), candidate) || strings.Contains(err.Error(), string(testVerificationKey)) {
		t.Fatal("invalid OTP error exposed candidate or verifier key")
	}
	verifierText := base64.RawStdEncoding.EncodeToString(snapshot.challenge.Verifier)
	if strings.Contains(err.Error(), verifierText) {
		t.Fatal("invalid OTP error exposed verifier material")
	}
	assertChallengeDoesNotPersistPlaintextOTP(t, snapshot.challenge, candidate)
}

func TestVerifyEmailOTPExhaustsAtExactFailedAttemptBudget(t *testing.T) {
	store := newConsumptionTestStore()
	challenge := store.seedChallenge("signup", "challenge-exhaust", "123456", 3, 600, testVerificationKey)

	for attempt := 1; attempt <= 3; attempt++ {
		_, err := VerifyEmailOTP(
			context.Background(),
			"signup",
			challenge.ChallengeID,
			"000000",
			Dependencies{Verifications: store, VerificationKey: testVerificationKey},
		)
		if attempt < 3 {
			var invalid *VerificationInvalidError
			if !errors.As(err, &invalid) {
				t.Fatalf("attempt %d error = %T %v, want invalid", attempt, err, err)
			}
		} else {
			var exhausted *VerificationExhaustedError
			if !errors.As(err, &exhausted) {
				t.Fatalf("final failed attempt error = %T %v, want exhausted", err, err)
			}
		}
	}

	snapshot := store.challengeSnapshot(t, "signup", challenge.ChallengeID)
	if snapshot.failedAttempts.String() != "3" {
		t.Fatalf("failed attempts = %s, want 3", snapshot.failedAttempts)
	}
	if store.eligibleEvaluations != 3 {
		t.Fatalf("eligible candidate evaluations = %d, want 3", store.eligibleEvaluations)
	}

	_, err := VerifyEmailOTP(
		context.Background(),
		"signup",
		challenge.ChallengeID,
		"123456",
		Dependencies{Verifications: store, VerificationKey: testVerificationKey},
	)
	var exhausted *VerificationExhaustedError
	if !errors.As(err, &exhausted) {
		t.Fatalf("correct OTP after exhaustion = %T %v", err, err)
	}
	_, err = VerifyEmailOTP(
		context.Background(),
		"signup",
		challenge.ChallengeID,
		"111111",
		Dependencies{Verifications: store, VerificationKey: testVerificationKey},
	)
	if !errors.As(err, &exhausted) {
		t.Fatalf("additional wrong OTP after exhaustion = %T %v", err, err)
	}

	snapshot = store.challengeSnapshot(t, "signup", challenge.ChallengeID)
	if snapshot.failedAttempts.String() != "3" || store.eligibleEvaluations != 3 || len(store.completions) != 0 {
		t.Fatal("exhausted challenge accepted additional eligible checks or completion")
	}
}

func TestVerifyEmailOTPExpiredChallengeFailsWithoutAttemptMutation(t *testing.T) {
	store := newConsumptionTestStore()
	challenge := store.seedChallenge("signup", "challenge-expired", "123456", 5, 60, testVerificationKey)
	store.advance(60 * time.Second)

	_, err := VerifyEmailOTP(
		context.Background(),
		"signup",
		challenge.ChallengeID,
		"123456",
		Dependencies{Verifications: store, VerificationKey: testVerificationKey},
	)
	var expired *VerificationExpiredError
	if !errors.As(err, &expired) {
		t.Fatalf("expired challenge error = %T %v", err, err)
	}
	snapshot := store.challengeSnapshot(t, "signup", challenge.ChallengeID)
	if snapshot.failedAttempts.Sign() != 0 || snapshot.consumed || store.eligibleEvaluations != 0 || len(store.completions) != 0 {
		t.Fatal("expired challenge evaluated candidate or recorded success")
	}
}

func TestVerifyEmailOTPReplayFailsWithoutChangingCompletion(t *testing.T) {
	store := newConsumptionTestStore()
	challenge := store.seedChallenge("signup", "challenge-replay", "123456", 5, 600, testVerificationKey)
	dependencies := Dependencies{Verifications: store, VerificationKey: testVerificationKey}

	if _, err := VerifyEmailOTP(context.Background(), "signup", challenge.ChallengeID, "123456", dependencies); err != nil {
		t.Fatalf("first correct OTP: %v", err)
	}
	for _, candidate := range []string{"123456", "000000"} {
		_, err := VerifyEmailOTP(context.Background(), "signup", challenge.ChallengeID, candidate, dependencies)
		var consumed *VerificationConsumedError
		if !errors.As(err, &consumed) {
			t.Fatalf("replay candidate %q error = %T %v", candidate, err, err)
		}
	}

	snapshot := store.challengeSnapshot(t, "signup", challenge.ChallengeID)
	if !snapshot.consumed || snapshot.failedAttempts.Sign() != 0 {
		t.Fatalf("replay changed consumed challenge attempts=%s", snapshot.failedAttempts)
	}
	if store.successTransitions != 1 || len(store.completions) != 1 || store.eligibleEvaluations != 1 {
		t.Fatal("replay produced duplicate successful transition or candidate evaluation")
	}
}

func TestVerifyEmailOTPConcurrentCorrectCandidatesProduceOneSuccess(t *testing.T) {
	store := newConsumptionTestStore()
	challenge := store.seedChallenge("signup", "challenge-concurrent-success", "123456", 5, 600, testVerificationKey)
	dependencies := Dependencies{Verifications: store, VerificationKey: testVerificationKey}

	const callers = 32
	start := make(chan struct{})
	errs := make(chan error, callers)
	var wg sync.WaitGroup
	for index := 0; index < callers; index++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := VerifyEmailOTP(context.Background(), "signup", challenge.ChallengeID, "123456", dependencies)
			errs <- err
		}()
	}
	close(start)
	wg.Wait()
	close(errs)

	successes := 0
	consumed := 0
	for err := range errs {
		if err == nil {
			successes++
			continue
		}
		var replay *VerificationConsumedError
		if errors.As(err, &replay) {
			consumed++
			continue
		}
		t.Fatalf("unexpected concurrent correct error = %T %v", err, err)
	}
	if successes != 1 || consumed != callers-1 {
		t.Fatalf("concurrent correct outcomes success/consumed = %d/%d", successes, consumed)
	}
	if store.successTransitions != 1 || len(store.completions) != 1 || store.eligibleEvaluations != 1 {
		t.Fatal("concurrent correct candidates produced multiple semantic consumes")
	}
}

func TestVerifyEmailOTPConcurrentWrongCandidatesCannotBypassBudget(t *testing.T) {
	store := newConsumptionTestStore()
	challenge := store.seedChallenge("signup", "challenge-concurrent-wrong", "123456", 5, 600, testVerificationKey)
	dependencies := Dependencies{Verifications: store, VerificationKey: testVerificationKey}

	const callers = 32
	start := make(chan struct{})
	errs := make(chan error, callers)
	var wg sync.WaitGroup
	for index := 0; index < callers; index++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := VerifyEmailOTP(context.Background(), "signup", challenge.ChallengeID, "000000", dependencies)
			errs <- err
		}()
	}
	close(start)
	wg.Wait()
	close(errs)

	invalid := 0
	exhausted := 0
	for err := range errs {
		var invalidErr *VerificationInvalidError
		var exhaustedErr *VerificationExhaustedError
		switch {
		case errors.As(err, &invalidErr):
			invalid++
		case errors.As(err, &exhaustedErr):
			exhausted++
		default:
			t.Fatalf("unexpected concurrent wrong error = %T %v", err, err)
		}
	}
	if invalid != 4 || exhausted != callers-4 {
		t.Fatalf("concurrent wrong outcomes invalid/exhausted = %d/%d", invalid, exhausted)
	}
	snapshot := store.challengeSnapshot(t, "signup", challenge.ChallengeID)
	if snapshot.failedAttempts.String() != "5" || store.eligibleEvaluations != 5 {
		t.Fatalf("concurrent wrong budget attempts/evaluations = %s/%d, want 5/5", snapshot.failedAttempts, store.eligibleEvaluations)
	}
	if len(store.completions) != 0 {
		t.Fatal("wrong candidates recorded successful verification")
	}
}

func TestVerifyEmailOTPSuccessVsFinalFailureRaceEndsCoherently(t *testing.T) {
	for iteration := 0; iteration < 64; iteration++ {
		store := newConsumptionTestStore()
		challenge := store.seedChallenge("signup", fmt.Sprintf("challenge-race-%d", iteration), "123456", 1, 600, testVerificationKey)
		dependencies := Dependencies{Verifications: store, VerificationKey: testVerificationKey}

		start := make(chan struct{})
		type raceResult struct {
			candidate string
			err       error
		}
		results := make(chan raceResult, 2)
		for _, candidate := range []string{"123456", "000000"} {
			candidate := candidate
			go func() {
				<-start
				_, err := VerifyEmailOTP(context.Background(), "signup", challenge.ChallengeID, candidate, dependencies)
				results <- raceResult{candidate: candidate, err: err}
			}()
		}
		close(start)
		first := <-results
		second := <-results

		snapshot := store.challengeSnapshot(t, "signup", challenge.ChallengeID)
		if snapshot.consumed {
			if store.successTransitions != 1 || len(store.completions) != 1 || snapshot.failedAttempts.Sign() != 0 {
				t.Fatalf("iteration %d: consumed terminal state is incoherent", iteration)
			}
			if first.err != nil && second.err != nil {
				t.Fatalf("iteration %d: consumed state had no successful caller: %v / %v", iteration, first.err, second.err)
			}
			continue
		}

		if snapshot.failedAttempts.String() != "1" || store.successTransitions != 0 || len(store.completions) != 0 {
			t.Fatalf("iteration %d: exhausted terminal state is incoherent", iteration)
		}
		for _, result := range []raceResult{first, second} {
			var exhausted *VerificationExhaustedError
			if !errors.As(result.err, &exhausted) {
				t.Fatalf("iteration %d candidate %q error = %T %v, want exhausted", iteration, result.candidate, result.err, result.err)
			}
		}
	}
}

func TestVerifyEmailOTPRequiresValidKeyBeforeStoreMutation(t *testing.T) {
	for _, key := range [][]byte{nil, []byte("too-short")} {
		store := newConsumptionTestStore()
		challenge := store.seedChallenge("signup", "challenge-key", "123456", 5, 600, testVerificationKey)
		_, err := VerifyEmailOTP(
			context.Background(),
			"signup",
			challenge.ChallengeID,
			"123456",
			Dependencies{Verifications: store, VerificationKey: key},
		)
		var dependency *DependencyError
		if !errors.As(err, &dependency) || !strings.Contains(dependency.Dependency, "verification verifier key") {
			t.Fatalf("invalid verifier key error = %T %v", err, err)
		}
		if store.attemptCalls != 0 || store.eligibleEvaluations != 0 {
			t.Fatal("invalid verifier key reached mutable VerificationStore state")
		}
	}
}

func TestVerifyEmailOTPCorrelationRejectsWrongChallengeFunctionAndTargetTransplant(t *testing.T) {
	store := newConsumptionTestStore()
	challenge := store.seedChallenge("signup", "challenge-correlation", "123456", 5, 600, testVerificationKey)
	dependencies := Dependencies{Verifications: store, VerificationKey: testVerificationKey}

	for _, request := range []struct {
		function    string
		challengeID string
	}{
		{function: "signup", challengeID: "missing-challenge"},
		{function: "other-signup", challengeID: challenge.ChallengeID},
	} {
		_, err := VerifyEmailOTP(context.Background(), request.function, request.challengeID, "123456", dependencies)
		var missing *VerificationChallengeNotFoundError
		if !errors.As(err, &missing) {
			t.Fatalf("wrong correlation error = %T %v", err, err)
		}
	}
	if snapshot := store.challengeSnapshot(t, "signup", challenge.ChallengeID); snapshot.failedAttempts.Sign() != 0 {
		t.Fatal("wrong challenge/function correlation mutated real challenge")
	}

	store.mu.Lock()
	store.challenges[consumptionChallengeKey("signup", challenge.ChallengeID)].challenge.TargetValue = "transplanted@example.com"
	store.mu.Unlock()
	_, err := VerifyEmailOTP(context.Background(), "signup", challenge.ChallengeID, "123456", dependencies)
	var invalid *VerificationInvalidError
	if !errors.As(err, &invalid) {
		t.Fatalf("transplanted target context error = %T %v", err, err)
	}
	if len(store.completions) != 0 {
		t.Fatal("transplanted target context produced verification completion")
	}
}

func TestVerifyEmailOTPSanitizesVerificationStoreErrors(t *testing.T) {
	store := newConsumptionTestStore()
	challenge := store.seedChallenge("signup", "challenge-provider-error", "123456", 5, 600, testVerificationKey)
	store.failAttempt = errors.New("SECRET-VERIFIER-MATERIAL provider-secret database-payload")

	_, err := VerifyEmailOTP(
		context.Background(),
		"signup",
		challenge.ChallengeID,
		"123456",
		Dependencies{Verifications: store, VerificationKey: testVerificationKey},
	)
	var sanitized *verificationConsumptionPersistenceError
	if !errors.As(err, &sanitized) {
		t.Fatalf("sanitized verification-store error = %T %v", err, err)
	}
	for _, secret := range []string{"SECRET-VERIFIER-MATERIAL", "provider-secret", "database-payload", "123456"} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("verification-store error leaked %q", secret)
		}
	}
	snapshot := store.challengeSnapshot(t, "signup", challenge.ChallengeID)
	if snapshot.failedAttempts.Sign() != 0 || snapshot.consumed || len(store.completions) != 0 {
		t.Fatal("provider failure mutated verification lifecycle state")
	}
}

func TestEmailOTPVerifierComparisonUsesStoredContext(t *testing.T) {
	challenge := VerificationCandidateContext{
		ChallengeID: "challenge-constant-time",
		Function:    "signup",
		Identity:    "identity-1",
		TargetField: "email",
		TargetValue: "constant@example.com",
	}
	challenge.Verifier = deriveEmailOTPVerifier(
		testVerificationKey,
		challenge.Function,
		challenge.ChallengeID,
		challenge.TargetField,
		challenge.TargetValue,
		"123456",
	)
	if !emailOTPVerifierMatches(testVerificationKey, challenge, "123456") {
		t.Fatal("maintained verifier comparison rejected correct OTP")
	}
	if emailOTPVerifierMatches(testVerificationKey, challenge, "000000") {
		t.Fatal("maintained verifier comparison accepted wrong OTP")
	}
}

func issueConsumptionTestSignup(t *testing.T, store *consumptionTestStore, withPassword bool) (SignupResult, string) {
	t.Helper()
	input := map[string]any{"email": "consumption@example.com"}
	if withPassword {
		input["password"] = testPassword
	}
	result, err := ExecuteSignup(
		context.Background(),
		verifiedSignupDefinition(withPassword),
		Dependencies{
			Transactions:    store,
			Emails:          store,
			VerificationKey: testVerificationKey,
		},
		input,
	)
	if err != nil {
		t.Fatalf("issue signup challenge: %v", err)
	}
	if result.Verification == nil {
		t.Fatal("issued signup did not return challenge correlation")
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if len(store.messages) != 1 {
		t.Fatalf("issued signup email submissions = %d, want 1", len(store.messages))
	}
	return result, verificationCodeFromMessage(t, store.messages[0])
}

type consumptionTestCompletion struct {
	Function    string
	ChallengeID string
	Identity    IdentityRef
	TargetField string
	TargetValue string
}

type consumptionTestChallenge struct {
	challenge      VerificationChallenge
	createdAt      time.Time
	failedAttempts *big.Int
	consumed       bool
}

type consumptionTestSnapshot struct {
	challenge      VerificationChallenge
	failedAttempts *big.Int
	consumed       bool
}

type consumptionStoredCredential struct {
	identity   IdentityRef
	credential Credential
}

type consumptionTestStore struct {
	mu                  sync.Mutex
	now                 time.Time
	nextIdentity        int
	identities          []Identity
	credentials         []consumptionStoredCredential
	challenges          map[string]*consumptionTestChallenge
	completions         []consumptionTestCompletion
	messages            []EmailMessage
	transactionCalls    int
	commits             int
	attemptCalls        int
	eligibleEvaluations int
	successTransitions  int
	failAttempt         error
}

func newConsumptionTestStore() *consumptionTestStore {
	return &consumptionTestStore{
		now:        time.Date(2026, time.August, 10, 5, 0, 0, 0, time.UTC),
		challenges: make(map[string]*consumptionTestChallenge),
	}
}

func (s *consumptionTestStore) WithinTransaction(
	ctx context.Context,
	fn func(context.Context, TransactionStore) error,
) error {
	s.mu.Lock()
	s.transactionCalls++
	s.mu.Unlock()

	stage := &consumptionTestTransaction{store: s}
	if err := fn(ctx, stage); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for _, identity := range stage.identities {
		s.identities = append(s.identities, cloneIdentity(identity))
	}
	s.credentials = append(s.credentials, stage.credentials...)
	for _, challenge := range stage.challenges {
		clone := cloneVerificationChallenge(challenge)
		s.challenges[consumptionChallengeKey(clone.Function, clone.ChallengeID)] = &consumptionTestChallenge{
			challenge:      clone,
			createdAt:      s.now,
			failedAttempts: big.NewInt(0),
		}
	}
	s.commits++
	return nil
}

func (s *consumptionTestStore) Submit(ctx context.Context, message EmailMessage) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.commits == 0 {
		return errors.New("email submitted before commit")
	}
	s.messages = append(s.messages, message)
	return nil
}

func (s *consumptionTestStore) ApplyVerificationAttempt(
	ctx context.Context,
	attempt VerificationAttempt,
) (VerificationAttemptResult, error) {
	if err := ctx.Err(); err != nil {
		return VerificationAttemptResult{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.attemptCalls++
	if s.failAttempt != nil {
		return VerificationAttemptResult{}, s.failAttempt
	}

	state, ok := s.challenges[consumptionChallengeKey(attempt.Function, attempt.ChallengeID)]
	if !ok {
		return VerificationAttemptResult{Outcome: VerificationAttemptNotFound}, nil
	}
	if state.consumed {
		return VerificationAttemptResult{Outcome: VerificationAttemptConsumed}, nil
	}
	if consumptionChallengeExpired(s.now, state.createdAt, state.challenge.TTLSeconds) {
		return VerificationAttemptResult{Outcome: VerificationAttemptExpired}, nil
	}
	if state.failedAttempts.Cmp(state.challenge.MaxAttempts) >= 0 {
		return VerificationAttemptResult{Outcome: VerificationAttemptExhausted}, nil
	}

	candidateContext := VerificationCandidateContext{
		ChallengeID: state.challenge.ChallengeID,
		Function:    state.challenge.Function,
		Identity:    state.challenge.Identity,
		TargetField: state.challenge.TargetField,
		TargetValue: state.challenge.TargetValue,
		Verifier:    append([]byte(nil), state.challenge.Verifier...),
	}
	s.eligibleEvaluations++
	if attempt.Evaluate(candidateContext) {
		state.consumed = true
		s.successTransitions++
		s.completions = append(s.completions, consumptionTestCompletion{
			Function:    state.challenge.Function,
			ChallengeID: state.challenge.ChallengeID,
			Identity:    state.challenge.Identity,
			TargetField: state.challenge.TargetField,
			TargetValue: state.challenge.TargetValue,
		})
		return VerificationAttemptResult{Outcome: VerificationAttemptSucceeded}, nil
	}

	state.failedAttempts.Add(state.failedAttempts, big.NewInt(1))
	if state.failedAttempts.Cmp(state.challenge.MaxAttempts) >= 0 {
		return VerificationAttemptResult{Outcome: VerificationAttemptExhausted}, nil
	}
	return VerificationAttemptResult{Outcome: VerificationAttemptInvalid}, nil
}

func (s *consumptionTestStore) seedChallenge(
	function string,
	challengeID string,
	otp string,
	maxAttempts int64,
	ttlSeconds int64,
	key []byte,
) VerificationChallenge {
	challenge := VerificationChallenge{
		ChallengeID: challengeID,
		Function:    function,
		Identity:    IdentityRef("identity-seeded"),
		TargetField: "email",
		TargetValue: "seeded@example.com",
		TTLSeconds:  big.NewInt(ttlSeconds),
		MaxAttempts: big.NewInt(maxAttempts),
	}
	challenge.Verifier = deriveEmailOTPVerifier(
		key,
		challenge.Function,
		challenge.ChallengeID,
		challenge.TargetField,
		challenge.TargetValue,
		otp,
	)

	s.mu.Lock()
	defer s.mu.Unlock()
	s.challenges[consumptionChallengeKey(function, challengeID)] = &consumptionTestChallenge{
		challenge:      cloneVerificationChallenge(challenge),
		createdAt:      s.now,
		failedAttempts: big.NewInt(0),
	}
	return challenge
}

func (s *consumptionTestStore) advance(duration time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now = s.now.Add(duration)
}

func (s *consumptionTestStore) challengeSnapshot(t *testing.T, function, challengeID string) consumptionTestSnapshot {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	state, ok := s.challenges[consumptionChallengeKey(function, challengeID)]
	if !ok {
		t.Fatalf("challenge %q/%q was not found", function, challengeID)
	}
	return consumptionTestSnapshot{
		challenge:      cloneVerificationChallenge(state.challenge),
		failedAttempts: new(big.Int).Set(state.failedAttempts),
		consumed:       state.consumed,
	}
}

func consumptionChallengeKey(function, challengeID string) string {
	return function + "\x00" + challengeID
}

func consumptionChallengeExpired(now, createdAt time.Time, ttlSeconds *big.Int) bool {
	if ttlSeconds == nil || ttlSeconds.Sign() <= 0 {
		return true
	}
	elapsed := now.Sub(createdAt)
	if elapsed < 0 {
		return false
	}
	elapsedSeconds := big.NewInt(int64(elapsed / time.Second))
	return elapsedSeconds.Cmp(ttlSeconds) >= 0
}

type consumptionTestTransaction struct {
	store       *consumptionTestStore
	identities  []Identity
	credentials []consumptionStoredCredential
	challenges  []VerificationChallenge
}

func (t *consumptionTestTransaction) CreateIdentity(ctx context.Context, identity Identity) (IdentityRef, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	t.store.mu.Lock()
	t.store.nextIdentity++
	ref := IdentityRef(fmt.Sprintf("consumption-identity-%d", t.store.nextIdentity))
	t.store.mu.Unlock()
	t.identities = append(t.identities, cloneIdentity(identity))
	return ref, nil
}

func (t *consumptionTestTransaction) StoreCredential(
	ctx context.Context,
	identity IdentityRef,
	credential Credential,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	t.credentials = append(t.credentials, consumptionStoredCredential{identity: identity, credential: credential})
	return nil
}

func (t *consumptionTestTransaction) CreateVerificationChallenge(
	ctx context.Context,
	challenge VerificationChallenge,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	t.challenges = append(t.challenges, cloneVerificationChallenge(challenge))
	return nil
}

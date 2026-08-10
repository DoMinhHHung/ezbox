package execution

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/DoMinhHHung/beebox/apps/runtime/internal/plan"
	authfunction "github.com/DoMinhHHung/beebox/functions/auth"
)

func TestValidatedVerifiedSignupCanConsumeIssuedEmailOTPInProcess(t *testing.T) {
	data := passwordlessVerifiedManifest(t)
	validator := newExecutionValidator(t)
	canonical, err := validator.ParseAndValidate(data)
	if err != nil {
		t.Fatalf("validate verified Manifest: %v", err)
	}
	runtimePlan := plan.Build(canonical)

	issuance := &verificationExecutionCapabilities{}
	consumption := &runtimeVerificationConsumptionStore{}
	executor := New(runtimePlan, authfunction.Dependencies{
		Transactions:    issuance,
		Emails:          issuance,
		Verifications:   consumption,
		VerificationKey: runtimeVerificationKey,
	})

	issued, err := executor.Execute(
		context.Background(),
		"signup",
		map[string]any{"email": "consume-runtime@example.com"},
	)
	if err != nil {
		t.Fatalf("issue Runtime challenge: %v", err)
	}
	if issued.Verification == nil || len(issuance.challenges) != 1 || len(issuance.messages) != 1 {
		t.Fatal("Runtime issuance did not produce challenge/message correlation")
	}
	consumption.challenge = issuance.challenges[0]
	otp := runtimeVerificationCode(t, issuance.messages[0])

	result, err := executor.VerifyEmailOTP(
		context.Background(),
		"signup",
		issued.Verification.ChallengeID,
		otp,
	)
	if err != nil {
		t.Fatalf("consume Runtime challenge: %v", err)
	}
	if result.ChallengeID != issued.Verification.ChallengeID || !consumption.consumed {
		t.Fatal("Runtime consumption lost challenge correlation or atomic consume")
	}

	_, err = executor.VerifyEmailOTP(
		context.Background(),
		"signup",
		issued.Verification.ChallengeID,
		otp,
	)
	var replay *authfunction.VerificationConsumedError
	if !errors.As(err, &replay) {
		t.Fatalf("Runtime replay error = %T %v", err, err)
	}
}

func TestRuntimeRejectsEmailOTPConsumptionWhenFunctionDidNotDeclareVerification(t *testing.T) {
	executor := New(plan.Plan{Functions: []plan.Function{{
		Name: "plain-signup",
		Kind: "beebox.auth.signup",
	}}}, authfunction.Dependencies{})

	_, err := executor.VerifyEmailOTP(context.Background(), "plain-signup", "challenge", "123456")
	var unsupported *authfunction.UnsupportedExecutionError
	if !errors.As(err, &unsupported) || !strings.Contains(unsupported.Feature, "not declared") {
		t.Fatalf("no-verification consumption error = %T %v", err, err)
	}
}

type runtimeVerificationConsumptionStore struct {
	challenge authfunction.VerificationChallenge
	consumed  bool
}

func (s *runtimeVerificationConsumptionStore) ApplyVerificationAttempt(
	ctx context.Context,
	attempt authfunction.VerificationAttempt,
) (authfunction.VerificationAttemptResult, error) {
	if err := ctx.Err(); err != nil {
		return authfunction.VerificationAttemptResult{}, err
	}
	if attempt.Function != s.challenge.Function || attempt.ChallengeID != s.challenge.ChallengeID {
		return authfunction.VerificationAttemptResult{Outcome: authfunction.VerificationAttemptNotFound}, nil
	}
	if s.consumed {
		return authfunction.VerificationAttemptResult{Outcome: authfunction.VerificationAttemptConsumed}, nil
	}
	if !attempt.Evaluate(authfunction.VerificationCandidateContext{
		ChallengeID: s.challenge.ChallengeID,
		Function:    s.challenge.Function,
		Identity:    s.challenge.Identity,
		TargetField: s.challenge.TargetField,
		TargetValue: s.challenge.TargetValue,
		Verifier:    append([]byte(nil), s.challenge.Verifier...),
	}) {
		return authfunction.VerificationAttemptResult{Outcome: authfunction.VerificationAttemptInvalid}, nil
	}
	s.consumed = true
	return authfunction.VerificationAttemptResult{Outcome: authfunction.VerificationAttemptSucceeded}, nil
}

func runtimeVerificationCode(t *testing.T, message authfunction.EmailMessage) string {
	t.Helper()
	const prefix = "Your BeeBox verification code is "
	if !strings.HasPrefix(message.Body, prefix) || !strings.HasSuffix(message.Body, ".") {
		t.Fatalf("unexpected Runtime verification email body %q", message.Body)
	}
	return strings.TrimSuffix(strings.TrimPrefix(message.Body, prefix), ".")
}

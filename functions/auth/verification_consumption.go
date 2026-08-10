package auth

import (
	"context"
	"crypto/hmac"
	"fmt"
)

// VerificationCandidateContext is the immutable challenge context exposed only
// while VerificationStore applies one atomic candidate transition. It contains
// verifier material but never plaintext OTP state.
type VerificationCandidateContext struct {
	ChallengeID string
	Function    string
	Identity    IdentityRef
	TargetField string
	TargetValue string
	Verifier    []byte
}

// VerificationCandidateEvaluator is maintained BeeBox verification behavior.
// VerificationStore invokes it only for an eligible active challenge while the
// store still owns the atomic state transition. Providers must not persist the
// evaluator or any candidate secret captured by it.
type VerificationCandidateEvaluator func(VerificationCandidateContext) bool

// VerificationAttempt is the provider-neutral semantic request for one
// challenge attempt. It deliberately exposes no Get/Set/Increment/CAS/TTL
// mechanism; providers choose their own implementation while preserving the
// atomic lifecycle transition.
type VerificationAttempt struct {
	Function    string
	ChallengeID string
	Evaluate    VerificationCandidateEvaluator
}

// VerificationAttemptOutcome is the complete semantic result of one atomic
// VerificationStore attempt transition.
type VerificationAttemptOutcome uint8

const (
	VerificationAttemptSucceeded VerificationAttemptOutcome = iota + 1
	VerificationAttemptInvalid
	VerificationAttemptExpired
	VerificationAttemptExhausted
	VerificationAttemptConsumed
	VerificationAttemptNotFound
)

// VerificationAttemptResult contains only the semantic transition outcome.
// Successful transition durability, including BeeBox-owned completion state,
// is part of VerificationStore's guarantee rather than caller-managed state.
type VerificationAttemptResult struct {
	Outcome VerificationAttemptOutcome
}

// VerificationStore is the minimum provider-neutral lifecycle boundary needed
// by email OTP consumption. ApplyVerificationAttempt must atomically:
//   - resolve the requested function/challenge correlation;
//   - reject expired, exhausted, or consumed state before candidate evaluation;
//   - evaluate at most one eligible candidate against immutable challenge context;
//   - on failure, account exactly one failed attempt and make the challenge
//     exhausted when that attempt reaches maxAttempts;
//   - on success, consume the challenge and durably record BeeBox-owned
//     verification completion for its bound identity subject and target.
//
// The challenge lifetime begins at durable challenge creation. Expiry checking
// therefore belongs to this store transition boundary; provider-specific clock,
// TTL, lock, transaction, CAS, or script mechanisms are not exposed here.
// Concurrent callers must observe one serialized semantic transition. Once a
// transition is durable, implementations must return its semantic outcome
// rather than a cancellation error that would imply the mutation disappeared.
//
// This is an initial internal execution boundary, not a frozen public adapter
// contract.
type VerificationStore interface {
	ApplyVerificationAttempt(context.Context, VerificationAttempt) (VerificationAttemptResult, error)
}

// EmailOTPVerificationResult is Runtime-internal successful consumption
// correlation. It deliberately excludes OTP, verifier, key, target value, and
// arbitrary provider state.
type EmailOTPVerificationResult struct {
	ChallengeID string
}

// VerificationInvalidError means one eligible candidate was incorrect and the
// challenge still has failed-attempt budget remaining.
type VerificationInvalidError struct {
	Function    string
	ChallengeID string
}

func (e *VerificationInvalidError) Error() string {
	return fmt.Sprintf("function %q: verification code is invalid for challenge %q", e.Function, e.ChallengeID)
}

// VerificationExpiredError means the challenge lifetime has elapsed. Expired
// challenges cannot be revived by a correct candidate.
type VerificationExpiredError struct {
	Function    string
	ChallengeID string
}

func (e *VerificationExpiredError) Error() string {
	return fmt.Sprintf("function %q: verification challenge %q is expired", e.Function, e.ChallengeID)
}

// VerificationExhaustedError means the challenge has reached its exact maximum
// failed-candidate budget. A final wrong attempt that reaches maxAttempts also
// returns this terminal semantic outcome.
type VerificationExhaustedError struct {
	Function    string
	ChallengeID string
}

func (e *VerificationExhaustedError) Error() string {
	return fmt.Sprintf("function %q: verification challenge %q is exhausted", e.Function, e.ChallengeID)
}

// VerificationConsumedError means a prior successful transition already
// consumed the challenge. Replays cannot succeed or mutate attempt accounting.
type VerificationConsumedError struct {
	Function    string
	ChallengeID string
}

func (e *VerificationConsumedError) Error() string {
	return fmt.Sprintf("function %q: verification challenge %q was already consumed", e.Function, e.ChallengeID)
}

// VerificationChallengeNotFoundError is the safe semantic outcome for an
// unknown function/challenge correlation. It intentionally reveals no storage
// details.
type VerificationChallengeNotFoundError struct {
	Function    string
	ChallengeID string
}

func (e *VerificationChallengeNotFoundError) Error() string {
	return fmt.Sprintf("function %q: verification challenge %q was not found", e.Function, e.ChallengeID)
}

// VerifyEmailOTP consumes one existing email_otp challenge through the atomic
// VerificationStore transition. Candidate OTP material stays in maintained Go
// memory and never becomes a store field or normal result/error value.
func VerifyEmailOTP(
	ctx context.Context,
	function string,
	challengeID string,
	candidateOTP string,
	dependencies Dependencies,
) (EmailOTPVerificationResult, error) {
	if err := ctx.Err(); err != nil {
		return EmailOTPVerificationResult{}, err
	}
	if len(dependencies.VerificationKey) < verificationKeyMinBytes {
		return EmailOTPVerificationResult{}, &DependencyError{Dependency: "verification verifier key with at least 32 bytes"}
	}
	if dependencies.Verifications == nil {
		return EmailOTPVerificationResult{}, &DependencyError{Dependency: "verification store"}
	}

	verificationKey := append([]byte(nil), dependencies.VerificationKey...)
	defer clear(verificationKey)

	attempt := VerificationAttempt{
		Function:    function,
		ChallengeID: challengeID,
		Evaluate: func(challenge VerificationCandidateContext) bool {
			if challenge.Function != function || challenge.ChallengeID != challengeID {
				return false
			}
			return emailOTPVerifierMatches(verificationKey, challenge, candidateOTP)
		},
	}

	transition, err := dependencies.Verifications.ApplyVerificationAttempt(ctx, attempt)
	if err != nil {
		return EmailOTPVerificationResult{}, sanitizeVerificationConsumptionError(err)
	}

	switch transition.Outcome {
	case VerificationAttemptSucceeded:
		return EmailOTPVerificationResult{ChallengeID: challengeID}, nil
	case VerificationAttemptInvalid:
		return EmailOTPVerificationResult{}, &VerificationInvalidError{Function: function, ChallengeID: challengeID}
	case VerificationAttemptExpired:
		return EmailOTPVerificationResult{}, &VerificationExpiredError{Function: function, ChallengeID: challengeID}
	case VerificationAttemptExhausted:
		return EmailOTPVerificationResult{}, &VerificationExhaustedError{Function: function, ChallengeID: challengeID}
	case VerificationAttemptConsumed:
		return EmailOTPVerificationResult{}, &VerificationConsumedError{Function: function, ChallengeID: challengeID}
	case VerificationAttemptNotFound:
		return EmailOTPVerificationResult{}, &VerificationChallengeNotFoundError{Function: function, ChallengeID: challengeID}
	default:
		return EmailOTPVerificationResult{}, fmt.Errorf("function %q: verification store returned an unsupported attempt outcome", function)
	}
}

func emailOTPVerifierMatches(
	key []byte,
	challenge VerificationCandidateContext,
	candidateOTP string,
) bool {
	candidateVerifier := deriveEmailOTPVerifier(
		key,
		challenge.Function,
		challenge.ChallengeID,
		challenge.TargetField,
		challenge.TargetValue,
		candidateOTP,
	)
	return hmac.Equal(candidateVerifier, challenge.Verifier)
}

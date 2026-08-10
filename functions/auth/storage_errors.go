package auth

import (
	"context"
	"errors"
	"fmt"
)

// These errors are maintained execution errors. They intentionally do not wrap
// arbitrary storage/provider errors because those errors may contain sensitive
// credential, verifier, payload, or infrastructure details.
type identityPersistenceError struct{}

func (*identityPersistenceError) Error() string {
	return "identity persistence failed"
}

type credentialPersistenceError struct {
	Field string
}

func (e *credentialPersistenceError) Error() string {
	if e.Field == "" {
		return "credential persistence failed"
	}
	return fmt.Sprintf("credential persistence failed for field %q", e.Field)
}

type verificationChallengePersistenceError struct{}

func (*verificationChallengePersistenceError) Error() string {
	return "verification challenge persistence failed"
}

type verificationConsumptionPersistenceError struct{}

func (*verificationConsumptionPersistenceError) Error() string {
	return "verification challenge consumption failed"
}

// VerificationEnrollmentExpiredError reports that a challenge enrolled inside
// the signup storage transaction reached its canonical TTL before that
// transaction could commit. The error deliberately carries no provider,
// challenge, OTP, verifier, target-value, or infrastructure details.
type VerificationEnrollmentExpiredError struct{}

func (*VerificationEnrollmentExpiredError) Error() string {
	return "verification challenge expired before signup commit"
}

func sanitizeIdentityPersistenceError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	var conflict *IdentityConflictError
	if errors.As(err, &conflict) {
		return conflict
	}
	return &identityPersistenceError{}
}

func sanitizeCredentialPersistenceError(field string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	return &credentialPersistenceError{Field: field}
}

func sanitizeVerificationChallengePersistenceError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	return &verificationChallengePersistenceError{}
}

func sanitizeVerificationConsumptionError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	return &verificationConsumptionPersistenceError{}
}

func sanitizeSignupTransactionError(function string, err error) error {
	if err == nil {
		return nil
	}

	if cause := safeSignupTransactionCause(err); cause != nil {
		return fmt.Errorf("function %q: signup transaction: %w", function, cause)
	}
	return fmt.Errorf("function %q: signup transaction failed", function)
}

func safeSignupTransactionCause(err error) error {
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}

	var conflict *IdentityConflictError
	if errors.As(err, &conflict) {
		return conflict
	}
	var dependency *DependencyError
	if errors.As(err, &dependency) {
		return dependency
	}
	var identity *identityPersistenceError
	if errors.As(err, &identity) {
		return identity
	}
	var credential *credentialPersistenceError
	if errors.As(err, &credential) {
		return credential
	}
	var challenge *verificationChallengePersistenceError
	if errors.As(err, &challenge) {
		return challenge
	}
	var enrollmentExpired *VerificationEnrollmentExpiredError
	if errors.As(err, &enrollmentExpired) {
		return enrollmentExpired
	}
	return nil
}

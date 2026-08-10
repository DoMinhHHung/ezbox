package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash"
	"math/big"
)

const (
	emailOTPDigits                 = 6
	verificationChallengeIDBytes = 32
	verificationKeyMinBytes       = 32
)

var emailOTPUpperBound = big.NewInt(1_000_000)

// VerificationDefinition is Runtime-derived implementation state for the
// currently maintained auth.signup verification method. It is not a canonical
// BeeBox protocol contract.
type VerificationDefinition struct {
	Method      string
	Field       string
	TTLSeconds  *big.Int
	MaxAttempts *big.Int
}

// VerificationChallenge is the provider-neutral durable state created by the
// issuance slice. Plaintext OTP values never cross this boundary.
type VerificationChallenge struct {
	ChallengeID string
	Function    string
	Identity    IdentityRef
	TargetField string
	TargetValue string
	Verifier    []byte
	TTLSeconds  *big.Int
	MaxAttempts *big.Int
}

// VerificationChallengeStore is the minimum transactional challenge-creation
// boundary needed by this execution slice. It is not a frozen public adapter
// contract and intentionally exposes no generic CRUD or provider operations.
type VerificationChallengeStore interface {
	CreateVerificationChallenge(context.Context, VerificationChallenge) error
}

// EmailMessage is maintained BeeBox email content handed to the configured
// EmailSender implementation after signup storage has committed.
type EmailMessage struct {
	Recipient string
	Subject   string
	Body      string
}

// EmailSender is the minimum provider-neutral email submission boundary needed
// by this execution slice. It is not a frozen public adapter contract.
type EmailSender interface {
	Submit(context.Context, EmailMessage) error
}

// VerificationResult exposes only opaque correlation needed by a later
// verification-consumption slice. It never contains OTP or verifier material.
type VerificationResult struct {
	ChallengeID string
}

// PostCommitVerificationDispatchError means signup/challenge storage already
// committed but verification email submission did not complete successfully.
// Provider errors are deliberately not wrapped because they may contain
// message bodies, credentials, or other sensitive provider details.
type PostCommitVerificationDispatchError struct {
	Function    string
	ChallengeID string
}

func (e *PostCommitVerificationDispatchError) Error() string {
	return fmt.Sprintf(
		"function %q: verification email dispatch failed after signup commit for challenge %q; committed signup state was not rolled back",
		e.Function,
		e.ChallengeID,
	)
}

type preparedVerification struct {
	challenge VerificationChallenge
	message   EmailMessage
}

func validateVerificationExecution(definition SignupDefinition, dependencies Dependencies) error {
	verification := definition.Verification
	if verification == nil {
		return nil
	}
	if verification.Method != "email_otp" {
		return &UnsupportedExecutionError{
			Function: definition.Name,
			Feature:  fmt.Sprintf("verification method %q", verification.Method),
		}
	}
	if !definition.AtomicStorage {
		return fmt.Errorf(
			"function %q: internal execution plan requires email_otp verification without an atomic signup transaction",
			definition.Name,
		)
	}
	if verification.TTLSeconds == nil || verification.TTLSeconds.Sign() <= 0 {
		return fmt.Errorf("function %q: verification ttlSeconds must be a positive exact integer", definition.Name)
	}
	if verification.MaxAttempts == nil || verification.MaxAttempts.Sign() <= 0 {
		return fmt.Errorf("function %q: verification maxAttempts must be a positive exact integer", definition.Name)
	}
	if len(dependencies.VerificationKey) < verificationKeyMinBytes {
		return &DependencyError{Dependency: "verification verifier key with at least 32 bytes"}
	}
	if dependencies.Emails == nil {
		return &DependencyError{Dependency: "email sender"}
	}
	if dependencies.Transactions == nil {
		return &DependencyError{Dependency: "atomic signup transaction"}
	}
	return nil
}

func prepareEmailOTP(
	definition SignupDefinition,
	identity Identity,
	verificationKey []byte,
) (preparedVerification, error) {
	verification := definition.Verification
	if verification == nil || verification.Method != "email_otp" {
		return preparedVerification{}, fmt.Errorf("function %q: internal email OTP verification definition is unavailable", definition.Name)
	}

	target, ok := identity.Fields[verification.Field]
	if !ok {
		return preparedVerification{}, &InputError{
			Function: definition.Name,
			Field:    verification.Field,
			Reason:   "verification target is required when email_otp is declared",
		}
	}
	recipient, ok := target.(string)
	if !ok || recipient == "" {
		return preparedVerification{}, &InputError{
			Function: definition.Name,
			Field:    verification.Field,
			Reason:   "verification target must be a non-empty email value",
		}
	}

	otp, err := generateEmailOTP()
	if err != nil {
		return preparedVerification{}, fmt.Errorf("function %q: generate verification code: %w", definition.Name, err)
	}
	challengeID, err := generateVerificationChallengeID()
	if err != nil {
		return preparedVerification{}, fmt.Errorf("function %q: generate verification challenge identity: %w", definition.Name, err)
	}
	verifier := deriveEmailOTPVerifier(
		verificationKey,
		definition.Name,
		challengeID,
		verification.Field,
		recipient,
		otp,
	)

	return preparedVerification{
		challenge: VerificationChallenge{
			ChallengeID: challengeID,
			Function:    definition.Name,
			TargetField: verification.Field,
			TargetValue: recipient,
			Verifier:    verifier,
			TTLSeconds:  new(big.Int).Set(verification.TTLSeconds),
			MaxAttempts: new(big.Int).Set(verification.MaxAttempts),
		},
		message: EmailMessage{
			Recipient: recipient,
			Subject:   "BeeBox verification code",
			Body:      fmt.Sprintf("Your BeeBox verification code is %s.", otp),
		},
	}, nil
}

func generateEmailOTP() (string, error) {
	value, err := rand.Int(rand.Reader, emailOTPUpperBound)
	if err != nil {
		return "", fmt.Errorf("read cryptographic randomness: %w", err)
	}
	return fmt.Sprintf("%0*d", emailOTPDigits, value.Int64()), nil
}

func generateVerificationChallengeID() (string, error) {
	value := make([]byte, verificationChallengeIDBytes)
	if _, err := rand.Read(value); err != nil {
		return "", fmt.Errorf("read cryptographic randomness: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func deriveEmailOTPVerifier(
	key []byte,
	function string,
	challengeID string,
	targetField string,
	targetValue string,
	otp string,
) []byte {
	mac := hmac.New(sha256.New, key)
	writeVerifierPart(mac, "beebox.email_otp.verifier.v1")
	writeVerifierPart(mac, function)
	writeVerifierPart(mac, challengeID)
	writeVerifierPart(mac, targetField)
	writeVerifierPart(mac, targetValue)
	writeVerifierPart(mac, otp)
	return mac.Sum(nil)
}

func writeVerifierPart(mac hash.Hash, value string) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	_, _ = mac.Write(length[:])
	_, _ = mac.Write([]byte(value))
}

func cloneVerificationChallenge(source VerificationChallenge) VerificationChallenge {
	clone := source
	clone.Verifier = append([]byte(nil), source.Verifier...)
	if source.TTLSeconds != nil {
		clone.TTLSeconds = new(big.Int).Set(source.TTLSeconds)
	}
	if source.MaxAttempts != nil {
		clone.MaxAttempts = new(big.Int).Set(source.MaxAttempts)
	}
	return clone
}

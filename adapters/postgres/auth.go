package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"time"

	auth "github.com/DoMinhHHung/beebox/functions/auth"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Adapter is the first PostgreSQL implementation of BeeBox's current auth
// semantic storage boundaries. Its Go shape is internal/unfrozen provider work,
// not a public BeeBox provider SDK contract.
type Adapter struct {
	pool *pgxpool.Pool
}

var (
	_ auth.IdentityStore              = (*Adapter)(nil)
	_ auth.TransactionManager         = (*Adapter)(nil)
	_ auth.VerificationStore          = (*Adapter)(nil)
	_ auth.TransactionStore           = (*transactionStore)(nil)
	_ auth.VerificationChallengeStore = (*transactionStore)(nil)
)

// New constructs an adapter around an already configured PostgreSQL pool.
// Runtime provider resolution/configuration deliberately remains outside this slice.
func New(pool *pgxpool.Pool) (*Adapter, error) {
	if pool == nil {
		return nil, errors.New("postgres auth adapter requires a connection pool")
	}
	return &Adapter{pool: pool}, nil
}

func (a *Adapter) CreateIdentity(ctx context.Context, identity auth.Identity) (auth.IdentityRef, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if a == nil || a.pool == nil {
		return "", errors.New("postgres auth adapter is not initialized")
	}

	var ref auth.IdentityRef
	err := a.withTransaction(ctx, func(txCtx context.Context, store *transactionStore) error {
		created, err := store.CreateIdentity(txCtx, identity)
		if err != nil {
			return err
		}
		ref = created
		return nil
	})
	if err != nil {
		return "", err
	}
	return ref, nil
}

func (a *Adapter) WithinTransaction(
	ctx context.Context,
	fn func(context.Context, auth.TransactionStore) error,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if a == nil || a.pool == nil {
		return errors.New("postgres auth adapter is not initialized")
	}
	if fn == nil {
		return errors.New("postgres auth transaction callback is unavailable")
	}

	return a.withTransaction(ctx, func(txCtx context.Context, store *transactionStore) error {
		return fn(txCtx, store)
	})
}

func (a *Adapter) withTransaction(
	ctx context.Context,
	fn func(context.Context, *transactionStore) error,
) error {
	tx, err := a.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return safePostgresError("begin transaction", err)
	}
	store := &transactionStore{tx: tx}

	if err := fn(ctx, store); err != nil {
		_ = tx.Rollback(context.WithoutCancel(ctx))
		return err
	}
	if err := ctx.Err(); err != nil {
		_ = tx.Rollback(context.WithoutCancel(ctx))
		return err
	}
	if err := store.validateEnrolledVerificationChallenges(ctx); err != nil {
		_ = tx.Rollback(context.WithoutCancel(ctx))
		return err
	}
	if err := tx.Commit(context.WithoutCancel(ctx)); err != nil {
		return safePostgresError("commit transaction", err)
	}
	return nil
}

type enrolledVerificationChallenge struct {
	createdAt  time.Time
	ttlSeconds *big.Int
}

type transactionStore struct {
	tx                    pgx.Tx
	enrolledVerifications []enrolledVerificationChallenge
}

func (s *transactionStore) CreateIdentity(ctx context.Context, identity auth.Identity) (auth.IdentityRef, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if s == nil || s.tx == nil {
		return "", errors.New("postgres auth transaction store is not initialized")
	}
	fieldsJSON, uniqueValues, err := encodeIdentity(identity)
	if err != nil {
		return "", err
	}

	for _, unique := range uniqueValues {
		if _, err := s.tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1, $2)`, unique.lockHigh, unique.lockLow); err != nil {
			return "", safePostgresError("lock semantic identity uniqueness", err)
		}

		var exists bool
		err := s.tx.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1
				FROM beebox_auth_identity_unique_values
				WHERE lock_key_high = $1
				  AND lock_key_low = $2
				  AND field_name = $3
				  AND value_type = $4
				  AND value_text = $5
			)`,
			unique.lockHigh,
			unique.lockLow,
			unique.field,
			unique.valueType,
			unique.valueText,
		).Scan(&exists)
		if err != nil {
			return "", safePostgresError("check semantic identity uniqueness", err)
		}
		if exists {
			return "", &auth.IdentityConflictError{Field: unique.field}
		}
	}

	identityRef := uuid.NewString()
	if _, err := s.tx.Exec(ctx, `
		INSERT INTO beebox_auth_identities (identity_ref, fields)
		VALUES ($1::uuid, $2::jsonb)`,
		identityRef,
		string(fieldsJSON),
	); err != nil {
		return "", safePostgresError("persist identity", err)
	}

	for _, unique := range uniqueValues {
		if _, err := s.tx.Exec(ctx, `
			INSERT INTO beebox_auth_identity_unique_values (
				identity_ref,
				field_name,
				value_type,
				value_text,
				lock_key_high,
				lock_key_low
			)
			VALUES ($1::uuid, $2, $3, $4, $5, $6)`,
			identityRef,
			unique.field,
			unique.valueType,
			unique.valueText,
			unique.lockHigh,
			unique.lockLow,
		); err != nil {
			return "", safePostgresError("persist semantic identity uniqueness", err)
		}
	}

	return auth.IdentityRef(identityRef), nil
}

func (s *transactionStore) StoreCredential(
	ctx context.Context,
	identity auth.IdentityRef,
	credential auth.Credential,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || s.tx == nil {
		return errors.New("postgres auth transaction store is not initialized")
	}

	if _, err := s.tx.Exec(ctx, `
		INSERT INTO beebox_auth_credentials (
			identity_ref,
			field_name,
			algorithm,
			encoded
		)
		VALUES ($1::uuid, $2, $3, $4)`,
		string(identity),
		credential.Field,
		credential.Algorithm,
		credential.Encoded,
	); err != nil {
		return safePostgresError("persist credential", err)
	}
	return nil
}

func (s *transactionStore) CreateVerificationChallenge(
	ctx context.Context,
	challenge auth.VerificationChallenge,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || s.tx == nil {
		return errors.New("postgres auth transaction store is not initialized")
	}

	ttlSeconds, err := positiveExactIntegerText(challenge.TTLSeconds, "verification ttlSeconds")
	if err != nil {
		return err
	}
	maxAttempts, err := positiveExactIntegerText(challenge.MaxAttempts, "verification maxAttempts")
	if err != nil {
		return err
	}
	if len(challenge.Verifier) == 0 {
		return errors.New("postgres verification challenge verifier is unavailable")
	}

	var createdAt time.Time
	if err := s.tx.QueryRow(ctx, `
		INSERT INTO beebox_auth_verification_challenges (
			function_name,
			challenge_id,
			identity_ref,
			target_field,
			target_value,
			verifier,
			created_at,
			ttl_seconds,
			max_attempts,
			failed_attempts,
			consumed_at
		)
		VALUES ($1, $2, $3::uuid, $4, $5, $6, clock_timestamp(), $7, $8, '0', NULL)
		RETURNING created_at`,
		challenge.Function,
		challenge.ChallengeID,
		string(challenge.Identity),
		challenge.TargetField,
		challenge.TargetValue,
		append([]byte(nil), challenge.Verifier...),
		ttlSeconds,
		maxAttempts,
	).Scan(&createdAt); err != nil {
		return safePostgresError("persist verification challenge", err)
	}

	s.enrolledVerifications = append(s.enrolledVerifications, enrolledVerificationChallenge{
		createdAt:  createdAt,
		ttlSeconds: new(big.Int).Set(challenge.TTLSeconds),
	})
	return nil
}

func (s *transactionStore) validateEnrolledVerificationChallenges(ctx context.Context) error {
	if len(s.enrolledVerifications) == 0 {
		return nil
	}
	var observedAt time.Time
	if err := s.tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&observedAt); err != nil {
		return safePostgresError("check verification challenge eligibility before commit", err)
	}
	for _, challenge := range s.enrolledVerifications {
		if verificationChallengeExpired(observedAt, challenge.createdAt, challenge.ttlSeconds) {
			return &auth.VerificationEnrollmentExpiredError{}
		}
	}
	return nil
}

func (a *Adapter) ApplyVerificationAttempt(
	ctx context.Context,
	attempt auth.VerificationAttempt,
) (auth.VerificationAttemptResult, error) {
	if err := ctx.Err(); err != nil {
		return auth.VerificationAttemptResult{}, err
	}
	if a == nil || a.pool == nil {
		return auth.VerificationAttemptResult{}, errors.New("postgres auth adapter is not initialized")
	}
	if attempt.Evaluate == nil {
		return auth.VerificationAttemptResult{}, errors.New("postgres verification candidate evaluator is unavailable")
	}

	tx, err := a.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return auth.VerificationAttemptResult{}, safePostgresError("begin verification transition", err)
	}
	rollback := func() {
		_ = tx.Rollback(context.WithoutCancel(ctx))
	}

	var (
		identityRef     string
		targetField     string
		targetValue     string
		verifier        []byte
		createdAt       time.Time
		ttlText         string
		maxAttemptsText string
		failedText      string
		consumed        bool
		observedAt      time.Time
	)

	err = tx.QueryRow(ctx, `
		SELECT
			identity_ref::text,
			target_field,
			target_value,
			verifier,
			created_at,
			ttl_seconds,
			max_attempts,
			failed_attempts,
			consumed_at IS NOT NULL,
			clock_timestamp()
		FROM beebox_auth_verification_challenges
		WHERE function_name = $1
		  AND challenge_id = $2
		FOR UPDATE`,
		attempt.Function,
		attempt.ChallengeID,
	).Scan(
		&identityRef,
		&targetField,
		&targetValue,
		&verifier,
		&createdAt,
		&ttlText,
		&maxAttemptsText,
		&failedText,
		&consumed,
		&observedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		rollback()
		return auth.VerificationAttemptResult{Outcome: auth.VerificationAttemptNotFound}, nil
	}
	if err != nil {
		rollback()
		return auth.VerificationAttemptResult{}, safePostgresError("load verification challenge", err)
	}

	ttlSeconds, ok := new(big.Int).SetString(ttlText, 10)
	if !ok || ttlSeconds.Sign() <= 0 {
		rollback()
		return auth.VerificationAttemptResult{}, errors.New("postgres verification challenge has invalid ttlSeconds state")
	}
	maxAttempts, ok := new(big.Int).SetString(maxAttemptsText, 10)
	if !ok || maxAttempts.Sign() <= 0 {
		rollback()
		return auth.VerificationAttemptResult{}, errors.New("postgres verification challenge has invalid maxAttempts state")
	}
	failedAttempts, ok := new(big.Int).SetString(failedText, 10)
	if !ok || failedAttempts.Sign() < 0 {
		rollback()
		return auth.VerificationAttemptResult{}, errors.New("postgres verification challenge has invalid failed-attempt state")
	}

	if consumed {
		rollback()
		return auth.VerificationAttemptResult{Outcome: auth.VerificationAttemptConsumed}, nil
	}
	if verificationChallengeExpired(observedAt, createdAt, ttlSeconds) {
		rollback()
		return auth.VerificationAttemptResult{Outcome: auth.VerificationAttemptExpired}, nil
	}
	if failedAttempts.Cmp(maxAttempts) >= 0 {
		rollback()
		return auth.VerificationAttemptResult{Outcome: auth.VerificationAttemptExhausted}, nil
	}

	candidateContext := auth.VerificationCandidateContext{
		ChallengeID: attempt.ChallengeID,
		Function:    attempt.Function,
		Identity:    auth.IdentityRef(identityRef),
		TargetField: targetField,
		TargetValue: targetValue,
		Verifier:    append([]byte(nil), verifier...),
	}
	matches := attempt.Evaluate(candidateContext)
	clear(candidateContext.Verifier)

	if err := ctx.Err(); err != nil {
		rollback()
		return auth.VerificationAttemptResult{}, err
	}

	if matches {
		if _, err := tx.Exec(ctx, `
			UPDATE beebox_auth_verification_challenges
			SET consumed_at = clock_timestamp()
			WHERE function_name = $1
			  AND challenge_id = $2`,
			attempt.Function,
			attempt.ChallengeID,
		); err != nil {
			rollback()
			return auth.VerificationAttemptResult{}, safePostgresError("consume verification challenge", err)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO beebox_auth_verification_completions (
				function_name,
				challenge_id,
				identity_ref,
				target_field,
				target_value,
				completed_at
			)
			VALUES ($1, $2, $3::uuid, $4, $5, clock_timestamp())`,
			attempt.Function,
			attempt.ChallengeID,
			identityRef,
			targetField,
			targetValue,
		); err != nil {
			rollback()
			return auth.VerificationAttemptResult{}, safePostgresError("persist verification completion", err)
		}
		if err := commitVerificationTransition(ctx, tx); err != nil {
			return auth.VerificationAttemptResult{}, err
		}
		return auth.VerificationAttemptResult{Outcome: auth.VerificationAttemptSucceeded}, nil
	}

	failedAttempts.Add(failedAttempts, big.NewInt(1))
	if _, err := tx.Exec(ctx, `
		UPDATE beebox_auth_verification_challenges
		SET failed_attempts = $3
		WHERE function_name = $1
		  AND challenge_id = $2`,
		attempt.Function,
		attempt.ChallengeID,
		failedAttempts.String(),
	); err != nil {
		rollback()
		return auth.VerificationAttemptResult{}, safePostgresError("account verification failure", err)
	}
	if err := commitVerificationTransition(ctx, tx); err != nil {
		return auth.VerificationAttemptResult{}, err
	}
	if failedAttempts.Cmp(maxAttempts) >= 0 {
		return auth.VerificationAttemptResult{Outcome: auth.VerificationAttemptExhausted}, nil
	}
	return auth.VerificationAttemptResult{Outcome: auth.VerificationAttemptInvalid}, nil
}

func commitVerificationTransition(ctx context.Context, tx pgx.Tx) error {
	if err := ctx.Err(); err != nil {
		_ = tx.Rollback(context.WithoutCancel(ctx))
		return err
	}
	if err := tx.Commit(context.WithoutCancel(ctx)); err != nil {
		return safePostgresError("commit verification transition", err)
	}
	return nil
}

type storedIdentityValue struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type semanticUniqueValue struct {
	field     string
	valueType string
	valueText string
	lockHigh  int32
	lockLow   int32
}

func encodeIdentity(identity auth.Identity) ([]byte, []semanticUniqueValue, error) {
	stored := make(map[string]storedIdentityValue, len(identity.Fields))
	for field, value := range identity.Fields {
		encoded, err := encodeIdentityValue(value)
		if err != nil {
			return nil, nil, fmt.Errorf("postgres identity field %q: %w", field, err)
		}
		stored[field] = encoded
	}

	unique := make([]semanticUniqueValue, 0, len(identity.UniqueFields))
	seen := make(map[string]struct{}, len(identity.UniqueFields))
	for _, field := range identity.UniqueFields {
		if _, duplicate := seen[field]; duplicate {
			continue
		}
		seen[field] = struct{}{}
		value, ok := stored[field]
		if !ok {
			continue
		}
		high, low := semanticUniqueLock(field, value.Type, value.Value)
		unique = append(unique, semanticUniqueValue{
			field:     field,
			valueType: value.Type,
			valueText: value.Value,
			lockHigh:  high,
			lockLow:   low,
		})
	}
	sort.Slice(unique, func(i, j int) bool {
		if unique[i].lockHigh != unique[j].lockHigh {
			return unique[i].lockHigh < unique[j].lockHigh
		}
		if unique[i].lockLow != unique[j].lockLow {
			return unique[i].lockLow < unique[j].lockLow
		}
		if unique[i].field != unique[j].field {
			return unique[i].field < unique[j].field
		}
		if unique[i].valueType != unique[j].valueType {
			return unique[i].valueType < unique[j].valueType
		}
		return unique[i].valueText < unique[j].valueText
	})

	encoded, err := json.Marshal(stored)
	if err != nil {
		return nil, nil, errors.New("postgres identity field serialization failed")
	}
	return encoded, unique, nil
}

func encodeIdentityValue(value any) (storedIdentityValue, error) {
	switch value := value.(type) {
	case string:
		return storedIdentityValue{Type: "string", Value: value}, nil
	case bool:
		return storedIdentityValue{Type: "boolean", Value: strconv.FormatBool(value)}, nil
	case *big.Int:
		if value == nil {
			return storedIdentityValue{}, errors.New("nil exact integer is unsupported")
		}
		return storedIdentityValue{Type: "integer", Value: value.String()}, nil
	case big.Int:
		return storedIdentityValue{Type: "integer", Value: value.String()}, nil
	default:
		return storedIdentityValue{}, fmt.Errorf("unsupported maintained value representation %T", value)
	}
}

func semanticUniqueLock(field, valueType, value string) (int32, int32) {
	hash := sha256.New()
	writeLockPart(hash, field)
	writeLockPart(hash, valueType)
	writeLockPart(hash, value)
	sum := hash.Sum(nil)
	return int32(binary.BigEndian.Uint32(sum[:4])), int32(binary.BigEndian.Uint32(sum[4:8]))
}

func writeLockPart(hash interface{ Write([]byte) (int, error) }, value string) {
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(value)))
	_, _ = hash.Write(size[:])
	_, _ = hash.Write([]byte(value))
}

func positiveExactIntegerText(value *big.Int, name string) (string, error) {
	if value == nil || value.Sign() <= 0 {
		return "", fmt.Errorf("postgres %s must be a positive exact integer", name)
	}
	return value.String(), nil
}

func verificationChallengeExpired(now, createdAt time.Time, ttlSeconds *big.Int) bool {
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

func safePostgresError(operation string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	return fmt.Errorf("postgres auth adapter: %s failed", operation)
}

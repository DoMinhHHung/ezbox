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
	pool                    *pgxpool.Pool
	identityUniquenessScope string
}

var (
	_ auth.IdentityStore              = (*Adapter)(nil)
	_ auth.TransactionManager         = (*Adapter)(nil)
	_ auth.VerificationStore          = (*Adapter)(nil)
	_ auth.TransactionStore           = (*transactionStore)(nil)
	_ auth.VerificationChallengeStore = (*transactionStore)(nil)
)

// New constructs an adapter around an already configured PostgreSQL pool and
// one explicit semantic identity-uniqueness scope. This opaque scope is not
// provider configuration and this PR does not assign it meaning such as
// function, tenant, or global identity namespace; canonical ownership of that
// semantic scope remains to be defined before Runtime provider wiring.
func New(pool *pgxpool.Pool, identityUniquenessScope string) (*Adapter, error) {
	if pool == nil {
		return nil, errors.New("postgres auth adapter requires a connection pool")
	}
	if identityUniquenessScope == "" {
		return nil, errors.New("postgres auth adapter requires an explicit identity uniqueness scope")
	}
	return &Adapter{pool: pool, identityUniquenessScope: identityUniquenessScope}, nil
}

func (a *Adapter) CreateIdentity(ctx context.Context, identity auth.Identity) (auth.IdentityRef, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if a == nil || a.pool == nil {
		return "", errors.New("postgres auth adapter is not initialized")
	}

	var ref auth.IdentityRef
	err := a.withTransaction(ctx, func(txCtx context.Context, tx pgx.Tx) error {
		created, err := (&transactionStore{tx: tx, identityUniquenessScope: a.identityUniquenessScope}).CreateIdentity(txCtx, identity)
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

	return a.withTransaction(ctx, func(txCtx context.Context, tx pgx.Tx) error {
		return fn(txCtx, &transactionStore{tx: tx, identityUniquenessScope: a.identityUniquenessScope})
	})
}

func (a *Adapter) withTransaction(ctx context.Context, fn func(context.Context, pgx.Tx) error) error {
	tx, err := a.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return safePostgresError("begin transaction", err)
	}

	if err := fn(ctx, tx); err != nil {
		_ = tx.Rollback(context.WithoutCancel(ctx))
		return err
	}
	if err := ctx.Err(); err != nil {
		_ = tx.Rollback(context.WithoutCancel(ctx))
		return err
	}
	if err := tx.Commit(context.WithoutCancel(ctx)); err != nil {
		return safePostgresError("commit transaction", err)
	}
	return nil
}

type transactionStore struct {
	tx                      pgx.Tx
	identityUniquenessScope string
}

func (s *transactionStore) CreateIdentity(ctx context.Context, identity auth.Identity) (auth.IdentityRef, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if s == nil || s.tx == nil {
		return "", errors.New("postgres auth transaction store is not initialized")
	}
	if s.identityUniquenessScope == "" {
		return "", errors.New("postgres auth transaction store requires an identity uniqueness scope")
	}

	fieldsJSON, uniqueValues, err := encodeIdentity(identity, s.identityUniquenessScope)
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
				  AND scope_key = $3
				  AND field_name = $4
				  AND value_type = $5
				  AND value_text = $6
			)`,
			unique.lockHigh,
			unique.lockLow,
			s.identityUniquenessScope,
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
				scope_key,
				field_name,
				value_type,
				value_text,
				lock_key_high,
				lock_key_low
			)
			VALUES ($1::uuid, $2, $3, $4, $5, $6, $7)`,
			identityRef,
			s.identityUniquenessScope,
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
	if err := ensureCommitTimestampTracking(ctx, s.tx); err != nil {
		return err
	}

	if _, err := s.tx.Exec(ctx, `
		INSERT INTO beebox_auth_verification_challenges (
			function_name,
			challenge_id,
			identity_ref,
			target_field,
			target_value,
			verifier,
			durable_created_at,
			enrollment_xid,
			ttl_seconds,
			max_attempts,
			failed_attempts,
			consumed_at
		)
		VALUES ($1, $2, $3::uuid, $4, $5, $6, NULL, pg_current_xact_id(), $7, $8, '0', NULL)`,
		challenge.Function,
		challenge.ChallengeID,
		string(challenge.Identity),
		challenge.TargetField,
		challenge.TargetValue,
		append([]byte(nil), challenge.Verifier...),
		ttlSeconds,
		maxAttempts,
	); err != nil {
		return safePostgresError("persist verification challenge", err)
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
	if err := ensureCommitTimestampTracking(ctx, a.pool); err != nil {
		return auth.VerificationAttemptResult{}, err
	}

	tx, err := a.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return auth.VerificationAttemptResult{}, safePostgresError("begin verification transition", err)
	}
	rollback := func() {
		_ = tx.Rollback(context.WithoutCancel(ctx))
	}

	var (
		identityRef       string
		targetField       string
		targetValue       string
		verifier          []byte
		durableCreatedAt  time.Time
		originUnavailable bool
		ttlText           string
		maxAttemptsText   string
		failedText        string
		consumed          bool
		observedAt        time.Time
	)

	err = tx.QueryRow(ctx, `
		SELECT
			identity_ref::text,
			target_field,
			target_value,
			verifier,
			COALESCE(
				durable_created_at,
				CASE
					WHEN pg_xact_status(enrollment_xid) = 'committed'
					THEN pg_xact_commit_timestamp(enrollment_xid::xid)
				END,
				clock_timestamp()
			),
			COALESCE(
				durable_created_at,
				CASE
					WHEN pg_xact_status(enrollment_xid) = 'committed'
					THEN pg_xact_commit_timestamp(enrollment_xid::xid)
				END
			) IS NULL,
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
		&durableCreatedAt,
		&originUnavailable,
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
	if originUnavailable {
		rollback()
		return auth.VerificationAttemptResult{}, errors.New("postgres verification durable creation timestamp is unavailable")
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
	if verificationChallengeExpired(observedAt, durableCreatedAt, ttlSeconds) {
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
			SET consumed_at = clock_timestamp(),
				durable_created_at = COALESCE(durable_created_at, $3)
			WHERE function_name = $1
			  AND challenge_id = $2`,
			attempt.Function,
			attempt.ChallengeID,
			durableCreatedAt,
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
		SET failed_attempts = $3,
			durable_created_at = COALESCE(durable_created_at, $4)
		WHERE function_name = $1
		  AND challenge_id = $2`,
		attempt.Function,
		attempt.ChallengeID,
		failedAttempts.String(),
		durableCreatedAt,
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

type postgresRowQuerier interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func ensureCommitTimestampTracking(ctx context.Context, querier postgresRowQuerier) error {
	var enabled bool
	if err := querier.QueryRow(ctx, `SELECT current_setting('track_commit_timestamp') = 'on'`).Scan(&enabled); err != nil {
		return safePostgresError("check commit timestamp tracking", err)
	}
	if !enabled {
		return errors.New("postgres verification requires track_commit_timestamp=on")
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

func encodeIdentity(identity auth.Identity, uniquenessScope string) ([]byte, []semanticUniqueValue, error) {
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
		high, low := semanticUniqueLock(uniquenessScope, field, value.Type, value.Value)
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

func semanticUniqueLock(scope, field, valueType, value string) (int32, int32) {
	hash := sha256.New()
	writeLockPart(hash, scope)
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

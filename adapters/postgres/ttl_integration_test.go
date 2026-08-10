package postgres

import (
	"context"
	"math/big"
	"testing"
	"time"

	auth "github.com/DoMinhHHung/beebox/functions/auth"
)

func TestPostgresIntegrationVerificationTTLStartsAtDurableCommit(t *testing.T) {
	h := newPostgresIntegrationHarness(t)
	if _, err := h.pool.Exec(context.Background(), `
		CREATE FUNCTION beebox_test_delay_challenge_insert() RETURNS trigger
		LANGUAGE plpgsql AS $$
		BEGIN
			PERFORM pg_sleep(6.25);
			RETURN NEW;
		END;
		$$;
		CREATE TRIGGER beebox_test_delay_challenge_insert_trigger
		AFTER INSERT ON beebox_auth_verification_challenges
		FOR EACH ROW EXECUTE FUNCTION beebox_test_delay_challenge_insert();`); err != nil {
		t.Fatalf("install PostgreSQL challenge delay trigger: %v", err)
	}

	sender := &postgresIntegrationEmailSender{pool: h.pool}
	started := time.Now()
	result, err := auth.ExecuteSignup(
		context.Background(),
		postgresSignupDefinition("signup", false, true, big.NewInt(5), big.NewInt(5)),
		auth.Dependencies{
			Transactions:    h.adapter,
			Emails:          sender,
			VerificationKey: postgresIntegrationVerificationKey,
		},
		map[string]any{"email": "durable-ttl@example.com"},
	)
	if err != nil {
		t.Fatalf("verified signup across delayed PostgreSQL commit boundary: %v", err)
	}
	if time.Since(started) < 6*time.Second {
		t.Fatal("PostgreSQL delay trigger did not create a meaningful pre-commit delay")
	}
	if result.Verification == nil || !sender.storageVisibleBeforeSubmit {
		t.Fatal("delayed verified signup did not commit challenge before email")
	}

	var (
		createdAtIsNull bool
		xactStatus      string
		commitKnown     bool
	)
	if err := h.pool.QueryRow(context.Background(), `
		SELECT
			created_at IS NULL,
			pg_xact_status(enrollment_xid),
			pg_xact_commit_timestamp(enrollment_xid::xid) IS NOT NULL
		FROM beebox_auth_verification_challenges
		WHERE challenge_id = $1`, result.Verification.ChallengeID).Scan(
		&createdAtIsNull,
		&xactStatus,
		&commitKnown,
	); err != nil {
		t.Fatalf("inspect durable PostgreSQL challenge origin: %v", err)
	}
	if !createdAtIsNull || xactStatus != "committed" || !commitKnown {
		t.Fatalf("durable origin state = created-at-null:%v status:%q commit-known:%v", createdAtIsNull, xactStatus, commitKnown)
	}

	otp := sender.singleOTP(t)
	verified, err := auth.VerifyEmailOTP(
		context.Background(),
		"signup",
		result.Verification.ChallengeID,
		otp,
		auth.Dependencies{Verifications: h.adapter, VerificationKey: postgresIntegrationVerificationKey},
	)
	if err != nil || verified.ChallengeID != result.Verification.ChallengeID {
		t.Fatalf("correct OTP immediately after delayed durable commit = result:%#v err:%v", verified, err)
	}

	var cachedOrigin, committedOrigin time.Time
	if err := h.pool.QueryRow(context.Background(), `
		SELECT created_at, pg_xact_commit_timestamp(enrollment_xid::xid)
		FROM beebox_auth_verification_challenges
		WHERE challenge_id = $1`, result.Verification.ChallengeID).Scan(&cachedOrigin, &committedOrigin); err != nil {
		t.Fatalf("read materialized durable challenge origin: %v", err)
	}
	if !cachedOrigin.Equal(committedOrigin) {
		t.Fatalf("cached durable origin %s != PostgreSQL commit origin %s", cachedOrigin, committedOrigin)
	}
	assertChallengeState(t, h, result.Verification.ChallengeID, "0", true, 1)
}

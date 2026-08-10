package postgres

import (
	"context"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	auth "github.com/DoMinhHHung/beebox/functions/auth"
)

func TestPostgresIntegrationVerificationEnrollmentOriginPersists(t *testing.T) {
	h := newPostgresIntegrationHarness(t)
	sender := &postgresIntegrationEmailSender{pool: h.pool}
	result, err := auth.ExecuteSignup(
		context.Background(),
		postgresSignupDefinition("signup", false, true, big.NewInt(600), big.NewInt(5)),
		auth.Dependencies{
			Transactions:    h.adapter,
			Emails:          sender,
			VerificationKey: postgresIntegrationVerificationKey,
		},
		map[string]any{"email": "enrollment-origin@example.com"},
	)
	if err != nil {
		t.Fatalf("verified signup with enrollment origin: %v", err)
	}
	if result.Verification == nil || !sender.storageVisibleBeforeSubmit {
		t.Fatal("verified signup did not commit challenge before email")
	}

	var createdAt time.Time
	if err := h.pool.QueryRow(context.Background(), `
		SELECT created_at
		FROM beebox_auth_verification_challenges
		WHERE challenge_id = $1`, result.Verification.ChallengeID).Scan(&createdAt); err != nil {
		t.Fatalf("read permanent challenge enrollment origin: %v", err)
	}
	if createdAt.IsZero() {
		t.Fatal("challenge created_at was not durably persisted")
	}

	var enrollmentXIDColumns int
	if err := h.pool.QueryRow(context.Background(), `
		SELECT count(*)
		FROM information_schema.columns
		WHERE table_schema = current_schema()
		  AND table_name = 'beebox_auth_verification_challenges'
		  AND column_name = 'enrollment_xid'`).Scan(&enrollmentXIDColumns); err != nil {
		t.Fatalf("inspect verification challenge schema: %v", err)
	}
	if enrollmentXIDColumns != 0 {
		t.Fatal("verification challenge still depends on enrollment_xid")
	}

	otp := sender.singleOTP(t)
	if _, err := auth.VerifyEmailOTP(
		context.Background(),
		"signup",
		result.Verification.ChallengeID,
		otp,
		auth.Dependencies{Verifications: h.adapter, VerificationKey: postgresIntegrationVerificationKey},
	); err != nil {
		t.Fatalf("fresh OTP should remain valid after normal signup commit: %v", err)
	}
}

func TestPostgresIntegrationExpiredEnrollmentRollsBackBeforeCommit(t *testing.T) {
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
	_, err := auth.ExecuteSignup(
		context.Background(),
		postgresSignupDefinition("signup", true, true, big.NewInt(5), big.NewInt(5)),
		auth.Dependencies{
			Transactions:    h.adapter,
			Emails:          sender,
			VerificationKey: postgresIntegrationVerificationKey,
		},
		map[string]any{
			"email":    "expired-before-commit@example.com",
			"password": "correct-horse-battery-staple",
		},
	)
	if time.Since(started) < 6*time.Second {
		t.Fatal("PostgreSQL delay trigger did not create a meaningful enrollment-to-commit delay")
	}
	var expired *auth.VerificationEnrollmentExpiredError
	if !errors.As(err, &expired) {
		t.Fatalf("delayed verified signup error = %T %v", err, err)
	}
	if err == nil || !strings.Contains(err.Error(), "verification challenge expired before signup commit") {
		t.Fatalf("safe pre-commit expiry error = %v", err)
	}
	for _, forbidden := range []string{
		"expired-before-commit@example.com",
		"correct-horse-battery-staple",
		"beebox_auth_verification_challenges",
		"pg_sleep",
		"postgres://",
	} {
		if strings.Contains(err.Error(), forbidden) {
			t.Fatalf("pre-commit expiry error leaked sensitive/provider detail %q: %v", forbidden, err)
		}
	}
	if sender.messageCount() != 0 {
		t.Fatal("expired pre-commit challenge submitted verification email")
	}
	assertPostgresCounts(t, h, 0, 0, 0, 0)
}

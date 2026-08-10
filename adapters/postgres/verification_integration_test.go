package postgres

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"testing"

	auth "github.com/DoMinhHHung/beebox/functions/auth"
)

func TestPostgresIntegrationVerificationConsumptionLifecycle(t *testing.T) {
	t.Run("success and replay", func(t *testing.T) {
		h := newPostgresIntegrationHarness(t)
		issued := issuePostgresChallenge(t, h, "success@example.com", big.NewInt(600), big.NewInt(5))

		result, err := auth.VerifyEmailOTP(
			context.Background(),
			"signup",
			issued.challengeID,
			issued.otp,
			auth.Dependencies{Verifications: h.adapter, VerificationKey: postgresIntegrationVerificationKey},
		)
		if err != nil || result.ChallengeID != issued.challengeID {
			t.Fatalf("consume correct PostgreSQL OTP = result:%#v err:%v", result, err)
		}
		assertPostgresCounts(t, h, 1, 0, 1, 1)

		var consumed bool
		var failed, status string
		if err := h.pool.QueryRow(context.Background(), `
			SELECT
				c.consumed_at IS NOT NULL,
				c.failed_attempts,
				i.fields -> 'status' ->> 'value'
			FROM beebox_auth_verification_challenges c
			JOIN beebox_auth_identities i ON i.identity_ref = c.identity_ref`).Scan(&consumed, &failed, &status); err != nil {
			t.Fatalf("read consumed verification state: %v", err)
		}
		if !consumed || failed != "0" || status != "pending_verification" {
			t.Fatalf("consumed/failed/status = %v/%q/%q", consumed, failed, status)
		}

		_, err = auth.VerifyEmailOTP(
			context.Background(),
			"signup",
			issued.challengeID,
			issued.otp,
			auth.Dependencies{Verifications: h.adapter, VerificationKey: postgresIntegrationVerificationKey},
		)
		var consumedErr *auth.VerificationConsumedError
		if !errors.As(err, &consumedErr) {
			t.Fatalf("correct replay error = %T %v", err, err)
		}

		_, err = auth.VerifyEmailOTP(
			context.Background(),
			"signup",
			issued.challengeID,
			wrongOTP(issued.otp),
			auth.Dependencies{Verifications: h.adapter, VerificationKey: postgresIntegrationVerificationKey},
		)
		if !errors.As(err, &consumedErr) {
			t.Fatalf("wrong replay error = %T %v", err, err)
		}
	})

	t.Run("invalid and exact exhaustion", func(t *testing.T) {
		h := newPostgresIntegrationHarness(t)
		issued := issuePostgresChallenge(t, h, "exhaust@example.com", big.NewInt(600), big.NewInt(3))
		wrong := wrongOTP(issued.otp)

		for attempt := 1; attempt <= 3; attempt++ {
			_, err := auth.VerifyEmailOTP(
				context.Background(),
				"signup",
				issued.challengeID,
				wrong,
				auth.Dependencies{Verifications: h.adapter, VerificationKey: postgresIntegrationVerificationKey},
			)
			if attempt < 3 {
				var invalid *auth.VerificationInvalidError
				if !errors.As(err, &invalid) {
					t.Fatalf("wrong attempt %d error = %T %v", attempt, err, err)
				}
			} else {
				var exhausted *auth.VerificationExhaustedError
				if !errors.As(err, &exhausted) {
					t.Fatalf("final wrong attempt error = %T %v", err, err)
				}
			}
		}

		_, err := auth.VerifyEmailOTP(
			context.Background(),
			"signup",
			issued.challengeID,
			issued.otp,
			auth.Dependencies{Verifications: h.adapter, VerificationKey: postgresIntegrationVerificationKey},
		)
		var exhausted *auth.VerificationExhaustedError
		if !errors.As(err, &exhausted) {
			t.Fatalf("correct OTP after exhaustion = %T %v", err, err)
		}
		assertChallengeState(t, h, issued.challengeID, "3", false, 0)
	})

	t.Run("expired", func(t *testing.T) {
		h := newPostgresIntegrationHarness(t)
		issued := issuePostgresChallenge(t, h, "expired@example.com", big.NewInt(1), big.NewInt(5))
		if _, err := h.pool.Exec(context.Background(), `
			UPDATE beebox_auth_verification_challenges
			SET created_at = clock_timestamp() - interval '2 seconds'
			WHERE challenge_id = $1`, issued.challengeID); err != nil {
			t.Fatalf("age challenge deterministically: %v", err)
		}

		_, err := auth.VerifyEmailOTP(
			context.Background(),
			"signup",
			issued.challengeID,
			issued.otp,
			auth.Dependencies{Verifications: h.adapter, VerificationKey: postgresIntegrationVerificationKey},
		)
		var expired *auth.VerificationExpiredError
		if !errors.As(err, &expired) {
			t.Fatalf("expired correct OTP error = %T %v", err, err)
		}
		assertChallengeState(t, h, issued.challengeID, "0", false, 0)
	})
}

func TestPostgresIntegrationVerificationConcurrency(t *testing.T) {
	t.Run("concurrent correct exactly one success", func(t *testing.T) {
		h := newPostgresIntegrationHarness(t)
		issued := issuePostgresChallenge(t, h, "concurrent-success@example.com", big.NewInt(600), big.NewInt(5))

		const callers = 24
		errs := make(chan error, callers)
		var wg sync.WaitGroup
		wg.Add(callers)
		for range callers {
			go func() {
				defer wg.Done()
				_, err := auth.VerifyEmailOTP(
					context.Background(),
					"signup",
					issued.challengeID,
					issued.otp,
					auth.Dependencies{Verifications: h.adapter, VerificationKey: postgresIntegrationVerificationKey},
				)
				errs <- err
			}()
		}
		wg.Wait()
		close(errs)

		successes, consumed := 0, 0
		for err := range errs {
			if err == nil {
				successes++
				continue
			}
			var consumedErr *auth.VerificationConsumedError
			if errors.As(err, &consumedErr) {
				consumed++
				continue
			}
			t.Fatalf("unexpected concurrent correct result: %T %v", err, err)
		}
		if successes != 1 || consumed != callers-1 {
			t.Fatalf("concurrent correct success/consumed = %d/%d, want 1/%d", successes, consumed, callers-1)
		}
		assertChallengeState(t, h, issued.challengeID, "0", true, 1)
	})

	t.Run("concurrent wrong cannot bypass maxAttempts", func(t *testing.T) {
		h := newPostgresIntegrationHarness(t)
		issued := issuePostgresChallenge(t, h, "concurrent-wrong@example.com", big.NewInt(600), big.NewInt(5))
		wrong := wrongOTP(issued.otp)

		const callers = 24
		errs := make(chan error, callers)
		var wg sync.WaitGroup
		wg.Add(callers)
		for range callers {
			go func() {
				defer wg.Done()
				_, err := auth.VerifyEmailOTP(
					context.Background(),
					"signup",
					issued.challengeID,
					wrong,
					auth.Dependencies{Verifications: h.adapter, VerificationKey: postgresIntegrationVerificationKey},
				)
				errs <- err
			}()
		}
		wg.Wait()
		close(errs)

		invalid, exhausted := 0, 0
		for err := range errs {
			var invalidErr *auth.VerificationInvalidError
			var exhaustedErr *auth.VerificationExhaustedError
			switch {
			case errors.As(err, &invalidErr):
				invalid++
			case errors.As(err, &exhaustedErr):
				exhausted++
			default:
				t.Fatalf("unexpected concurrent wrong result: %T %v", err, err)
			}
		}
		if invalid != 4 || exhausted != callers-4 {
			t.Fatalf("concurrent wrong invalid/exhausted = %d/%d, want 4/%d", invalid, exhausted, callers-4)
		}
		assertChallengeState(t, h, issued.challengeID, "5", false, 0)
	})

	t.Run("success versus final wrong attempt stays coherent", func(t *testing.T) {
		h := newPostgresIntegrationHarness(t)
		for iteration := 0; iteration < 12; iteration++ {
			issued := issuePostgresChallenge(
				t,
				h,
				fmt.Sprintf("race-%d@example.com", iteration),
				big.NewInt(600),
				big.NewInt(1),
			)
			wrong := wrongOTP(issued.otp)

			results := make(chan error, 2)
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				_, err := auth.VerifyEmailOTP(
					context.Background(),
					"signup",
					issued.challengeID,
					issued.otp,
					auth.Dependencies{Verifications: h.adapter, VerificationKey: postgresIntegrationVerificationKey},
				)
				results <- err
			}()
			go func() {
				defer wg.Done()
				_, err := auth.VerifyEmailOTP(
					context.Background(),
					"signup",
					issued.challengeID,
					wrong,
					auth.Dependencies{Verifications: h.adapter, VerificationKey: postgresIntegrationVerificationKey},
				)
				results <- err
			}()
			wg.Wait()
			close(results)

			successCount := 0
			for err := range results {
				if err == nil {
					successCount++
					continue
				}
				var consumed *auth.VerificationConsumedError
				var exhausted *auth.VerificationExhaustedError
				if !errors.As(err, &consumed) && !errors.As(err, &exhausted) {
					t.Fatalf("race iteration %d unexpected outcome: %T %v", iteration, err, err)
				}
			}

			var failed string
			var consumed bool
			var completions int
			if err := h.pool.QueryRow(context.Background(), `
				SELECT failed_attempts, consumed_at IS NOT NULL
				FROM beebox_auth_verification_challenges
				WHERE challenge_id = $1`, issued.challengeID).Scan(&failed, &consumed); err != nil {
				t.Fatalf("read race challenge state: %v", err)
			}
			if err := h.pool.QueryRow(context.Background(), `
				SELECT count(*) FROM beebox_auth_verification_completions WHERE challenge_id = $1`, issued.challengeID).Scan(&completions); err != nil {
				t.Fatalf("read race completion state: %v", err)
			}
			if successCount == 1 {
				if !consumed || failed != "0" || completions != 1 {
					t.Fatalf("successful race incoherent state consumed/failed/completions = %v/%q/%d", consumed, failed, completions)
				}
			} else {
				if successCount != 0 || consumed || failed != "1" || completions != 0 {
					t.Fatalf("exhausted race incoherent state successes/consumed/failed/completions = %d/%v/%q/%d", successCount, consumed, failed, completions)
				}
			}
		}
	})
}

func TestPostgresIntegrationVerificationSecurityAndSanitization(t *testing.T) {
	h := newPostgresIntegrationHarness(t)
	issued := issuePostgresChallenge(t, h, "security@example.com", big.NewInt(600), big.NewInt(5))

	_, err := auth.VerifyEmailOTP(
		context.Background(),
		"signup",
		issued.challengeID,
		wrongOTP(issued.otp),
		auth.Dependencies{Verifications: h.adapter},
	)
	var dependency *auth.DependencyError
	if !errors.As(err, &dependency) {
		t.Fatalf("missing key preflight = %T %v", err, err)
	}
	assertChallengeState(t, h, issued.challengeID, "0", false, 0)

	const secret = "SECRET-VERIFIER-MATERIAL-PROVIDER-DSN"
	if _, err := h.pool.Exec(context.Background(), fmt.Sprintf(`
		CREATE FUNCTION beebox_test_fail_verification_update() RETURNS trigger
		LANGUAGE plpgsql AS $$
		BEGIN
			RAISE EXCEPTION '%s';
		END;
		$$;
		CREATE TRIGGER beebox_test_fail_verification_update_trigger
		BEFORE UPDATE ON beebox_auth_verification_challenges
		FOR EACH ROW EXECUTE FUNCTION beebox_test_fail_verification_update();`, secret)); err != nil {
		t.Fatalf("install PostgreSQL failure sentinel trigger: %v", err)
	}

	_, err = auth.VerifyEmailOTP(
		context.Background(),
		"signup",
		issued.challengeID,
		wrongOTP(issued.otp),
		auth.Dependencies{Verifications: h.adapter, VerificationKey: postgresIntegrationVerificationKey},
	)
	if err == nil || !strings.Contains(err.Error(), "verification challenge consumption failed") {
		t.Fatalf("sanitized PostgreSQL consumption failure = %v", err)
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), issued.otp) || strings.Contains(err.Error(), "beebox_auth_verification_challenges") {
		t.Fatalf("verification failure leaked provider/OTP details: %v", err)
	}
	assertChallengeState(t, h, issued.challengeID, "0", false, 0)
}

func TestPostgresIntegrationChallengeCorrelation(t *testing.T) {
	h := newPostgresIntegrationHarness(t)
	issued := issuePostgresChallenge(t, h, "correlation@example.com", big.NewInt(600), big.NewInt(5))

	_, err := auth.VerifyEmailOTP(
		context.Background(),
		"other-function",
		issued.challengeID,
		issued.otp,
		auth.Dependencies{Verifications: h.adapter, VerificationKey: postgresIntegrationVerificationKey},
	)
	var notFound *auth.VerificationChallengeNotFoundError
	if !errors.As(err, &notFound) {
		t.Fatalf("wrong function correlation = %T %v", err, err)
	}
	assertChallengeState(t, h, issued.challengeID, "0", false, 0)

	_, err = auth.VerifyEmailOTP(
		context.Background(),
		"signup",
		"wrong-challenge-id",
		issued.otp,
		auth.Dependencies{Verifications: h.adapter, VerificationKey: postgresIntegrationVerificationKey},
	)
	if !errors.As(err, &notFound) {
		t.Fatalf("wrong challenge correlation = %T %v", err, err)
	}
	assertChallengeState(t, h, issued.challengeID, "0", false, 0)
}

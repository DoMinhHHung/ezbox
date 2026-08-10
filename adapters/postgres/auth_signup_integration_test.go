package postgres

import (
	"context"
	"errors"
	"math/big"
	"strings"
	"sync"
	"testing"

	auth "github.com/DoMinhHHung/beebox/functions/auth"
)

func TestPostgresIntegrationMigrationCreatesAuthSchema(t *testing.T) {
	h := newPostgresIntegrationHarness(t)

	for _, table := range []string{
		"beebox_auth_identities",
		"beebox_auth_identity_unique_values",
		"beebox_auth_credentials",
		"beebox_auth_verification_challenges",
		"beebox_auth_verification_completions",
	} {
		var exists bool
		if err := h.pool.QueryRow(context.Background(), `SELECT to_regclass($1) IS NOT NULL`, table).Scan(&exists); err != nil {
			t.Fatalf("check migrated table %s: %v", table, err)
		}
		if !exists {
			t.Fatalf("migration did not create %s", table)
		}
	}
}

func TestPostgresIntegrationPersistsIdentityAndEnforcesSemanticUniqueness(t *testing.T) {
	h := newPostgresIntegrationHarness(t)
	definition := postgresSignupDefinition("first", false, false, big.NewInt(0), big.NewInt(0))
	hugeRevision, ok := new(big.Int).SetString("123456789012345678901234567890123456789012345678901234567890", 10)
	if !ok {
		t.Fatal("construct exact integration integer")
	}
	definition.Fields = append(definition.Fields, auth.FieldDefinition{Name: "revision", Type: "integer", Required: true})

	result, err := auth.ExecuteSignup(
		context.Background(),
		definition,
		auth.Dependencies{Identities: h.adapter},
		map[string]any{"email": "unique@example.com", "revision": hugeRevision},
	)
	if err != nil {
		t.Fatalf("persist PostgreSQL identity: %v", err)
	}
	generatedID, ok := result.Identity["id"].(string)
	if !ok || generatedID == "" {
		t.Fatalf("generated identity id = %#v", result.Identity["id"])
	}

	var storedID, storedEmail, storedRevision string
	if err := h.pool.QueryRow(context.Background(), `
		SELECT
			fields -> 'id' ->> 'value',
			fields -> 'email' ->> 'value',
			fields -> 'revision' ->> 'value'
		FROM beebox_auth_identities`).Scan(&storedID, &storedEmail, &storedRevision); err != nil {
		t.Fatalf("read persisted identity: %v", err)
	}
	if storedID != generatedID || storedEmail != "unique@example.com" || storedRevision != hugeRevision.String() {
		t.Fatalf("persisted identity values = id:%q email:%q revision:%q", storedID, storedEmail, storedRevision)
	}

	second := definition
	second.Name = "second"
	_, err = auth.ExecuteSignup(
		context.Background(),
		second,
		auth.Dependencies{Identities: h.adapter},
		map[string]any{"email": "unique@example.com", "revision": new(big.Int).Set(hugeRevision)},
	)
	var conflict *auth.IdentityConflictError
	if !errors.As(err, &conflict) || conflict.Field != "email" {
		t.Fatalf("cross-function semantic unique conflict = %T %v", err, err)
	}
	if strings.Contains(err.Error(), "unique@example.com") {
		t.Fatalf("identity conflict leaked unique value: %v", err)
	}

	var identityCount int
	if err := h.pool.QueryRow(context.Background(), `SELECT count(*) FROM beebox_auth_identities`).Scan(&identityCount); err != nil {
		t.Fatalf("count identities after conflict: %v", err)
	}
	if identityCount != 1 {
		t.Fatalf("identity count after conflict = %d, want 1", identityCount)
	}
}

func TestPostgresIntegrationConcurrentSemanticUniqueness(t *testing.T) {
	h := newPostgresIntegrationHarness(t)
	definition := postgresSignupDefinition("signup", false, false, big.NewInt(0), big.NewInt(0))

	results := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	for range 2 {
		go func() {
			defer wg.Done()
			_, err := auth.ExecuteSignup(
				context.Background(),
				definition,
				auth.Dependencies{Identities: h.adapter},
				map[string]any{"email": "concurrent-unique@example.com"},
			)
			results <- err
		}()
	}
	wg.Wait()
	close(results)

	successes, conflicts := 0, 0
	for err := range results {
		if err == nil {
			successes++
			continue
		}
		var conflict *auth.IdentityConflictError
		if errors.As(err, &conflict) && conflict.Field == "email" {
			conflicts++
			continue
		}
		t.Fatalf("unexpected concurrent uniqueness result: %T %v", err, err)
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("concurrent uniqueness success/conflict = %d/%d, want 1/1", successes, conflicts)
	}

	var identities int
	if err := h.pool.QueryRow(context.Background(), `SELECT count(*) FROM beebox_auth_identities`).Scan(&identities); err != nil {
		t.Fatalf("count concurrent unique identities: %v", err)
	}
	if identities != 1 {
		t.Fatalf("concurrent unique identity count = %d, want 1", identities)
	}
}

func TestPostgresIntegrationCredentialPersistenceAndRollback(t *testing.T) {
	t.Run("derived credential only", func(t *testing.T) {
		h := newPostgresIntegrationHarness(t)
		const password = "correct-horse-battery-staple"
		definition := postgresSignupDefinition("signup", true, false, big.NewInt(0), big.NewInt(0))

		_, err := auth.ExecuteSignup(
			context.Background(),
			definition,
			auth.Dependencies{Transactions: h.adapter},
			map[string]any{"email": "credential@example.com", "password": password},
		)
		if err != nil {
			t.Fatalf("persist PostgreSQL credential: %v", err)
		}

		var encoded, algorithm, field, identityJSON string
		if err := h.pool.QueryRow(context.Background(), `
			SELECT c.encoded, c.algorithm, c.field_name, i.fields::text
			FROM beebox_auth_credentials c
			JOIN beebox_auth_identities i ON i.identity_ref = c.identity_ref`).Scan(
			&encoded,
			&algorithm,
			&field,
			&identityJSON,
		); err != nil {
			t.Fatalf("read credential state: %v", err)
		}
		if field != "password" || algorithm != "argon2id" || encoded == "" {
			t.Fatalf("credential metadata = field:%q algorithm:%q encoded-empty:%v", field, algorithm, encoded == "")
		}
		if strings.Contains(encoded, password) || strings.Contains(identityJSON, password) || strings.Contains(identityJSON, `"password"`) {
			t.Fatal("plaintext password reached PostgreSQL identity/credential state")
		}
	})

	t.Run("credential failure rolls back identity", func(t *testing.T) {
		h := newPostgresIntegrationHarness(t)
		if _, err := h.pool.Exec(context.Background(), `DROP TABLE beebox_auth_credentials`); err != nil {
			t.Fatalf("remove credential table for failure injection: %v", err)
		}

		_, err := auth.ExecuteSignup(
			context.Background(),
			postgresSignupDefinition("signup", true, false, big.NewInt(0), big.NewInt(0)),
			auth.Dependencies{Transactions: h.adapter},
			map[string]any{"email": "rollback-credential@example.com", "password": "correct-horse-battery-staple"},
		)
		if err == nil || !strings.Contains(err.Error(), "credential persistence failed") {
			t.Fatalf("credential failure = %v", err)
		}
		if strings.Contains(err.Error(), "beebox_auth_credentials") || strings.Contains(err.Error(), "does not exist") {
			t.Fatalf("credential failure leaked PostgreSQL internals: %v", err)
		}

		var identities int
		if err := h.pool.QueryRow(context.Background(), `SELECT count(*) FROM beebox_auth_identities`).Scan(&identities); err != nil {
			t.Fatalf("count identities after credential rollback: %v", err)
		}
		if identities != 0 {
			t.Fatalf("credential failure committed %d identities", identities)
		}
	})
}

func TestPostgresIntegrationVerifiedSignupPersistsAtomicState(t *testing.T) {
	t.Run("password signup", func(t *testing.T) {
		h := newPostgresIntegrationHarness(t)
		sender := &postgresIntegrationEmailSender{pool: h.pool}
		definition := postgresSignupDefinition("signup", true, true, big.NewInt(600), big.NewInt(5))
		const password = "correct-horse-battery-staple"

		result, err := auth.ExecuteSignup(
			context.Background(),
			definition,
			auth.Dependencies{
				Transactions:    h.adapter,
				Emails:          sender,
				VerificationKey: postgresIntegrationVerificationKey,
			},
			map[string]any{"email": "verified@example.com", "password": password},
		)
		if err != nil {
			t.Fatalf("verified PostgreSQL signup: %v", err)
		}
		if result.Verification == nil || result.Verification.ChallengeID == "" {
			t.Fatal("verified signup lost opaque challenge correlation")
		}
		if !sender.storageVisibleBeforeSubmit {
			t.Fatal("EmailSender ran before PostgreSQL signup/challenge commit became visible")
		}

		assertPostgresCounts(t, h, 1, 1, 1, 0)
		otp := sender.singleOTP(t)
		var challengeID, targetField, targetValue, ttl, attempts string
		var verifier []byte
		if err := h.pool.QueryRow(context.Background(), `
			SELECT challenge_id, target_field, target_value, verifier, ttl_seconds, max_attempts
			FROM beebox_auth_verification_challenges`).Scan(
			&challengeID,
			&targetField,
			&targetValue,
			&verifier,
			&ttl,
			&attempts,
		); err != nil {
			t.Fatalf("read verification challenge: %v", err)
		}
		if challengeID != result.Verification.ChallengeID || targetField != "email" || targetValue != "verified@example.com" {
			t.Fatalf("challenge correlation = id:%q target:%q/%q", challengeID, targetField, targetValue)
		}
		if ttl != "600" || attempts != "5" {
			t.Fatalf("exact ttl/maxAttempts = %q/%q, want 600/5", ttl, attempts)
		}
		if len(verifier) == 0 || string(verifier) == otp || strings.Contains(targetValue, otp) || challengeID == otp {
			t.Fatal("plaintext OTP reached durable PostgreSQL challenge state")
		}
	})

	t.Run("passwordless signup", func(t *testing.T) {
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
			map[string]any{"email": "passwordless@example.com"},
		)
		if err != nil {
			t.Fatalf("passwordless verified PostgreSQL signup: %v", err)
		}
		if result.Verification == nil || !sender.storageVisibleBeforeSubmit {
			t.Fatal("passwordless verified signup did not commit challenge before email")
		}
		assertPostgresCounts(t, h, 1, 0, 1, 0)
	})

	t.Run("challenge failure rolls back enrolled state", func(t *testing.T) {
		h := newPostgresIntegrationHarness(t)
		if _, err := h.pool.Exec(context.Background(), `DROP TABLE beebox_auth_verification_completions`); err != nil {
			t.Fatalf("drop completion table: %v", err)
		}
		if _, err := h.pool.Exec(context.Background(), `DROP TABLE beebox_auth_verification_challenges`); err != nil {
			t.Fatalf("drop challenge table: %v", err)
		}
		sender := &postgresIntegrationEmailSender{pool: h.pool}

		_, err := auth.ExecuteSignup(
			context.Background(),
			postgresSignupDefinition("signup", true, true, big.NewInt(600), big.NewInt(5)),
			auth.Dependencies{
				Transactions:    h.adapter,
				Emails:          sender,
				VerificationKey: postgresIntegrationVerificationKey,
			},
			map[string]any{"email": "rollback-challenge@example.com", "password": "correct-horse-battery-staple"},
		)
		if err == nil || !strings.Contains(err.Error(), "verification challenge persistence failed") {
			t.Fatalf("challenge persistence failure = %v", err)
		}
		if strings.Contains(err.Error(), "beebox_auth_verification_challenges") || strings.Contains(err.Error(), "does not exist") {
			t.Fatalf("challenge failure leaked PostgreSQL internals: %v", err)
		}
		if sender.messageCount() != 0 {
			t.Fatal("pre-commit challenge failure submitted email")
		}

		var identities, credentials int
		if err := h.pool.QueryRow(context.Background(), `SELECT count(*) FROM beebox_auth_identities`).Scan(&identities); err != nil {
			t.Fatalf("count identities after challenge rollback: %v", err)
		}
		if err := h.pool.QueryRow(context.Background(), `SELECT count(*) FROM beebox_auth_credentials`).Scan(&credentials); err != nil {
			t.Fatalf("count credentials after challenge rollback: %v", err)
		}
		if identities != 0 || credentials != 0 {
			t.Fatalf("challenge failure partial state identities/credentials = %d/%d", identities, credentials)
		}
	})
}

func TestPostgresIntegrationPreservesExactVerificationIntegers(t *testing.T) {
	h := newPostgresIntegrationHarness(t)
	ttl, ok := new(big.Int).SetString("100000000000000000000000000000000000000000000000000", 10)
	if !ok {
		t.Fatal("construct exact ttl")
	}
	attempts, ok := new(big.Int).SetString("99999999999999999999999999999999999999999999999999", 10)
	if !ok {
		t.Fatal("construct exact maxAttempts")
	}
	sender := &postgresIntegrationEmailSender{pool: h.pool}

	_, err := auth.ExecuteSignup(
		context.Background(),
		postgresSignupDefinition("signup", false, true, ttl, attempts),
		auth.Dependencies{
			Transactions:    h.adapter,
			Emails:          sender,
			VerificationKey: postgresIntegrationVerificationKey,
		},
		map[string]any{"email": "exact@example.com"},
	)
	if err != nil {
		t.Fatalf("persist exact verification integers: %v", err)
	}

	var gotTTL, gotAttempts string
	if err := h.pool.QueryRow(context.Background(), `
		SELECT ttl_seconds, max_attempts FROM beebox_auth_verification_challenges`).Scan(&gotTTL, &gotAttempts); err != nil {
		t.Fatalf("read exact verification integers: %v", err)
	}
	if gotTTL != ttl.String() || gotAttempts != attempts.String() {
		t.Fatalf("exact verification integers = %q/%q", gotTTL, gotAttempts)
	}
}

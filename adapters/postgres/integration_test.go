package postgres

import (
	"context"
	"errors"
	"math/big"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	auth "github.com/DoMinhHHung/beebox/functions/auth"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	postgresIntegrationDSNEnv          = "BEEBOX_POSTGRES_TEST_DSN"
	postgresIntegrationUniquenessScope = "integration-auth-scope"
)

var postgresIntegrationVerificationKey = []byte("0123456789abcdef0123456789abcdef")

type postgresIntegrationHarness struct {
	adapter *Adapter
	pool    *pgxpool.Pool
}

func newPostgresIntegrationHarness(t *testing.T) *postgresIntegrationHarness {
	t.Helper()
	return newPostgresIntegrationHarnessWithScope(t, postgresIntegrationUniquenessScope)
}

func newPostgresIntegrationHarnessWithScope(t *testing.T, uniquenessScope string) *postgresIntegrationHarness {
	t.Helper()
	dsn := os.Getenv(postgresIntegrationDSNEnv)
	if dsn == "" {
		t.Skipf("%s is not configured", postgresIntegrationDSNEnv)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	adminConfig, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("parse integration PostgreSQL DSN: %v", err)
	}
	adminConfig.MaxConns = 32
	adminPool, err := pgxpool.NewWithConfig(ctx, adminConfig)
	if err != nil {
		t.Fatalf("open integration PostgreSQL admin pool: %v", err)
	}
	if err := adminPool.Ping(ctx); err != nil {
		adminPool.Close()
		t.Fatalf("ping integration PostgreSQL: %v", err)
	}

	schema := "beebox_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	identifier := pgx.Identifier{schema}.Sanitize()
	if _, err := adminPool.Exec(ctx, `CREATE SCHEMA `+identifier); err != nil {
		adminPool.Close()
		t.Fatalf("create isolated PostgreSQL schema: %v", err)
	}

	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		adminPool.Close()
		t.Fatalf("parse isolated PostgreSQL config: %v", err)
	}
	config.MaxConns = 32
	if config.ConnConfig.RuntimeParams == nil {
		config.ConnConfig.RuntimeParams = make(map[string]string)
	}
	config.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		_, _ = adminPool.Exec(context.Background(), `DROP SCHEMA `+identifier+` CASCADE`)
		adminPool.Close()
		t.Fatalf("open isolated PostgreSQL pool: %v", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		_, _ = adminPool.Exec(context.Background(), `DROP SCHEMA `+identifier+` CASCADE`)
		adminPool.Close()
		t.Fatalf("ping isolated PostgreSQL pool: %v", err)
	}

	adapter, err := New(pool, uniquenessScope)
	if err != nil {
		pool.Close()
		_, _ = adminPool.Exec(context.Background(), `DROP SCHEMA `+identifier+` CASCADE`)
		adminPool.Close()
		t.Fatalf("construct PostgreSQL adapter: %v", err)
	}
	if err := adapter.Migrate(ctx); err != nil {
		pool.Close()
		_, _ = adminPool.Exec(context.Background(), `DROP SCHEMA `+identifier+` CASCADE`)
		adminPool.Close()
		t.Fatalf("apply PostgreSQL auth migration: %v", err)
	}

	t.Cleanup(func() {
		pool.Close()
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		if _, err := adminPool.Exec(cleanupCtx, `DROP SCHEMA `+identifier+` CASCADE`); err != nil {
			t.Errorf("drop isolated PostgreSQL schema: %v", err)
		}
		adminPool.Close()
	})

	return &postgresIntegrationHarness{adapter: adapter, pool: pool}
}

func postgresSignupDefinition(
	name string,
	withPassword bool,
	withVerification bool,
	ttlSeconds *big.Int,
	maxAttempts *big.Int,
) auth.SignupDefinition {
	fields := []auth.FieldDefinition{
		{Name: "id", Type: "id", Unique: true, GeneratedBy: "uuidv7"},
		{Name: "email", Type: "email", Required: true, Unique: true},
		{Name: "status", Type: "enum", HasDefault: true, Default: "pending_verification", EnumValues: []string{"pending_verification", "active"}},
	}
	if withPassword {
		fields = append(fields, auth.FieldDefinition{
			Name:          "password",
			Type:          "password",
			Required:      true,
			MinLength:     big.NewInt(12),
			HashAlgorithm: "argon2id",
		})
	}
	definition := auth.SignupDefinition{
		Name:          name,
		Fields:        fields,
		AtomicStorage: withPassword || withVerification,
	}
	if withVerification {
		definition.Verification = &auth.VerificationDefinition{
			Method:      "email_otp",
			Field:       "email",
			TTLSeconds:  new(big.Int).Set(ttlSeconds),
			MaxAttempts: new(big.Int).Set(maxAttempts),
		}
	}
	return definition
}

type issuedPostgresChallenge struct {
	challengeID string
	otp         string
}

func issuePostgresChallenge(
	t *testing.T,
	h *postgresIntegrationHarness,
	email string,
	ttlSeconds *big.Int,
	maxAttempts *big.Int,
) issuedPostgresChallenge {
	t.Helper()
	sender := &postgresIntegrationEmailSender{pool: h.pool}
	result, err := auth.ExecuteSignup(
		context.Background(),
		postgresSignupDefinition("signup", false, true, ttlSeconds, maxAttempts),
		auth.Dependencies{
			Transactions:    h.adapter,
			Emails:          sender,
			VerificationKey: postgresIntegrationVerificationKey,
		},
		map[string]any{"email": email},
	)
	if err != nil {
		t.Fatalf("issue PostgreSQL challenge: %v", err)
	}
	if result.Verification == nil {
		t.Fatal("issued PostgreSQL challenge lost correlation")
	}
	return issuedPostgresChallenge{challengeID: result.Verification.ChallengeID, otp: sender.singleOTP(t)}
}

type postgresIntegrationEmailSender struct {
	mu                         sync.Mutex
	pool                       *pgxpool.Pool
	messages                   []auth.EmailMessage
	storageVisibleBeforeSubmit bool
}

func (s *postgresIntegrationEmailSender) Submit(ctx context.Context, message auth.EmailMessage) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var challenges int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM beebox_auth_verification_challenges`).Scan(&challenges); err != nil {
		return errors.New("integration email sender could not observe storage")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.storageVisibleBeforeSubmit = challenges > 0
	s.messages = append(s.messages, message)
	return nil
}

func (s *postgresIntegrationEmailSender) singleOTP(t *testing.T) string {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.messages) != 1 {
		t.Fatalf("email messages = %d, want 1", len(s.messages))
	}
	const prefix = "Your BeeBox verification code is "
	body := s.messages[0].Body
	if !strings.HasPrefix(body, prefix) || !strings.HasSuffix(body, ".") {
		t.Fatalf("unexpected maintained verification email body %q", body)
	}
	otp := strings.TrimSuffix(strings.TrimPrefix(body, prefix), ".")
	if len(otp) != 6 {
		t.Fatalf("OTP length = %d, want 6", len(otp))
	}
	return otp
}

func (s *postgresIntegrationEmailSender) messageCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.messages)
}

func wrongOTP(otp string) string {
	if otp == "" {
		return "000000"
	}
	first := byte('0')
	if otp[0] == '0' {
		first = '1'
	}
	return string(first) + otp[1:]
}

func assertPostgresCounts(
	t *testing.T,
	h *postgresIntegrationHarness,
	wantIdentities int,
	wantCredentials int,
	wantChallenges int,
	wantCompletions int,
) {
	t.Helper()
	ctx := context.Background()
	queries := []struct {
		name string
		sql  string
		want int
	}{
		{name: "identities", sql: `SELECT count(*) FROM beebox_auth_identities`, want: wantIdentities},
		{name: "credentials", sql: `SELECT count(*) FROM beebox_auth_credentials`, want: wantCredentials},
		{name: "challenges", sql: `SELECT count(*) FROM beebox_auth_verification_challenges`, want: wantChallenges},
		{name: "completions", sql: `SELECT count(*) FROM beebox_auth_verification_completions`, want: wantCompletions},
	}
	for _, query := range queries {
		var got int
		if err := h.pool.QueryRow(ctx, query.sql).Scan(&got); err != nil {
			t.Fatalf("count PostgreSQL %s: %v", query.name, err)
		}
		if got != query.want {
			t.Fatalf("PostgreSQL %s count = %d, want %d", query.name, got, query.want)
		}
	}
}

func assertChallengeState(
	t *testing.T,
	h *postgresIntegrationHarness,
	challengeID string,
	wantFailed string,
	wantConsumed bool,
	wantCompletions int,
) {
	t.Helper()
	var failed string
	var consumed bool
	if err := h.pool.QueryRow(context.Background(), `
		SELECT failed_attempts, consumed_at IS NOT NULL
		FROM beebox_auth_verification_challenges
		WHERE challenge_id = $1`, challengeID).Scan(&failed, &consumed); err != nil {
		t.Fatalf("read challenge state: %v", err)
	}
	if failed != wantFailed || consumed != wantConsumed {
		t.Fatalf("challenge failed/consumed = %q/%v, want %q/%v", failed, consumed, wantFailed, wantConsumed)
	}
	var completions int
	if err := h.pool.QueryRow(context.Background(), `
		SELECT count(*) FROM beebox_auth_verification_completions WHERE challenge_id = $1`, challengeID).Scan(&completions); err != nil {
		t.Fatalf("count challenge completions: %v", err)
	}
	if completions != wantCompletions {
		t.Fatalf("challenge completion count = %d, want %d", completions, wantCompletions)
	}
}

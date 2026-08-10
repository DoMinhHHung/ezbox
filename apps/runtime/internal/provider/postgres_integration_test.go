package provider_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	postgresadapter "github.com/DoMinhHHung/beebox/adapters/postgres"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/config"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/execution"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/manifest"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/plan"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/provider"
	auth "github.com/DoMinhHHung/beebox/functions/auth"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const runtimePostgresIntegrationDSNEnv = "BEEBOX_POSTGRES_TEST_DSN"

var runtimeProviderVerificationKey = []byte("0123456789abcdef0123456789abcdef")

func TestPostgresIntegrationRuntimeProviderResolutionExecutesMaintainedSignup(t *testing.T) {
	ctx, isolatedDSN, queryPool := newRuntimePostgresSchema(t)
	t.Setenv("BEEBOX_RUNTIME_TEST_POSTGRES_DSN", isolatedDSN)

	runtimePlan := passwordlessCanonicalSignupPlan(t, "signup")
	runtimeConfig, err := config.ParseRuntime([]byte(`
configVersion: beebox.runtime/v1
providers:
  postgres-main:
    kind: postgres
    dsnEnv: BEEBOX_RUNTIME_TEST_POSTGRES_DSN
`))
	if err != nil {
		t.Fatalf("parse Runtime WHERE config: %v", err)
	}

	unmigrated, err := provider.Bootstrap(ctx, runtimePlan, runtimeConfig)
	if err != nil {
		t.Fatalf("bootstrap PostgreSQL provider before migration: %v", err)
	}
	unmigrated.Close()

	var relation *string
	if err := queryPool.QueryRow(ctx, `SELECT to_regclass('beebox_auth_identities')::text`).Scan(&relation); err != nil {
		t.Fatalf("inspect pre-migration Runtime schema: %v", err)
	}
	if relation != nil {
		t.Fatalf("Runtime provider bootstrap auto-migrated PostgreSQL: found %q", *relation)
	}

	migrateRuntimePostgres(t, ctx, queryPool)

	resolved, err := provider.Bootstrap(ctx, runtimePlan, runtimeConfig)
	if err != nil {
		t.Fatalf("bootstrap migrated PostgreSQL provider: %v", err)
	}
	defer resolved.Close()

	executor := execution.NewResolved(runtimePlan, resolved.AuthDependencies())
	if _, err := executor.Execute(ctx, "signup", map[string]any{"email": "runtime-provider@example.com"}); err != nil {
		t.Fatalf("execute signup through resolved PostgreSQL dependency: %v", err)
	}

	var identityCount int
	if err := queryPool.QueryRow(ctx, `SELECT count(*) FROM beebox_auth_identities`).Scan(&identityCount); err != nil {
		t.Fatalf("count persisted Runtime identities: %v", err)
	}
	if identityCount != 1 {
		t.Fatalf("persisted Runtime identity count = %d, want 1", identityCount)
	}
}

func TestPostgresIntegrationDifferentProviderIDsSeparateUniquenessOnSameSchema(t *testing.T) {
	ctx, isolatedDSN, queryPool := newRuntimePostgresSchema(t)
	t.Setenv("BEEBOX_RUNTIME_TEST_POSTGRES_DSN", isolatedDSN)
	migrateRuntimePostgres(t, ctx, queryPool)

	runtimePlan := passwordlessCanonicalSignupPlan(t, "signupA", "signupB")
	runtimeConfig, err := config.ParseRuntime([]byte(`
configVersion: beebox.runtime/v1
providers:
  postgres-a:
    kind: postgres
    dsnEnv: BEEBOX_RUNTIME_TEST_POSTGRES_DSN
  postgres-b:
    kind: postgres
    dsnEnv: BEEBOX_RUNTIME_TEST_POSTGRES_DSN
bindings:
  signupA:
    beebox.store.identity: postgres-a
  signupB:
    beebox.store.identity: postgres-b
`))
	if err != nil {
		t.Fatalf("parse separate-domain Runtime config: %v", err)
	}

	resolved, err := provider.Bootstrap(ctx, runtimePlan, runtimeConfig)
	if err != nil {
		t.Fatalf("bootstrap separate PostgreSQL provider domains: %v", err)
	}
	defer resolved.Close()

	executor := execution.NewResolved(runtimePlan, resolved.AuthDependencies())
	const duplicateAcrossDomains = "same-email-across-domains@example.com"
	if _, err := executor.Execute(ctx, "signupA", map[string]any{"email": duplicateAcrossDomains}); err != nil {
		t.Fatalf("signupA in postgres-a: %v", err)
	}
	if _, err := executor.Execute(ctx, "signupB", map[string]any{"email": duplicateAcrossDomains}); err != nil {
		t.Fatalf("signupB in postgres-b must have separate uniqueness namespace: %v", err)
	}

	var identities, domains int
	if err := queryPool.QueryRow(ctx, `SELECT count(*) FROM beebox_auth_identities`).Scan(&identities); err != nil {
		t.Fatalf("count cross-domain identities: %v", err)
	}
	if err := queryPool.QueryRow(ctx, `
		SELECT count(DISTINCT provider_domain)
		FROM beebox_auth_identity_unique_values
		WHERE field_name = 'email' AND value_text = $1`, duplicateAcrossDomains).Scan(&domains); err != nil {
		t.Fatalf("count persisted uniqueness domains: %v", err)
	}
	if identities != 2 || domains != 2 {
		t.Fatalf("different provider IDs identities/domains = %d/%d, want 2/2", identities, domains)
	}
}

func TestPostgresIntegrationSameProviderIDSharesUniquenessOnSameSchema(t *testing.T) {
	ctx, isolatedDSN, queryPool := newRuntimePostgresSchema(t)
	t.Setenv("BEEBOX_RUNTIME_TEST_POSTGRES_DSN", isolatedDSN)
	migrateRuntimePostgres(t, ctx, queryPool)

	runtimePlan := passwordlessCanonicalSignupPlan(t, "signupA", "signupB")
	runtimeConfig, err := config.ParseRuntime([]byte(`
configVersion: beebox.runtime/v1
providers:
  postgres-main:
    kind: postgres
    dsnEnv: BEEBOX_RUNTIME_TEST_POSTGRES_DSN
`))
	if err != nil {
		t.Fatalf("parse shared-domain Runtime config: %v", err)
	}

	resolved, err := provider.Bootstrap(ctx, runtimePlan, runtimeConfig)
	if err != nil {
		t.Fatalf("bootstrap shared PostgreSQL provider domain: %v", err)
	}
	defer resolved.Close()

	executor := execution.NewResolved(runtimePlan, resolved.AuthDependencies())
	const duplicateWithinDomain = "same-email-within-domain@example.com"
	if _, err := executor.Execute(ctx, "signupA", map[string]any{"email": duplicateWithinDomain}); err != nil {
		t.Fatalf("signupA in postgres-main: %v", err)
	}
	_, err = executor.Execute(ctx, "signupB", map[string]any{"email": duplicateWithinDomain})
	var conflict *auth.IdentityConflictError
	if !errors.As(err, &conflict) || conflict.Field != "email" {
		t.Fatalf("signupB shared-domain conflict = %T %v", err, err)
	}

	var identities, domains int
	if err := queryPool.QueryRow(ctx, `SELECT count(*) FROM beebox_auth_identities`).Scan(&identities); err != nil {
		t.Fatalf("count shared-domain identities: %v", err)
	}
	if err := queryPool.QueryRow(ctx, `
		SELECT count(DISTINCT provider_domain)
		FROM beebox_auth_identity_unique_values
		WHERE field_name = 'email' AND value_text = $1`, duplicateWithinDomain).Scan(&domains); err != nil {
		t.Fatalf("count shared uniqueness domains: %v", err)
	}
	if identities != 1 || domains != 1 {
		t.Fatalf("same provider ID identities/domains = %d/%d, want 1/1", identities, domains)
	}
}

func TestPostgresIntegrationVerificationCannotCrossProviderDomains(t *testing.T) {
	ctx, _, queryPool := newRuntimePostgresSchema(t)
	migrateRuntimePostgres(t, ctx, queryPool)

	providerA, err := postgresadapter.NewWithDomain(queryPool, "postgres-a")
	if err != nil {
		t.Fatalf("construct postgres-a adapter: %v", err)
	}
	providerB, err := postgresadapter.NewWithDomain(queryPool, "postgres-b")
	if err != nil {
		t.Fatalf("construct postgres-b adapter: %v", err)
	}

	sender := &runtimeCaptureEmailSender{}
	definition := auth.SignupDefinition{
		Name: "signup",
		Fields: []auth.FieldDefinition{
			{Name: "id", Type: "id", Unique: true, GeneratedBy: "uuidv7"},
			{Name: "email", Type: "email", Required: true, Unique: true},
		},
		AtomicStorage: true,
		Verification: &auth.VerificationDefinition{
			Method:      "email_otp",
			Field:       "email",
			TTLSeconds:  big.NewInt(600),
			MaxAttempts: big.NewInt(5),
		},
	}
	issued, err := auth.ExecuteSignup(
		ctx,
		definition,
		auth.Dependencies{
			Transactions:    providerA,
			Emails:          sender,
			VerificationKey: runtimeProviderVerificationKey,
		},
		map[string]any{"email": "domain-bound-otp@example.com"},
	)
	if err != nil {
		t.Fatalf("issue challenge in postgres-a: %v", err)
	}
	if issued.Verification == nil {
		t.Fatal("issued challenge lost correlation")
	}
	otp := sender.singleOTP(t)

	_, err = auth.VerifyEmailOTP(
		ctx,
		"signup",
		issued.Verification.ChallengeID,
		otp,
		auth.Dependencies{Verifications: providerB, VerificationKey: runtimeProviderVerificationKey},
	)
	var notFound *auth.VerificationChallengeNotFoundError
	if !errors.As(err, &notFound) {
		t.Fatalf("cross-domain verification through postgres-b = %T %v, want not found", err, err)
	}

	var failedBefore string
	if err := queryPool.QueryRow(ctx, `
		SELECT failed_attempts
		FROM beebox_auth_verification_challenges
		WHERE provider_domain = 'postgres-a'
		  AND function_name = 'signup'
		  AND challenge_id = $1`, issued.Verification.ChallengeID).Scan(&failedBefore); err != nil {
		t.Fatalf("read challenge after cross-domain attempt: %v", err)
	}
	if failedBefore != "0" {
		t.Fatalf("cross-domain attempt mutated postgres-a failed attempts to %q", failedBefore)
	}

	if _, err := auth.VerifyEmailOTP(
		ctx,
		"signup",
		issued.Verification.ChallengeID,
		otp,
		auth.Dependencies{Verifications: providerA, VerificationKey: runtimeProviderVerificationKey},
	); err != nil {
		t.Fatalf("consume challenge through owning postgres-a domain: %v", err)
	}

	var challengeDomain, completionDomain string
	var consumed bool
	if err := queryPool.QueryRow(ctx, `
		SELECT provider_domain, consumed_at IS NOT NULL
		FROM beebox_auth_verification_challenges
		WHERE challenge_id = $1`, issued.Verification.ChallengeID).Scan(&challengeDomain, &consumed); err != nil {
		t.Fatalf("read domain-bound challenge: %v", err)
	}
	if err := queryPool.QueryRow(ctx, `
		SELECT provider_domain
		FROM beebox_auth_verification_completions
		WHERE challenge_id = $1`, issued.Verification.ChallengeID).Scan(&completionDomain); err != nil {
		t.Fatalf("read domain-bound verification completion: %v", err)
	}
	if challengeDomain != "postgres-a" || completionDomain != "postgres-a" || !consumed {
		t.Fatalf("verification domain/completion/consumed = %q/%q/%v, want postgres-a/postgres-a/true", challengeDomain, completionDomain, consumed)
	}
}

func newRuntimePostgresSchema(t *testing.T) (context.Context, string, *pgxpool.Pool) {
	t.Helper()
	dsn := os.Getenv(runtimePostgresIntegrationDSNEnv)
	if dsn == "" {
		t.Skipf("%s is not configured", runtimePostgresIntegrationDSNEnv)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)

	adminPool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("open integration PostgreSQL admin pool: %v", err)
	}
	if err := adminPool.Ping(ctx); err != nil {
		adminPool.Close()
		t.Fatalf("ping integration PostgreSQL: %v", err)
	}

	schema := "beebox_runtime_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	identifier := pgx.Identifier{schema}.Sanitize()
	if _, err := adminPool.Exec(ctx, `CREATE SCHEMA `+identifier); err != nil {
		adminPool.Close()
		t.Fatalf("create isolated Runtime schema: %v", err)
	}

	isolatedDSN := withSearchPath(t, dsn, schema)
	queryPool, err := pgxpool.New(ctx, isolatedDSN)
	if err != nil {
		_, _ = adminPool.Exec(context.Background(), `DROP SCHEMA `+identifier+` CASCADE`)
		adminPool.Close()
		t.Fatalf("open isolated Runtime query pool: %v", err)
	}
	if err := queryPool.Ping(ctx); err != nil {
		queryPool.Close()
		_, _ = adminPool.Exec(context.Background(), `DROP SCHEMA `+identifier+` CASCADE`)
		adminPool.Close()
		t.Fatalf("ping isolated Runtime schema: %v", err)
	}

	t.Cleanup(func() {
		queryPool.Close()
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		if _, err := adminPool.Exec(cleanupCtx, `DROP SCHEMA `+identifier+` CASCADE`); err != nil {
			t.Errorf("drop isolated Runtime schema: %v", err)
		}
		adminPool.Close()
	})
	return ctx, isolatedDSN, queryPool
}

func migrateRuntimePostgres(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	migrationAdapter, err := postgresadapter.New(pool)
	if err != nil {
		t.Fatalf("construct explicit migration adapter: %v", err)
	}
	if err := migrationAdapter.Migrate(ctx); err != nil {
		t.Fatalf("explicitly migrate isolated Runtime schema: %v", err)
	}
}

func passwordlessCanonicalSignupPlan(t *testing.T, names ...string) plan.Plan {
	t.Helper()
	if len(names) == 0 {
		t.Fatal("at least one logical signup name is required")
	}
	path := filepath.Join("..", "..", "..", "..", "specs", "protocol", "v1", "examples", "auth-signup-manifest.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read canonical signup fixture: %v", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var document map[string]any
	if err := decoder.Decode(&document); err != nil {
		t.Fatalf("decode canonical signup fixture: %v", err)
	}
	entries, ok := document["functions"].([]any)
	if !ok || len(entries) != 1 {
		t.Fatal("canonical signup fixture must contain one function")
	}
	template := entries[0].(map[string]any)
	definition := template["functionDefinition"].(map[string]any)
	delete(definition, "verification")
	fields := definition["fields"].([]any)
	filtered := make([]any, 0, len(fields)-1)
	for _, raw := range fields {
		field := raw.(map[string]any)
		if field["type"] != "password" {
			filtered = append(filtered, field)
		}
	}
	definition["fields"] = filtered
	template["requires"] = []any{"beebox.store.identity"}

	plannedEntries := make([]any, 0, len(names))
	for _, name := range names {
		encodedTemplate, err := json.Marshal(template)
		if err != nil {
			t.Fatalf("encode canonical signup template: %v", err)
		}
		var entry map[string]any
		if err := json.Unmarshal(encodedTemplate, &entry); err != nil {
			t.Fatalf("clone canonical signup template: %v", err)
		}
		entryDefinition := entry["functionDefinition"].(map[string]any)
		entryDefinition["name"] = name
		plannedEntries = append(plannedEntries, entry)
	}
	document["functions"] = plannedEntries

	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatalf("encode passwordless canonical signup fixture: %v", err)
	}
	validator, err := manifest.NewValidator()
	if err != nil {
		t.Fatalf("construct canonical Manifest validator: %v", err)
	}
	canonical, err := validator.ParseAndValidate(encoded)
	if err != nil {
		t.Fatalf("validate passwordless canonical signup fixture: %v", err)
	}
	return plan.Build(canonical)
}

func withSearchPath(t *testing.T, dsn, schema string) string {
	t.Helper()
	parsed, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse PostgreSQL integration DSN URL: %v", err)
	}
	query := parsed.Query()
	query.Set("options", "-csearch_path="+schema)
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

type runtimeCaptureEmailSender struct {
	messages []auth.EmailMessage
}

func (s *runtimeCaptureEmailSender) Submit(ctx context.Context, message auth.EmailMessage) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.messages = append(s.messages, message)
	return nil
}

func (s *runtimeCaptureEmailSender) singleOTP(t *testing.T) string {
	t.Helper()
	if len(s.messages) != 1 {
		t.Fatalf("captured verification messages = %d, want 1", len(s.messages))
	}
	const prefix = "Your BeeBox verification code is "
	body := s.messages[0].Body
	if !strings.HasPrefix(body, prefix) || !strings.HasSuffix(body, ".") {
		t.Fatalf("unexpected verification email body %q", body)
	}
	return strings.TrimSuffix(strings.TrimPrefix(body, prefix), ".")
}

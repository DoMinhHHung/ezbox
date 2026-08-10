package command

import (
	"bytes"
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const cliPostgresIntegrationDSNEnv = "BEEBOX_POSTGRES_TEST_DSN"

func TestPostgresIntegrationCLIProviderIDDoesNotDefineMigrationIdentity(t *testing.T) {
	isolatedDSN, queryPool := newCLIIntegrationSchema(t)
	t.Setenv("BEEBOX_CLI_POSTGRES_A_DSN", isolatedDSN)
	t.Setenv("BEEBOX_CLI_POSTGRES_B_DSN", isolatedDSN)
	t.Setenv("BEEBOX_MANIFEST_PATH", "")
	t.Setenv("BEEBOX_UNUSED_GMAIL_ACCOUNT", "")
	t.Setenv("BEEBOX_UNUSED_GMAIL_APP_PASSWORD", "")
	t.Setenv("BEEBOX_UNUSED_VERIFICATION_KEY", "")

	configPath := writeCLIIntegrationRuntimeConfig(t, `
configVersion: beebox.runtime/v1
runtime:
  verificationKeyEnv: BEEBOX_UNUSED_VERIFICATION_KEY
providers:
  postgres-a:
    kind: postgres
    dsnEnv: BEEBOX_CLI_POSTGRES_A_DSN
  postgres-b:
    kind: postgres
    dsnEnv: BEEBOX_CLI_POSTGRES_B_DSN
  gmail-main:
    kind: gmail-smtp
    accountEnv: BEEBOX_UNUSED_GMAIL_ACCOUNT
    appPasswordEnv: BEEBOX_UNUSED_GMAIL_APP_PASSWORD
    timeout: 30s
`)

	firstOut, firstErr := runCLIForIntegration(t, configPath, "postgres-a")
	if firstErr != "" || !strings.Contains(firstOut, "applied: 1") {
		t.Fatalf("postgres-a migration output/error = %q / %q", firstOut, firstErr)
	}
	secondOut, secondErr := runCLIForIntegration(t, configPath, "postgres-b")
	if secondErr != "" || !strings.Contains(secondOut, "already up to date") || !strings.Contains(secondOut, "applied: 0") {
		t.Fatalf("postgres-b same-schema rerun output/error = %q / %q", secondOut, secondErr)
	}

	var history int
	if err := queryPool.QueryRow(context.Background(), `
		SELECT count(*)
		FROM beebox_schema_migrations
		WHERE namespace = 'beebox.postgres.auth'`).Scan(&history); err != nil {
		t.Fatalf("count CLI migration history: %v", err)
	}
	if history != 1 {
		t.Fatalf("same-schema migration history rows = %d, want 1", history)
	}
}

func TestPostgresIntegrationCLIAutoSelectsSinglePostgresWithoutUnrelatedSecretsOrManifest(t *testing.T) {
	isolatedDSN, _ := newCLIIntegrationSchema(t)
	t.Setenv("BEEBOX_CLI_ONLY_POSTGRES_DSN", isolatedDSN)
	t.Setenv("BEEBOX_MANIFEST_PATH", "")
	t.Setenv("BEEBOX_GMAIL_NOT_PRESENT", "")
	t.Setenv("BEEBOX_APP_PASSWORD_NOT_PRESENT", "")
	t.Setenv("BEEBOX_VERIFICATION_KEY_NOT_PRESENT", "")

	configPath := writeCLIIntegrationRuntimeConfig(t, `
configVersion: beebox.runtime/v1
runtime:
  verificationKeyEnv: BEEBOX_VERIFICATION_KEY_NOT_PRESENT
providers:
  postgres-main:
    kind: postgres
    dsnEnv: BEEBOX_CLI_ONLY_POSTGRES_DSN
  gmail-main:
    kind: gmail-smtp
    accountEnv: BEEBOX_GMAIL_NOT_PRESENT
    appPasswordEnv: BEEBOX_APP_PASSWORD_NOT_PRESENT
    timeout: 30s
`)

	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{"migrate", "--runtime-config", configPath}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("single-provider migration exit/error = %d/%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "provider: postgres-main") || !strings.Contains(stdout.String(), "applied: 1") {
		t.Fatalf("single-provider migration output = %q", stdout.String())
	}
}

func TestPostgresIntegrationCLIConnectionFailureDoesNotLeakPassword(t *testing.T) {
	const secret = "SECRET-POSTGRES-PASSWORD"
	baseDSN := os.Getenv(cliPostgresIntegrationDSNEnv)
	if baseDSN == "" {
		t.Skipf("%s is not configured", cliPostgresIntegrationDSNEnv)
	}
	parsed, err := url.Parse(baseDSN)
	if err != nil {
		t.Fatalf("parse integration PostgreSQL DSN: %v", err)
	}
	username := ""
	if parsed.User != nil {
		username = parsed.User.Username()
	}
	if username == "" {
		t.Fatal("integration PostgreSQL DSN does not contain a username")
	}
	parsed.User = url.UserPassword(username, secret)
	badDSN := parsed.String()
	t.Setenv("BEEBOX_CLI_BAD_PASSWORD_DSN", badDSN)

	configPath := writeCLIIntegrationRuntimeConfig(t, `
configVersion: beebox.runtime/v1
providers:
  postgres-main:
    kind: postgres
    dsnEnv: BEEBOX_CLI_BAD_PASSWORD_DSN
`)
	var stdout, stderr bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	code := Run(ctx, []string{"migrate", "--runtime-config", configPath}, &stdout, &stderr)
	if code == 0 {
		t.Fatal("migration unexpectedly connected with the sentinel wrong password")
	}
	assertOutputOmitsSecrets(t, stdout.String()+stderr.String(), secret, badDSN)
}

func runCLIForIntegration(t *testing.T, configPath, provider string) (string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Run(
		context.Background(),
		[]string{"migrate", "--runtime-config", configPath, "--provider", provider},
		&stdout,
		&stderr,
	)
	if code != 0 {
		return stdout.String(), stderr.String()
	}
	return stdout.String(), ""
}

func writeCLIIntegrationRuntimeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "beebox.runtime.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write CLI Runtime config: %v", err)
	}
	return path
}

func newCLIIntegrationSchema(t *testing.T) (string, *pgxpool.Pool) {
	t.Helper()
	baseDSN := os.Getenv(cliPostgresIntegrationDSNEnv)
	if baseDSN == "" {
		t.Skipf("%s is not configured", cliPostgresIntegrationDSNEnv)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	adminPool, err := pgxpool.New(ctx, baseDSN)
	if err != nil {
		t.Fatalf("construct CLI PostgreSQL admin pool: %v", err)
	}
	if err := adminPool.Ping(ctx); err != nil {
		adminPool.Close()
		t.Fatalf("ping CLI PostgreSQL: %v", err)
	}

	schema := "beebox_cli_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	identifier := pgx.Identifier{schema}.Sanitize()
	if _, err := adminPool.Exec(ctx, `CREATE SCHEMA `+identifier); err != nil {
		adminPool.Close()
		t.Fatalf("create CLI schema: %v", err)
	}

	parsed, err := url.Parse(baseDSN)
	if err != nil {
		_, _ = adminPool.Exec(context.Background(), `DROP SCHEMA `+identifier+` CASCADE`)
		adminPool.Close()
		t.Fatalf("parse CLI integration DSN: %v", err)
	}
	query := parsed.Query()
	query.Set("search_path", schema)
	parsed.RawQuery = query.Encode()
	isolatedDSN := parsed.String()
	queryPool, err := pgxpool.New(ctx, isolatedDSN)
	if err != nil {
		_, _ = adminPool.Exec(context.Background(), `DROP SCHEMA `+identifier+` CASCADE`)
		adminPool.Close()
		t.Fatalf("open CLI isolated pool: %v", err)
	}
	if err := queryPool.Ping(ctx); err != nil {
		queryPool.Close()
		_, _ = adminPool.Exec(context.Background(), `DROP SCHEMA `+identifier+` CASCADE`)
		adminPool.Close()
		t.Fatalf("ping CLI isolated pool: %v", err)
	}

	t.Cleanup(func() {
		queryPool.Close()
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		if _, err := adminPool.Exec(cleanupCtx, `DROP SCHEMA `+identifier+` CASCADE`); err != nil {
			t.Errorf("drop CLI schema: %v", err)
		}
		adminPool.Close()
	})
	return isolatedDSN, queryPool
}

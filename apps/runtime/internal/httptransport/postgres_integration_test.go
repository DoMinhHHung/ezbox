package httptransport

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	postgresadapter "github.com/DoMinhHHung/beebox/adapters/postgres"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/bootstrap"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/config"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/invocation"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/manifest"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/plan"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const httpPostgresIntegrationDSNEnv = "BEEBOX_POSTGRES_TEST_DSN"

func TestPostgresIntegrationHTTPInvocationUsesResolvedRuntimeProvider(t *testing.T) {
	ctx, isolatedDSN, queryPool := newHTTPPostgresSchema(t)
	migrateHTTPPostgres(t, ctx, queryPool)
	t.Setenv("BEEBOX_HTTP_TEST_POSTGRES_DSN", isolatedDSN)

	function := basicSignupFunction("signup", []manifest.Field{
		generatedIDField(),
		{Name: "email", Type: "email", Required: true, Unique: true, Sensitive: true},
	})
	runtimePlan := plan.Plan{ManifestVersion: manifest.ManifestVersionV1, Functions: []plan.Function{function}}
	runtimeConfig, err := config.ParseRuntime([]byte(`
configVersion: beebox.runtime/v1
providers:
  postgres-main:
    kind: postgres
    dsnEnv: BEEBOX_HTTP_TEST_POSTGRES_DSN
`))
	if err != nil {
		t.Fatalf("parse Runtime HTTP integration config: %v", err)
	}

	resolved, err := bootstrap.Build(ctx, runtimePlan, runtimeConfig)
	if err != nil {
		t.Fatalf("bootstrap resolved Runtime for HTTP integration: %v", err)
	}
	defer resolved.Close()
	invocationHandler, err := invocation.NewHandler(runtimePlan, resolved.Executor)
	if err != nil {
		t.Fatalf("construct Invocation handler: %v", err)
	}
	transport, err := New(invocationHandler)
	if err != nil {
		t.Fatalf("construct HTTP transport: %v", err)
	}
	server := httptest.NewServer(transport)
	defer server.Close()

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/invocations", strings.NewReader(`{"protocolVersion":"beebox.invocation/v1","operation":"invoke","function":"signup","input":{"email":"http-postgres@example.com"}}`))
	if err != nil {
		t.Fatalf("construct HTTP PostgreSQL request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("execute HTTP PostgreSQL invocation: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read HTTP PostgreSQL response: %v", err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("HTTP PostgreSQL status = %d, body=%s", response.StatusCode, body)
	}
	if strings.Contains(string(body), "http-postgres@example.com") {
		t.Fatalf("sensitive email leaked in HTTP PostgreSQL response: %s", body)
	}

	var identityCount int
	if err := queryPool.QueryRow(ctx, `SELECT count(*) FROM beebox_auth_identities`).Scan(&identityCount); err != nil {
		t.Fatalf("count HTTP-persisted identities: %v", err)
	}
	if identityCount != 1 {
		t.Fatalf("HTTP-persisted identity count = %d, want 1", identityCount)
	}
	var providerDomain string
	if err := queryPool.QueryRow(ctx, `SELECT provider_domain FROM beebox_auth_identity_unique_values WHERE field_name = 'email'`).Scan(&providerDomain); err != nil {
		t.Fatalf("read HTTP resolved provider domain: %v", err)
	}
	if providerDomain != "postgres-main" {
		t.Fatalf("HTTP resolved provider domain = %q, want postgres-main", providerDomain)
	}
}

func newHTTPPostgresSchema(t *testing.T) (context.Context, string, *pgxpool.Pool) {
	t.Helper()
	dsn := os.Getenv(httpPostgresIntegrationDSNEnv)
	if dsn == "" {
		t.Skipf("%s is not configured", httpPostgresIntegrationDSNEnv)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)

	adminPool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("open HTTP integration PostgreSQL admin pool: %v", err)
	}
	if err := adminPool.Ping(ctx); err != nil {
		adminPool.Close()
		t.Fatalf("ping HTTP integration PostgreSQL: %v", err)
	}
	schema := "beebox_http_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	identifier := pgx.Identifier{schema}.Sanitize()
	if _, err := adminPool.Exec(ctx, `CREATE SCHEMA `+identifier); err != nil {
		adminPool.Close()
		t.Fatalf("create isolated HTTP schema: %v", err)
	}

	isolatedDSN := withHTTPSearchPath(t, dsn, schema)
	queryPool, err := pgxpool.New(ctx, isolatedDSN)
	if err != nil {
		_, _ = adminPool.Exec(context.Background(), `DROP SCHEMA `+identifier+` CASCADE`)
		adminPool.Close()
		t.Fatalf("open isolated HTTP query pool: %v", err)
	}
	if err := queryPool.Ping(ctx); err != nil {
		queryPool.Close()
		_, _ = adminPool.Exec(context.Background(), `DROP SCHEMA `+identifier+` CASCADE`)
		adminPool.Close()
		t.Fatalf("ping isolated HTTP schema: %v", err)
	}

	t.Cleanup(func() {
		queryPool.Close()
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		if _, err := adminPool.Exec(cleanupCtx, `DROP SCHEMA `+identifier+` CASCADE`); err != nil {
			t.Errorf("drop isolated HTTP schema: %v", err)
		}
		adminPool.Close()
	})
	return ctx, isolatedDSN, queryPool
}

func migrateHTTPPostgres(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	adapter, err := postgresadapter.New(pool)
	if err != nil {
		t.Fatalf("construct explicit HTTP migration adapter: %v", err)
	}
	if err := adapter.Migrate(ctx); err != nil {
		t.Fatalf("explicitly migrate isolated HTTP schema: %v", err)
	}
}

func withHTTPSearchPath(t *testing.T, rawDSN, schema string) string {
	t.Helper()
	parsed, err := url.Parse(rawDSN)
	if err != nil {
		t.Fatalf("parse PostgreSQL DSN: %v", err)
	}
	query := parsed.Query()
	query.Set("options", "-csearch_path="+schema)
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

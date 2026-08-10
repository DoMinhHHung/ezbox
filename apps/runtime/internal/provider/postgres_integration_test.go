package provider_test

import (
	"bytes"
	"context"
	"encoding/json"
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
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const runtimePostgresIntegrationDSNEnv = "BEEBOX_POSTGRES_TEST_DSN"

func TestPostgresIntegrationRuntimeProviderResolutionExecutesMaintainedSignup(t *testing.T) {
	dsn := os.Getenv(runtimePostgresIntegrationDSNEnv)
	if dsn == "" {
		t.Skipf("%s is not configured", runtimePostgresIntegrationDSNEnv)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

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
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		if _, err := adminPool.Exec(cleanupCtx, `DROP SCHEMA `+identifier+` CASCADE`); err != nil {
			t.Errorf("drop isolated Runtime schema: %v", err)
		}
		adminPool.Close()
	})

	isolatedDSN := withSearchPath(t, dsn, schema)
	t.Setenv("BEEBOX_RUNTIME_TEST_POSTGRES_DSN", isolatedDSN)

	runtimePlan := passwordlessCanonicalSignupPlan(t)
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

	queryPool, err := pgxpool.New(ctx, isolatedDSN)
	if err != nil {
		t.Fatalf("open isolated query pool: %v", err)
	}
	defer queryPool.Close()
	var relation *string
	if err := queryPool.QueryRow(ctx, `SELECT to_regclass('beebox_auth_identities')::text`).Scan(&relation); err != nil {
		t.Fatalf("inspect pre-migration Runtime schema: %v", err)
	}
	if relation != nil {
		t.Fatalf("Runtime provider bootstrap auto-migrated PostgreSQL: found %q", *relation)
	}

	migrationAdapter, err := postgresadapter.New(queryPool)
	if err != nil {
		t.Fatalf("construct explicit migration adapter: %v", err)
	}
	if err := migrationAdapter.Migrate(ctx); err != nil {
		t.Fatalf("explicitly migrate isolated Runtime schema: %v", err)
	}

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

func passwordlessCanonicalSignupPlan(t *testing.T) plan.Plan {
	t.Helper()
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
	entry := entries[0].(map[string]any)
	definition := entry["functionDefinition"].(map[string]any)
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
	entry["requires"] = []any{"beebox.store.identity"}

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

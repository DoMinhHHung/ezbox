package provider_test

import (
	"context"
	"testing"

	"github.com/DoMinhHHung/beebox/apps/runtime/internal/config"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/provider"
)

func TestPostgresIntegrationRuntimeBootstrapStillDoesNotMigrate(t *testing.T) {
	ctx, isolatedDSN, queryPool := newRuntimePostgresSchema(t)
	t.Setenv("BEEBOX_RUNTIME_NO_MIGRATE_DSN", isolatedDSN)

	runtimeConfig, err := config.ParseRuntime([]byte(`
configVersion: beebox.runtime/v1
providers:
  postgres-main:
    kind: postgres
    dsnEnv: BEEBOX_RUNTIME_NO_MIGRATE_DSN
`))
	if err != nil {
		t.Fatalf("parse Runtime config: %v", err)
	}
	resolved, err := provider.Bootstrap(ctx, passwordlessCanonicalSignupPlan(t, "signup"), runtimeConfig)
	if err != nil {
		t.Fatalf("bootstrap Runtime provider: %v", err)
	}
	resolved.Close()

	for _, relationName := range []string{"beebox_schema_migrations", "beebox_auth_identities"} {
		var relation *string
		if err := queryPool.QueryRow(context.Background(), `SELECT to_regclass($1)::text`, relationName).Scan(&relation); err != nil {
			t.Fatalf("inspect Runtime bootstrap relation %q: %v", relationName, err)
		}
		if relation != nil {
			t.Fatalf("Runtime provider bootstrap created %q without explicit migration", *relation)
		}
	}
}

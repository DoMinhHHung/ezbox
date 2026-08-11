package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPostgresIntegrationMigrationExecutionErrorDoesNotLeakConnectionSecrets(t *testing.T) {
	const secret = "SECRET-POSTGRES-PASSWORD"
	_, schema := newMigrationIntegrationPool(t)
	baseDSN := os.Getenv(postgresIntegrationDSNEnv)
	if baseDSN == "" {
		t.Skipf("%s is not configured", postgresIntegrationDSNEnv)
	}

	config, err := pgxpool.ParseConfig(baseDSN)
	if err != nil {
		t.Fatalf("parse secret regression PostgreSQL config: %v", err)
	}
	if config.ConnConfig.RuntimeParams == nil {
		config.ConnConfig.RuntimeParams = make(map[string]string)
	}
	config.ConnConfig.RuntimeParams["search_path"] = schema
	config.ConnConfig.RuntimeParams["application_name"] = secret

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatalf("construct secret regression PostgreSQL pool: %v", err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		t.Fatalf("ping secret regression PostgreSQL pool: %v", err)
	}

	badSQL := []byte(`SELECT beebox_missing_secret_regression_function();`)
	sum := sha256.Sum256(badSQL)
	_, err = migrateWithMigrations(ctx, pool, []migration{{
		version:  1,
		path:     "000001_secret_failure.sql",
		checksum: hex.EncodeToString(sum[:]),
		sql:      badSQL,
	}}, migrationHooks{})
	if err == nil {
		t.Fatal("migration execution failure regression unexpectedly succeeded")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("migration execution error leaked connection secret %q: %v", secret, err)
	}
}

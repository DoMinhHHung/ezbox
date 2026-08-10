package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPostgresIntegrationMigrationCleanAndIdempotent(t *testing.T) {
	pool, schema := newMigrationIntegrationPool(t)
	ctx := context.Background()

	first, err := Migrate(ctx, pool)
	if err != nil {
		t.Fatalf("first migration: %v", err)
	}
	if first.Namespace != migrationNamespace || first.Applied != 1 {
		t.Fatalf("first migration result = %#v", first)
	}

	for _, table := range managedAuthTables {
		assertMigrationRelationExists(t, pool, schema, table, true)
	}
	assertMigrationRelationExists(t, pool, schema, migrationHistoryTable, true)

	migrations, err := loadMigrations()
	if err != nil {
		t.Fatalf("load checked-in migrations: %v", err)
	}
	if len(migrations) != 1 || migrations[0].version != 1 {
		t.Fatalf("checked-in migrations = %#v, want only version 1", migrations)
	}
	var version int64
	var checksum string
	var appliedAt time.Time
	if err := pool.QueryRow(ctx, `
		SELECT version, checksum, applied_at
		FROM beebox_schema_migrations
		WHERE namespace = $1`, migrationNamespace).Scan(&version, &checksum, &appliedAt); err != nil {
		t.Fatalf("read migration history: %v", err)
	}
	if version != 1 || checksum != migrations[0].checksum {
		t.Fatalf("history version/checksum = %d/%q, want 1/%q", version, checksum, migrations[0].checksum)
	}

	second, err := Migrate(ctx, pool)
	if err != nil {
		t.Fatalf("idempotent rerun: %v", err)
	}
	if second.Applied != 0 {
		t.Fatalf("idempotent rerun applied = %d, want 0", second.Applied)
	}
	var count int
	var appliedAgain time.Time
	if err := pool.QueryRow(ctx, `
		SELECT count(*), max(applied_at)
		FROM beebox_schema_migrations
		WHERE namespace = $1`, migrationNamespace).Scan(&count, &appliedAgain); err != nil {
		t.Fatalf("read rerun history: %v", err)
	}
	if count != 1 || !appliedAgain.Equal(appliedAt) {
		t.Fatalf("rerun history count/time = %d/%v, want 1/%v", count, appliedAgain, appliedAt)
	}
}

func TestPostgresIntegrationMigrationRejectsChecksumMismatchAndUnknownVersion(t *testing.T) {
	t.Run("checksum mismatch", func(t *testing.T) {
		pool, _ := newMigrationIntegrationPool(t)
		ctx := context.Background()
		if _, err := Migrate(ctx, pool); err != nil {
			t.Fatalf("initial migration: %v", err)
		}
		wrong := strings.Repeat("0", 64)
		if _, err := pool.Exec(ctx, `
			UPDATE beebox_schema_migrations
			SET checksum = $1
			WHERE namespace = $2 AND version = 1`, wrong, migrationNamespace); err != nil {
			t.Fatalf("corrupt checksum for test: %v", err)
		}

		_, err := Migrate(ctx, pool)
		if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
			t.Fatalf("checksum mismatch error = %v", err)
		}
		var got string
		if err := pool.QueryRow(ctx, `
			SELECT checksum FROM beebox_schema_migrations
			WHERE namespace = $1 AND version = 1`, migrationNamespace).Scan(&got); err != nil {
			t.Fatalf("read preserved bad checksum: %v", err)
		}
		if got != wrong {
			t.Fatalf("migrator rewrote mismatched checksum to %q", got)
		}
	})

	t.Run("unknown applied version", func(t *testing.T) {
		pool, _ := newMigrationIntegrationPool(t)
		ctx := context.Background()
		if _, err := Migrate(ctx, pool); err != nil {
			t.Fatalf("initial migration: %v", err)
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO beebox_schema_migrations (namespace, version, checksum, applied_at)
			VALUES ($1, 999999, $2, clock_timestamp())`, migrationNamespace, strings.Repeat("a", 64)); err != nil {
			t.Fatalf("insert future migration history: %v", err)
		}

		_, err := Migrate(ctx, pool)
		if err == nil || !strings.Contains(err.Error(), "unknown version 999999") {
			t.Fatalf("unknown version error = %v", err)
		}
	})
}

func TestPostgresIntegrationMigrationRefusesUnmanagedExistingSchema(t *testing.T) {
	pool, schema := newMigrationIntegrationPool(t)
	ctx := context.Background()
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatalf("load checked-in migrations: %v", err)
	}
	if _, err := pool.Exec(ctx, string(migrations[0].sql), pgx.QueryExecModeSimpleProtocol); err != nil {
		t.Fatalf("create unmanaged BeeBox tables: %v", err)
	}

	_, err = Migrate(ctx, pool)
	if err == nil || !strings.Contains(err.Error(), "automatic baselining is refused") {
		t.Fatalf("unmanaged schema error = %v", err)
	}
	assertMigrationRelationExists(t, pool, schema, migrationHistoryTable, false)
}

func TestPostgresIntegrationMigrationSerializesConcurrentCallers(t *testing.T) {
	pool, _ := newMigrationIntegrationPool(t)
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatalf("load checked-in migrations: %v", err)
	}

	firstLocked := make(chan struct{})
	releaseFirst := make(chan struct{})
	secondLocked := make(chan struct{})
	firstDone := make(chan migrationCallResult, 1)
	secondDone := make(chan migrationCallResult, 1)

	go func() {
		result, err := migrateWithMigrations(context.Background(), pool, migrations, migrationHooks{
			afterLock: func() {
				close(firstLocked)
				<-releaseFirst
			},
		})
		firstDone <- migrationCallResult{result: result, err: err}
	}()
	<-firstLocked

	go func() {
		result, err := migrateWithMigrations(context.Background(), pool, migrations, migrationHooks{
			afterLock: func() { close(secondLocked) },
		})
		secondDone <- migrationCallResult{result: result, err: err}
	}()

	deadline := time.Now().Add(5 * time.Second)
	for {
		var waiting int
		if err := pool.QueryRow(context.Background(), `
			SELECT count(*)
			FROM pg_catalog.pg_locks
			WHERE locktype = 'advisory'
			  AND database = (SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database())
			  AND objsubid = 1
			  AND NOT granted`).Scan(&waiting); err != nil {
			t.Fatalf("inspect migration lock waiter: %v", err)
		}
		if waiting > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("second migrator was not observed waiting on the advisory lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case <-secondLocked:
		t.Fatal("second migrator acquired the physical-schema lock before the first released it")
	default:
	}

	close(releaseFirst)
	first := <-firstDone
	second := <-secondDone
	if first.err != nil || second.err != nil {
		t.Fatalf("concurrent migration errors = %v / %v", first.err, second.err)
	}
	if first.result.Applied+second.result.Applied != 1 {
		t.Fatalf("concurrent applied counts = %d + %d, want 1", first.result.Applied, second.result.Applied)
	}
	select {
	case <-secondLocked:
	default:
		t.Fatal("second migrator never acquired the lock after release")
	}
	var history int
	if err := pool.QueryRow(context.Background(), `
		SELECT count(*) FROM beebox_schema_migrations WHERE namespace = $1`, migrationNamespace).Scan(&history); err != nil {
		t.Fatalf("count concurrent migration history: %v", err)
	}
	if history != 1 {
		t.Fatalf("concurrent migration history rows = %d, want 1", history)
	}
}

func TestPostgresIntegrationFailedMigrationRollsBackAndReleasesLock(t *testing.T) {
	pool, schema := newMigrationIntegrationPool(t)
	ctx := context.Background()
	badSQL := []byte(`
CREATE TABLE beebox_migration_failure_probe (id integer PRIMARY KEY);
SELECT beebox_missing_migration_function();
`)
	sum := sha256.Sum256(badSQL)
	bad := migration{
		version:  1,
		path:     "000001_failure.sql",
		checksum: hex.EncodeToString(sum[:]),
		sql:      badSQL,
	}

	_, err := migrateWithMigrations(ctx, pool, []migration{bad}, migrationHooks{})
	if err == nil || !strings.Contains(err.Error(), "version 1 execution failed") {
		t.Fatalf("failed migration error = %v", err)
	}
	assertMigrationRelationExists(t, pool, schema, "beebox_migration_failure_probe", false)
	var history int
	if err := pool.QueryRow(ctx, `
		SELECT count(*) FROM beebox_schema_migrations WHERE namespace = $1`, migrationNamespace).Scan(&history); err != nil {
		t.Fatalf("count failed migration history: %v", err)
	}
	if history != 0 {
		t.Fatalf("failed migration wrote %d history rows, want 0", history)
	}

	result, err := Migrate(ctx, pool)
	if err != nil {
		t.Fatalf("production migration after failure could not reacquire lock: %v", err)
	}
	if result.Applied != 1 {
		t.Fatalf("production migration after failure applied = %d, want 1", result.Applied)
	}
}

func TestPostgresIntegrationMigrationHistoryIsPerPhysicalSchema(t *testing.T) {
	first, _ := newMigrationIntegrationPool(t)
	second, _ := newMigrationIntegrationPool(t)
	ctx := context.Background()
	if result, err := Migrate(ctx, first); err != nil || result.Applied != 1 {
		t.Fatalf("first schema migration = %#v, %v", result, err)
	}
	if result, err := Migrate(ctx, second); err != nil || result.Applied != 1 {
		t.Fatalf("second schema migration = %#v, %v", result, err)
	}
}

type migrationCallResult struct {
	result MigrationResult
	err    error
}

func newMigrationIntegrationPool(t *testing.T) (*pgxpool.Pool, string) {
	t.Helper()
	dsn := os.Getenv(postgresIntegrationDSNEnv)
	if dsn == "" {
		t.Skipf("%s is not configured", postgresIntegrationDSNEnv)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	adminPool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("construct migration admin pool: %v", err)
	}
	if err := adminPool.Ping(ctx); err != nil {
		adminPool.Close()
		t.Fatalf("ping migration PostgreSQL: %v", err)
	}

	schema := "beebox_migration_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	identifier := pgx.Identifier{schema}.Sanitize()
	if _, err := adminPool.Exec(ctx, `CREATE SCHEMA `+identifier); err != nil {
		adminPool.Close()
		t.Fatalf("create migration schema: %v", err)
	}

	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		_, _ = adminPool.Exec(context.Background(), `DROP SCHEMA `+identifier+` CASCADE`)
		adminPool.Close()
		t.Fatalf("parse migration PostgreSQL config: %v", err)
	}
	if config.ConnConfig.RuntimeParams == nil {
		config.ConnConfig.RuntimeParams = make(map[string]string)
	}
	config.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		_, _ = adminPool.Exec(context.Background(), `DROP SCHEMA `+identifier+` CASCADE`)
		adminPool.Close()
		t.Fatalf("open migration schema pool: %v", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		_, _ = adminPool.Exec(context.Background(), `DROP SCHEMA `+identifier+` CASCADE`)
		adminPool.Close()
		t.Fatalf("ping migration schema pool: %v", err)
	}

	t.Cleanup(func() {
		pool.Close()
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		if _, err := adminPool.Exec(cleanupCtx, `DROP SCHEMA `+identifier+` CASCADE`); err != nil {
			t.Errorf("drop migration schema: %v", err)
		}
		adminPool.Close()
	})
	return pool, schema
}

func assertMigrationRelationExists(t *testing.T, pool *pgxpool.Pool, schema, relation string, want bool) {
	t.Helper()
	var exists bool
	if err := pool.QueryRow(context.Background(), `
		SELECT EXISTS (
			SELECT 1
			FROM pg_catalog.pg_class c
			JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = $1 AND c.relname = $2
		)`, schema, relation).Scan(&exists); err != nil {
		t.Fatalf("inspect relation %s.%s: %v", schema, relation, err)
	}
	if exists != want {
		t.Fatalf("relation %s.%s exists = %v, want %v", schema, relation, exists, want)
	}
}

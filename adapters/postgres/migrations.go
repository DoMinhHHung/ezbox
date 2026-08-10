package postgres

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	migrationNamespace    = "beebox.postgres.auth"
	migrationHistoryTable = "beebox_schema_migrations"
)

var migrationFilenamePattern = regexp.MustCompile(`^([0-9]{6})_[A-Za-z0-9][A-Za-z0-9_-]*\.sql$`)

var managedAuthTables = []string{
	"beebox_auth_identities",
	"beebox_auth_identity_unique_values",
	"beebox_auth_credentials",
	"beebox_auth_verification_challenges",
	"beebox_auth_verification_completions",
}

//go:embed migrations/*.sql
var migrationFiles embed.FS

// MigrationResult is the small operator-facing result of one explicit
// PostgreSQL migration run.
type MigrationResult struct {
	Namespace string
	Applied   int
}

type migration struct {
	version  int64
	path     string
	checksum string
	sql      []byte
}

type migrationHooks struct {
	afterLock func()
}

const createMigrationHistorySQL = `
CREATE TABLE IF NOT EXISTS beebox_schema_migrations (
    namespace  text        NOT NULL,
    version    bigint      NOT NULL CHECK (version > 0),
    checksum   text        NOT NULL CHECK (checksum ~ '^[0-9a-f]{64}$'),
    applied_at timestamptz NOT NULL,
    PRIMARY KEY (namespace, version)
)`

// Migrate applies all pending checked-in PostgreSQL auth-schema migrations.
// Migration identity belongs to the physical PostgreSQL schema lifecycle and
// deliberately does not include configured provider IDs or function names.
func Migrate(ctx context.Context, pool *pgxpool.Pool) (MigrationResult, error) {
	if err := ctx.Err(); err != nil {
		return MigrationResult{}, err
	}
	if pool == nil {
		return MigrationResult{}, errors.New("postgres migration requires a connection pool")
	}
	migrations, err := loadMigrations()
	if err != nil {
		return MigrationResult{}, err
	}
	return migrateWithMigrations(ctx, pool, migrations, migrationHooks{})
}

// Migrate preserves the existing adapter convenience method while delegating
// to the single package migration engine used by operator tooling and tests.
func (a *Adapter) Migrate(ctx context.Context) error {
	if a == nil || a.pool == nil {
		return errors.New("postgres auth adapter is not initialized")
	}
	_, err := Migrate(ctx, a.pool)
	return err
}

func loadMigrations() ([]migration, error) {
	paths, err := fs.Glob(migrationFiles, "migrations/*.sql")
	if err != nil {
		return nil, errors.New("postgres migration discovery failed")
	}
	if len(paths) == 0 {
		return nil, errors.New("postgres migration assets are unavailable")
	}

	seen := make(map[int64]string, len(paths))
	migrations := make([]migration, 0, len(paths))
	for _, migrationPath := range paths {
		base := path.Base(migrationPath)
		match := migrationFilenamePattern.FindStringSubmatch(base)
		if match == nil {
			return nil, fmt.Errorf("postgres migration filename %q is invalid", base)
		}
		version, err := strconv.ParseInt(match[1], 10, 64)
		if err != nil || version <= 0 {
			return nil, fmt.Errorf("postgres migration filename %q has invalid version", base)
		}
		if previous, duplicate := seen[version]; duplicate {
			return nil, fmt.Errorf("postgres migration version %d is duplicated by %q and %q", version, previous, base)
		}

		content, err := migrationFiles.ReadFile(migrationPath)
		if err != nil {
			return nil, errors.New("postgres migration asset read failed")
		}
		sum := sha256.Sum256(content)
		migrations = append(migrations, migration{
			version:  version,
			path:     base,
			checksum: hex.EncodeToString(sum[:]),
			sql:      append([]byte(nil), content...),
		})
		seen[version] = base
	}

	sort.Slice(migrations, func(i, j int) bool {
		return migrations[i].version < migrations[j].version
	})
	return migrations, nil
}

func migrateWithMigrations(
	ctx context.Context,
	pool *pgxpool.Pool,
	migrations []migration,
	hooks migrationHooks,
) (result MigrationResult, err error) {
	result.Namespace = migrationNamespace
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if pool == nil {
		return result, errors.New("postgres migration requires a connection pool")
	}

	conn, err := pool.Acquire(ctx)
	if err != nil {
		return result, safePostgresError("acquire migration connection", err)
	}
	locked := false
	reusable := true
	var lockKey int64
	defer func() {
		if !locked {
			if reusable {
				conn.Release()
			} else {
				discardMigrationConnection(conn)
			}
			return
		}

		unlockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var unlocked bool
		unlockErr := conn.QueryRow(unlockCtx, `SELECT pg_advisory_unlock($1)`, lockKey).Scan(&unlocked)
		if unlockErr == nil && unlocked {
			conn.Release()
			return
		}

		discardMigrationConnection(conn)
		if err == nil {
			err = errors.New("postgres migration advisory unlock failed")
		}
	}()

	var database, schema string
	if queryErr := conn.QueryRow(ctx, `SELECT current_database(), COALESCE(current_schema(), '')`).Scan(&database, &schema); queryErr != nil {
		return result, safePostgresError("inspect migration target", queryErr)
	}
	if schema == "" {
		return result, errors.New("postgres migration target has no current schema")
	}

	lockKey = migrationAdvisoryKey(migrationNamespace, database, schema)
	if _, lockErr := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, lockKey); lockErr != nil {
		// The server may have granted the session lock even when cancellation or
		// transport failure prevents the client from observing success. Never
		// return an outcome-uncertain advisory-lock session to the pool.
		reusable = false
		return result, safePostgresError("acquire migration advisory lock", lockErr)
	}
	locked = true
	if hooks.afterLock != nil {
		hooks.afterLock()
	}

	historyExists, err := relationExists(ctx, conn, schema, migrationHistoryTable)
	if err != nil {
		return result, err
	}
	if !historyExists {
		managed, err := anyManagedAuthTableExists(ctx, conn, schema)
		if err != nil {
			return result, err
		}
		if managed {
			return result, unmanagedSchemaError(schema)
		}
		if _, execErr := conn.Exec(ctx, createMigrationHistorySQL); execErr != nil {
			return result, safePostgresError("create migration history", execErr)
		}
	}

	applied, err := loadAppliedMigrations(ctx, conn)
	if err != nil {
		return result, err
	}
	if err := validateAppliedHistory(applied, migrations); err != nil {
		return result, err
	}
	if len(applied) == 0 {
		managed, err := anyManagedAuthTableExists(ctx, conn, schema)
		if err != nil {
			return result, err
		}
		if managed {
			return result, unmanagedSchemaError(schema)
		}
	}

	for _, item := range migrations {
		if _, ok := applied[item.version]; ok {
			continue
		}
		if err := applyMigration(ctx, conn, item); err != nil {
			return result, err
		}
		result.Applied++
	}
	return result, nil
}

func discardMigrationConnection(conn *pgxpool.Conn) {
	raw := conn.Hijack()
	closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = raw.Close(closeCtx)
}

func loadAppliedMigrations(ctx context.Context, conn *pgxpool.Conn) (map[int64]string, error) {
	rows, err := conn.Query(ctx, `
		SELECT version, checksum
		FROM beebox_schema_migrations
		WHERE namespace = $1
		ORDER BY version`, migrationNamespace)
	if err != nil {
		return nil, safePostgresError("read migration history", err)
	}
	defer rows.Close()

	applied := make(map[int64]string)
	for rows.Next() {
		var version int64
		var checksum string
		if err := rows.Scan(&version, &checksum); err != nil {
			return nil, safePostgresError("decode migration history", err)
		}
		if _, duplicate := applied[version]; duplicate {
			return nil, fmt.Errorf("postgres migration history contains duplicate version %d", version)
		}
		applied[version] = checksum
	}
	if err := rows.Err(); err != nil {
		return nil, safePostgresError("read migration history", err)
	}
	return applied, nil
}

func validateAppliedHistory(applied map[int64]string, migrations []migration) error {
	known := make(map[int64]migration, len(migrations))
	for _, item := range migrations {
		known[item.version] = item
	}
	for version, checksum := range applied {
		item, ok := known[version]
		if !ok {
			return fmt.Errorf(
				"postgres migration history contains unknown version %d in namespace %q; database may be newer than this BeeBox binary",
				version,
				migrationNamespace,
			)
		}
		if checksum != item.checksum {
			return fmt.Errorf(
				"postgres migration checksum mismatch in namespace %q version %d; historical migration bytes must not be edited",
				migrationNamespace,
				version,
			)
		}
	}

	missingEarlier := false
	for _, item := range migrations {
		_, ok := applied[item.version]
		if !ok {
			missingEarlier = true
			continue
		}
		if missingEarlier {
			return fmt.Errorf(
				"postgres migration history for namespace %q is non-contiguous at version %d",
				migrationNamespace,
				item.version,
			)
		}
	}
	return nil
}

func applyMigration(ctx context.Context, conn *pgxpool.Conn, item migration) error {
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return safePostgresError("begin migration transaction", err)
	}
	rollback := func() {
		_ = tx.Rollback(context.WithoutCancel(ctx))
	}

	if _, err := tx.Exec(ctx, string(item.sql), pgx.QueryExecModeSimpleProtocol); err != nil {
		rollback()
		return fmt.Errorf("postgres migration version %d execution failed", item.version)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO beebox_schema_migrations (namespace, version, checksum, applied_at)
		VALUES ($1, $2, $3, clock_timestamp())`, migrationNamespace, item.version, item.checksum); err != nil {
		rollback()
		return safePostgresError("record migration history", err)
	}
	if err := ctx.Err(); err != nil {
		rollback()
		return err
	}
	if err := tx.Commit(context.WithoutCancel(ctx)); err != nil {
		return safePostgresError("commit migration transaction", err)
	}
	return nil
}

func relationExists(ctx context.Context, conn *pgxpool.Conn, schema, relation string) (bool, error) {
	var exists bool
	if err := conn.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM pg_catalog.pg_class c
			JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = $1 AND c.relname = $2
		)`, schema, relation).Scan(&exists); err != nil {
		return false, safePostgresError("inspect managed schema", err)
	}
	return exists, nil
}

func anyManagedAuthTableExists(ctx context.Context, conn *pgxpool.Conn, schema string) (bool, error) {
	for _, table := range managedAuthTables {
		exists, err := relationExists(ctx, conn, schema, table)
		if err != nil {
			return false, err
		}
		if exists {
			return true, nil
		}
	}
	return false, nil
}

func unmanagedSchemaError(schema string) error {
	return fmt.Errorf(
		"postgres schema %q contains BeeBox auth tables without proven migration history; automatic baselining is refused",
		schema,
	)
}

func migrationAdvisoryKey(namespace, database, schema string) int64 {
	hash := sha256.New()
	writeMigrationLockPart(hash, namespace)
	writeMigrationLockPart(hash, database)
	writeMigrationLockPart(hash, schema)
	sum := hash.Sum(nil)
	return int64(binary.BigEndian.Uint64(sum[:8]))
}

func writeMigrationLockPart(hash interface{ Write([]byte) (int, error) }, value string) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	_, _ = hash.Write(length[:])
	_, _ = hash.Write([]byte(value))
}

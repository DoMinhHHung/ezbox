package postgres

import (
	"context"
	"embed"
	"errors"
	"io/fs"
	"sort"

	"github.com/jackc/pgx/v5"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

// Migrate applies the checked-in PostgreSQL adapter migrations in lexical order.
// This initial vertical slice expects a clean target schema; migration history
// orchestration/version negotiation remains future runtime/provider work.
func (a *Adapter) Migrate(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if a == nil || a.pool == nil {
		return errors.New("postgres auth adapter is not initialized")
	}
	if err := ensureCommitTimestampTracking(ctx, a.pool); err != nil {
		return err
	}

	paths, err := fs.Glob(migrationFiles, "migrations/*.sql")
	if err != nil {
		return errors.New("postgres auth migration discovery failed")
	}
	sort.Strings(paths)

	for _, path := range paths {
		content, err := migrationFiles.ReadFile(path)
		if err != nil {
			return errors.New("postgres auth migration read failed")
		}

		tx, err := a.pool.BeginTx(ctx, pgx.TxOptions{})
		if err != nil {
			return safePostgresError("begin migration transaction", err)
		}
		if _, err := tx.Exec(ctx, string(content), pgx.QueryExecModeSimpleProtocol); err != nil {
			_ = tx.Rollback(context.WithoutCancel(ctx))
			return errors.New("postgres auth migration execution failed")
		}
		if err := ctx.Err(); err != nil {
			_ = tx.Rollback(context.WithoutCancel(ctx))
			return err
		}
		if err := tx.Commit(context.WithoutCancel(ctx)); err != nil {
			return safePostgresError("commit migration transaction", err)
		}
	}
	return nil
}

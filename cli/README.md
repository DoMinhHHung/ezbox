# BeeBox CLI

BeeBox is pre-alpha. The current operator-facing CLI surface is deliberately small.

## PostgreSQL migrations

Schema migration is an explicit operator action. Runtime startup never applies migrations automatically.

```bash
export BEEBOX_POSTGRES_DSN='postgres://user:password@127.0.0.1:5432/beebox'

beebox migrate \
  --runtime-config ./beebox.runtime.yaml \
  --provider postgres-main
```

`--runtime-config` is required. The command loads the existing strict `beebox.runtime/v1` WHERE configuration and considers only configured providers whose kind is `postgres`.

Provider selection is fail-closed:

```text
0 PostgreSQL providers  -> fail
1 PostgreSQL provider   -> auto-select
>1 PostgreSQL providers -> require --provider
```

An explicit `--provider` must exist and must have kind `postgres`.

Migration does not load a Canonical Manifest and does not require `BEEBOX_MANIFEST_PATH`. It resolves only the selected PostgreSQL provider's `dsnEnv`; Gmail account/App Password variables and the Runtime verification key are unrelated and are not required.

## Migration identity and history

The current maintained PostgreSQL auth schema uses the stable migration namespace:

```text
beebox.postgres.auth
```

Configured provider IDs are semantic Runtime/provider-domain identities, not schema-migration identities. If `postgres-a` and `postgres-b` target the same physical PostgreSQL database/schema, the numbered migration is applied once and the second migration run is a no-op.

BeeBox records migration history in the target schema:

```text
beebox_schema_migrations
  namespace
  version
  checksum
  applied_at
```

Migration versions come from the checked-in numbered SQL filenames. SHA-256 is calculated over the exact checked-in migration bytes. If an already-applied version has a different stored checksum, migration fails rather than accepting edited migration history. If the database records a migration version unknown to the running BeeBox binary, migration also fails safe; this may indicate a newer database schema or unexpected history.

## Locking and transactions

A PostgreSQL session advisory lock covers the complete migration planning/apply operation for the current physical database/schema plus migration namespace. Concurrent operators therefore serialize instead of racing DDL/history writes.

Each pending numbered migration is atomic with its history row:

```text
BEGIN
-> execute migration SQL
-> insert history row
-> COMMIT
```

Failure rolls back both schema changes and the corresponding history record.

## No automatic baseline or rollback

Migration is forward-only. The current CLI does not provide `down`, `rollback`, `reset`, `force`, `repair`, or `baseline` commands.

If BeeBox-managed auth tables already exist without migration history proving how they were created, `beebox migrate` refuses to guess or mark them as applied. Existing untracked schemas require deliberate future migration/repair tooling.

Runtime startup remains read/execute infrastructure lifecycle only and never calls the migration engine.

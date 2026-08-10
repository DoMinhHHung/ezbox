# BeeBox Runtime

This directory contains the Go Runtime implementation. The Runtime consumes the canonical BeeBox contracts under `specs/`; Runtime configuration and Go structs are implementation details, not normative Function/Capability/Manifest definitions.

## WHAT and WHERE

BeeBox keeps application semantics separate from deployment configuration:

```text
source / Canonical Manifest = WHAT
Runtime YAML + ENV          = WHERE
```

The Manifest continues to describe function kinds, fields, validation, hashing, verification, and required semantic capabilities. It does not contain PostgreSQL DSNs, Gmail credentials, provider IDs, or provider bindings.

Runtime deployment configuration is a separate bounded YAML artifact selected with:

```text
BEEBOX_MANIFEST_PATH=/path/to/beebox.manifest.json
BEEBOX_RUNTIME_CONFIG_PATH=/path/to/beebox.runtime.yaml
```

`BEEBOX_MANIFEST_PATH` remains required by the current Runtime binary. `BEEBOX_RUNTIME_CONFIG_PATH` activates provider bootstrap/resolution. Keeping that second path optional currently preserves the pure definition-plane validation/planning surface used by SDK interoperability tests while there is still no public invocation server.

## Definition plane

The definition plane remains provider-neutral:

```text
BEEBOX_MANIFEST_PATH
        ↓
bounded Manifest load
        ↓
canonical version/schema/semantic validation
        ↓
deterministic Runtime Plan
        ↓
plan.Function.RequiredCapabilities
```

A Manifest can therefore be canonical-valid even if one particular deployment has no provider capable of executing it. Provider executability is checked only when Runtime bootstrap is explicitly invoked.

## Runtime config v1

The first pre-alpha WHERE contract is:

```text
beebox.runtime/v1
```

Example (`configs/runtime.example.yaml`):

```yaml
configVersion: beebox.runtime/v1
runtime:
  verificationKeyEnv: BEEBOX_VERIFICATION_KEY
providers:
  postgres-main:
    kind: postgres
    dsnEnv: BEEBOX_POSTGRES_DSN
  gmail-main:
    kind: gmail-smtp
    accountEnv: BEEBOX_GMAIL_ACCOUNT
    appPasswordEnv: BEEBOX_GMAIL_APP_PASSWORD
    timeout: 30s
bindings:
  signup:
    beebox.store.identity: postgres-main
    beebox.store.credential: postgres-main
    beebox.store.verification: postgres-main
    beebox.transaction: postgres-main
    beebox.email.sender: gmail-main
```

Runtime YAML contains environment-variable references, never the referenced secret values. There is no generic `${ENV}` interpolation in v1.

The parser is strict and bounded to 1 MiB. Malformed YAML, unknown fields, duplicate mapping keys, multiple YAML documents, unsupported versions/provider kinds, malformed provider IDs, invalid ENV references, and invalid provider-specific fields fail startup explicitly.

This provider configuration is pre-alpha/internal and may evolve before a compatibility boundary is declared.

## Current provider kinds

Runtime currently constructs only provider kinds that have already been proven by real adapters:

```text
postgres
  → beebox.store.identity
  → beebox.store.credential
  → beebox.store.verification
  → beebox.transaction

gmail-smtp
  → beebox.email.sender
```

Capability ownership is defined by Runtime/adapter code. YAML cannot claim arbitrary additional capabilities for a provider instance.

A provider ID identifies one resolved semantic provider instance. Two functions bound to `postgres-main` reuse one PostgreSQL adapter/pool and therefore share one IdentityStore semantic uniqueness domain. Different PostgreSQL provider IDs represent different resolved IdentityStore domains.

## Resolution

For each capability already present in `plan.Function.RequiredCapabilities`, Runtime resolves configured providers as follows:

```text
0 matching providers  → fail
1 matching provider   → auto-resolve
>1 matching providers → fail as ambiguous unless explicitly bound
```

Runtime never chooses by YAML order, alphabetical preference, previous resolution, or function name. Ambiguity errors list provider IDs deterministically.

Explicit bindings are keyed by logical function + semantic capability. A binding must reference an existing planned function, a capability that function actually requires, and a provider kind that really satisfies that capability. Explicit bindings are also valid when auto-resolution would have been unambiguous.

The resolver consumes `RequiredCapabilities`; it does not independently re-derive password, verification, or email capability requirements.

## Transaction co-location

For current maintained `beebox.auth.signup`, if `beebox.transaction` is required, every transactional storage capability required by that function must resolve to the same provider instance:

```text
beebox.store.identity
beebox.store.credential   (when required)
beebox.store.verification (when required)
beebox.transaction
        ↓
same provider ID
```

A split such as Identity on `postgres-a` and Transaction on `postgres-b` fails bootstrap. Runtime does not compose distributed transactions or implement two-phase commit.

`beebox.email.sender` is deliberately outside this transaction cohort. The maintained flow remains storage commit first, then EmailSender submission.

## Secrets

Provider/runtime secret material is loaded from explicit ENV references at bootstrap time:

```text
PostgreSQL DSN      ← dsnEnv
Gmail account       ← accountEnv
Gmail App Password  ← appPasswordEnv
verification key    ← runtime.verificationKeyEnv
```

Missing referenced ENV values fail safely and errors identify only the ENV variable name, not its value.

For current `email_otp`, the verification-key ENV value must be standard base64 and decode to at least 32 bytes. Invalid base64 is not treated as raw text, short values are not padded/hashed/truncated, and the key is not copied into the Manifest or Runtime Plan. A plan with no `email_otp` function does not require the verification key.

## Provider construction and lifecycle

Provider construction is intentionally finite and explicit:

```text
postgres   → pgxpool → adapters/postgres
gmail-smtp → adapters/gmail
```

Each configured provider ID is constructed once and reused by every function/capability bound to that ID. PostgreSQL pools live for the resolved Runtime bootstrap lifetime and are closed when that bootstrap is closed. If later provider construction fails, already-created resources are cleaned up before bootstrap returns an error.

Runtime provider bootstrap **does not run PostgreSQL migrations**. Migration ordering, locking, rollback, and production approval are separate operational concerns. Integration tests explicitly prepare isolated schemas before exercising resolved execution.

Runtime also does not perform a Gmail network/authentication health check at bootstrap. Gmail SMTP authentication remains part of actual EmailSender submission.

## Execution wiring

The in-process Executor now supports function-specific auth dependencies:

```text
signupCustomer
  → postgres-customer
  → gmail-main

signupAdmin
  → postgres-admin
  → gmail-main
```

`Execute(ctx, functionName, ...)` and `VerifyEmailOTP(ctx, functionName, ...)` both select the dependency set resolved for that same logical function. Resolved provider IDs remain separate Runtime state and are not added to the canonical Plan.

Maintained auth behavior remains unchanged: password hashing/OTP generation/verifier derivation are maintained function semantics; PostgreSQL supplies semantic storage; Gmail supplies EmailSender; email submission remains post-commit.

## Current process lifecycle

There is still no public invocation transport. The Runtime process validates/plans the Manifest and, when `BEEBOX_RUNTIME_CONFIG_PATH` is supplied, validates Runtime YAML, resolves/constructs providers, verifies bootstrap correctness, then exits and closes resources. This deliberately avoids inventing a fake forever loop before HTTP/gRPC/public invocation semantics exist.

Pure Manifest validation/planning and Node SDK → Go Runtime smoke tests do not need provider configuration. Provider bootstrap tests invoke the deployment layer explicitly.

## Not implemented yet

The Runtime does **not** yet implement:

- public HTTP/gRPC invocation or verification transport;
- provider hot reload or remote configuration fetch;
- Redis, MySQL, generic SMTP, Resend, SendGrid, or EntityStore providers;
- distributed transactions;
- automatic PostgreSQL migrations on startup;
- provider health-monitoring framework;
- resend/retry/outbox/worker/DLQ behavior;
- provider plugin SDK/dynamic loading;
- BeeBox Cloud lookups, entitlement checks, or license-server dependencies in self-hosted startup/request paths.

The current provider-resolution surface is an internal pre-alpha vertical slice intended to feed the next Runtime invocation-transport work.

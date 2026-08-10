# BeeBox Runtime

This directory contains the Go Runtime implementation. The Runtime is a consumer of the canonical BeeBox contracts under `specs/`; Go structs are implementation details and are not normative protocol definitions.

## Current lifecycle

The Runtime definition plane currently implements:

```text
BEEBOX_MANIFEST_PATH
        |
        v
bounded Manifest file load
        |
        v
explicit version checks
        |
        v
Canonical Manifest / Capability JSON Schema validation
        |
        v
nested Function Spec validation
        |
        v
semantic cross-reference validation
        |
        v
deterministic in-memory execution plan
        |
        v
definition-plane ready
```

The first execution-plane slices now exist in-process for planned `beebox.auth.signup` functions without verification and with current `email_otp` issuance/consumption:

```text
validated Runtime plan
        |
        v
logical function dispatch
        |
        v
maintained functions/auth execution
        |
        +-- no verification signup
        |     `-- identity / credential persistence
        |
        +-- email_otp issuance
        |     `-- secure OTP + keyed verifier
        |     `-- identity / credential / challenge transaction
        |     `-- post-commit EmailSender submission
        |
        `-- email_otp consumption
              `-- atomic VerificationStore lifecycle transition
              `-- HMAC verifier derivation + constant-time compare
              `-- invalid / expired / exhausted / consumed outcomes
              `-- durable BeeBox-owned verification completion
```

The Runtime binary still only validates and plans the Manifest, reports success, and exits with status 0. There is no public function request server, HTTP/gRPC invocation protocol, provider resolver, or fake forever loop. Tests invoke the execution boundary directly in-process.

`email_otp` execution now covers challenge issuance and challenge consumption in-process. Consumption enforces the canonical one-time lifecycle through an injected semantic VerificationStore boundary, including failed-attempt budgeting, expiry, replay prevention, and durable BeeBox-owned verification completion. It still does not expose a public verification endpoint, resend behavior, or real provider implementation.

Startup failure exits non-zero before the Runtime is considered ready.

## Configuration

The current Runtime binary requires one WHERE configuration value:

```text
BEEBOX_MANIFEST_PATH=/path/to/beebox.manifest.json
```

The Manifest remains canonical WHAT. Infrastructure configuration, credentials, provider hosts, database URLs, Redis configuration, email provider configuration, and future runtime settings remain outside the Manifest.

The current in-process verified-signup execution tests inject verifier key material and semantic storage/email/verification test doubles directly. No Gmail/SMTP/Resend/provider configuration or verifier-secret ENV/YAML surface is introduced by these slices.

Example:

```sh
BEEBOX_MANIFEST_PATH=./specs/protocol/v1/examples/auth-signup-manifest.json \
  go run ./apps/runtime/cmd/runtime
```

A missing or unreadable Manifest path fails explicitly. The initial file input mechanism is intentionally the only Manifest transport; URL loading, stdin streaming, remote registry fetches, synchronization, and hot reload are out of scope.

## Input boundary

Manifest files are read with a fixed 1 MiB maximum input size. Empty, unreadable, oversized, and malformed JSON inputs fail before planning.

The Runtime embeds the exact checked-in canonical schema files from:

```text
specs/function/v1/function.schema.json
specs/capability/v1/capability.schema.json
specs/protocol/v1/manifest.schema.json
```

The embedded files are the same normative JSON artifacts used by spec contract tests. Runtime does not maintain a copied schema or a second handwritten structural contract.

## Validation layers

Runtime startup validates in this order:

1. exact supported versions: `beebox.manifest/v1`, `beebox.capability/v1`, and `beebox.function/v1`;
2. Manifest envelope and Capability Requirements through the canonical Manifest/Capability schemas;
3. every complete nested Function Definition independently through the canonical Function Spec schema;
4. semantic rules that the merged specs deliberately leave outside JSON Schema.

Current semantic checks include:

- logical function names are unique in one Manifest;
- only currently recognized maintained-function kinds are planned: `beebox.auth.signup` and `beebox.crud.entity`;
- field names are unique inside one Function Definition;
- an enum default is a member of `enum.values`;
- `validation.minLength <= validation.maxLength` when both are declared;
- `email_otp.verification.field` references a declared `email` field;
- Runtime-understood ID and password-hash choices are supported explicitly;
- declared capability requirements match the maintained planning semantics currently defined for the recognized function kinds.

Unsupported values never fall back to another value. In particular, Runtime does not silently convert a missing/unsupported ID strategy to UUIDv7, a missing/unsupported password hash to Argon2id, or an unsupported verification method to `email_otp`/no verification.

## Execution plan

The execution plan is Runtime-internal state, not a second public BeeBox protocol.

For each function it retains:

- logical function name;
- function kind;
- Function Spec version;
- Capability Spec version;
- canonical field semantics, including explicit generation/hash choices;
- verification semantics when declared;
- required semantic capabilities.

For deterministic internal iteration, the plan sorts functions by logical name, fields by field name, required capabilities by capability identity, and enum values lexically. Those normalizations do not add semantic ordering to the canonical contract; they only remove incidental input ordering from Runtime behavior.

The in-process execution compiler consumes this already validated plan. It does not add another function-to-capability derivation engine; transaction participation is taken from the planned `beebox.transaction` requirement. Current `email_otp` compilation preserves exact canonical `ttlSeconds` and `maxAttempts` values.

## Maintained `auth.signup` execution core

The maintained function slice supports valid `beebox.auth.signup` definitions with no verification and current `email_otp` issuance/consumption. Signup execution enforces required/optional input, explicit defaults, generated-field caller exclusion, unknown-field rejection, basic semantic runtime types, enum membership, and declared `minLength`/`maxLength` before persistence.

BeeBox executes the currently declared ID strategies (`uuidv7`, `uuidv4`, `ulid`) and password-hash families (`argon2id`, `bcrypt`, `scrypt`) exactly, with no fallback. Password hashing is maintained function behavior: identity persistence never receives plaintext passwords, and credential persistence receives only derived credential material.

No-verification password signup enrolls identity creation plus credential persistence in one semantic transaction boundary. No-verification passwordless signup does not invent a Credential Store or Transaction requirement and uses only identity persistence.

For `email_otp`, maintained issuance uses a six-digit decimal OTP generated from `crypto/rand`, a cryptographically random opaque challenge ID, and HMAC-SHA-256 verifier material keyed by injected Runtime secret material. Plaintext OTP is transient only for email construction: it is not stored in the verification challenge, returned in execution output, or included in normal errors/logging.

Verified signup always uses the semantic transaction required by the canonical plan:

```text
Identity
+ Credential(s), when present
+ Verification Challenge
→ COMMIT
→ EmailSender.Submit
```

Passwordless verified signup therefore still commits Identity + Verification Challenge atomically and does not invent a credential. EmailSender is outside the transaction. A post-commit dispatch failure returns a distinct internal error and does not claim that committed signup/challenge state rolled back.

For consumption, Runtime passes only logical function identity, opaque challenge identity, and candidate OTP into maintained auth behavior. VerificationStore owns one atomic semantic lifecycle transition over expiry, failed-attempt accounting, one-time consume, replay prevention, and durable verification completion. Maintained Go reuses the issuance HMAC construction and `hmac.Equal`; plaintext candidate OTP is never a durable store field. Provider-specific locks, SQL transactions, Redis scripts, CAS, TTL commands, or key layouts are not exposed by the semantic port.

Successful verification records BeeBox-owned verification completion for the bound identity subject/target. It does not infer or mutate developer fields such as `status`, `state`, `active`, `verified`, or `emailVerified`.

The semantic storage and EmailSender interfaces under `functions/auth` are initial implementation ports, not a stable public provider SDK. No SQL, PostgreSQL, Redis, SMTP, Gmail, provider selection, or infrastructure configuration is encoded in them.

## Not implemented yet

The Runtime does **not** yet implement:

- public request dispatch or an HTTP/gRPC invocation API;
- resend/retry/outbox/idempotency frameworks;
- Gmail SMTP, generic SMTP, Resend, SendGrid, or other real EmailSender adapters;
- PostgreSQL, Redis, or other real storage/provider adapters backing the verification lifecycle;
- provider selection/resolution;
- CRUD business execution;
- signin, password reset, sessions, or JWT behavior;
- migrations for auth execution;
- remote Manifest registries or hot reload;
- BeeBox Cloud, Account, Registry, Entitlement, or Billing dependencies;
- commercial gating or license-server checks.

The current signup/verification execution core is an architecture/proof vertical slice, not production-ready or externally deployable authentication yet.

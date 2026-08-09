# BeeBox Runtime

This directory contains the Go Runtime implementation. The Runtime is a consumer of the canonical BeeBox contracts under `specs/`; Go structs are implementation details and are not normative protocol definitions.

## Current lifecycle

The minimal Runtime currently implements the definition-plane startup path only:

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

There is no function request server or maintained function executor yet. For that reason the binary validates and plans the Manifest, reports success, and exits with status 0. It does not create an HTTP listener or a fake forever loop merely to remain alive.

Startup failure exits non-zero before the Runtime is considered ready.

## Configuration

The current Runtime requires one WHERE configuration value:

```text
BEEBOX_MANIFEST_PATH=/path/to/beebox.manifest.json
```

The Manifest remains canonical WHAT. Infrastructure configuration, credentials, provider hosts, database URLs, Redis configuration, and future runtime settings remain outside the Manifest.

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

Unsupported values never fall back to another value. In particular, Runtime does not silently convert a missing/unsupported ID strategy to UUIDv7 or a missing/unsupported password hash to Argon2id.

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

Provider resolution stops after required capabilities are retained in the plan. This PR does not map `beebox.store.identity` to PostgreSQL, verification state to Redis, or email semantics to any provider.

## Not implemented yet

The minimal Runtime does **not** implement:

- `auth.signup` or CRUD business execution;
- request dispatch or an HTTP/gRPC API;
- PostgreSQL, Redis, or other provider adapters;
- provider selection/resolution;
- migrations;
- SDKs or source-language DSL evaluation;
- remote Manifest registries or hot reload;
- BeeBox Cloud, Account, Registry, Entitlement, or Billing dependencies;
- commercial gating or license-server checks.

The next execution vertical slice can build on the validated plan without changing the canonical source-of-truth boundary.

# BeeBox Protocol / Canonical Manifest Specification

The BeeBox Canonical Manifest is the language-neutral definition artifact produced from BeeBox source declarations and consumed by the BeeBox Runtime definition plane.

```text
TypeScript DSL ─┐
Java DSL ───────┤
Go DSL ─────────┼──> Canonical BeeBox Manifest
Python DSL ─────┘              |
                               v
                         BeeBox Runtime
```

The Manifest is not a TypeScript AST, serialized Go structs, infrastructure YAML, or a request payload. It is a stable semantic contract.

**The Canonical Manifest describes WHAT BeeBox capabilities exist. It does not describe WHERE infrastructure is deployed.**

## Definition plane vs execution plane

BeeBox keeps definition and execution separate:

```text
Definition Plane

Language-native Typed DSL
        |
        v
Canonical Function Definitions
        |
        v
Maintained Function-to-Capability Planning
        |
        v
Canonical Manifest
        |
        v
Runtime validation / execution planning

Execution Plane

Application request
        |
        v
BeeBox Runtime
        |
        v
Maintained Function
        |
        v
Semantic Capabilities
        |
        v
Provider Adapters
```

Manifest v1 defines only the definition-plane artifact. Function invocation payloads and business execution errors are outside this contract.

## Manifest v1

Manifest v1 uses JSON Schema Draft 2020-12.

Canonical version:

```text
manifestVersion: beebox.manifest/v1
```

Schema identity:

```text
urn:beebox:spec:protocol:manifest:v1
```

The envelope is intentionally small:

```json
{
  "manifestVersion": "beebox.manifest/v1",
  "functions": [
    {
      "specVersion": "beebox.capability/v1",
      "functionDefinition": {
        "specVersion": "beebox.function/v1",
        "kind": "beebox.auth.signup",
        "name": "signup",
        "fields": []
      },
      "requires": []
    }
  ]
}
```

The illustrative empty arrays above are only structural shorthand. Complete canonical examples live under `v1/examples/` and must satisfy all referenced specs.

## Why a Manifest function entry reuses Capability Requirements

Capability Spec v1 already defines a canonical **Function Capability Requirements** document containing:

- the complete Canonical Function Definition that produced the requirements;
- the Capability Spec version;
- the derived required capability set.

Manifest v1 therefore uses that canonical document directly as each `functions[]` entry rather than inventing another wrapper that duplicates the Function Definition or another requirement-set schema.

Conceptually:

```text
Manifest
  |
  +-- functions[]
        |
        +-- Capability Spec Function Capability Requirements
              |
              +-- complete Canonical Function Definition
              |     |
              |     +-- Function Spec semantics
              |
              +-- requires[]
                    |
                    +-- Capability Spec identities/guarantees
```

This keeps ownership clear:

- **Protocol / Manifest Spec** owns the runtime-consumable collection/envelope and manifest-level validation rules.
- **Function Spec** owns the meaning and structure of an individual Canonical Function Definition.
- **Capability Spec** owns capability identities, guarantee contracts, and the Function Capability Requirements document.

Protocol Spec does not recreate either semantic contract.

## Independent versioning

The three version axes are explicit and distinct:

```text
Manifest / Protocol: beebox.manifest/v1
Function Spec:       beebox.function/v1
Capability Spec:     beebox.capability/v1
```

`beebox.manifest/v1` is not another spelling of either nested spec version.

The current Manifest v1 schema references the only currently defined Capability Spec version, `beebox.capability/v1`. The current layered validator supports the only currently defined Function Spec version, `beebox.function/v1`.

That is an explicit support matrix, not hidden version identity coupling. A Runtime must inspect every declared version and must not assume that Manifest v1 automatically means Function v1 forever.

Breaking Manifest envelope semantics require a new Manifest version. Breaking Function or Capability semantics follow their own existing versioning rules.

## Function identity inside a Manifest

Function Spec v1 allows `name` to be omitted when validating one standalone Canonical Function Definition.

A Manifest is different: it is a collection and needs stable logical identities so multiple declarations cannot become ambiguous. Therefore Manifest v1 requires every nested `functionDefinition` to carry the existing Function Spec `name` field.

Example:

```json
{
  "functionDefinition": {
    "specVersion": "beebox.function/v1",
    "kind": "beebox.auth.signup",
    "name": "signup"
  }
}
```

Protocol v1 does not invent a second function-ID field. It reuses Function Spec's language-neutral logical `name`.

The name must be explicitly represented by the source declaration/SDK semantics. An SDK must not silently use a TypeScript variable name, Java local variable, Go identifier, Python symbol, source file path, or array index as hidden canonical identity.

Within one Manifest:

- exact duplicate function entries are rejected structurally where JSON Schema can detect them;
- two different entries with the same logical `functionDefinition.name` are semantically invalid;
- validators/runtime planning must fail explicitly on duplicate logical names rather than selecting one by order.

## Functions collection and ordering

`functions` contains one or more entries.

The collection is semantically unordered. Array position does not define function priority, execution order, provider preference, or invocation identity.

Function identity comes from explicit logical `name`, not from position.

SDKs may serialize entries in different orders and still produce semantically equivalent Manifests if the same named function semantics and capability requirements are present.

## Relationship to Function Spec

Each Manifest function entry carries a complete `functionDefinition` governed by its own `functionDefinition.specVersion`.

Protocol validation is layered deliberately:

1. validate the Manifest envelope;
2. validate each function entry as a Capability Spec Function Capability Requirements document;
3. dispatch each nested Function Definition to the Function Spec selected by its own `specVersion`;
4. apply cross-document semantic checks such as unique Manifest function names and requirement consistency.

Manifest Schema does not copy the Function Spec field schema into `manifest.schema.json`.

This means malformed Function Spec content still makes the complete Manifest invalid, while Function Spec remains the single semantic source of truth.

## Relationship to Capability Spec

Each Manifest function entry is a canonical Capability Spec Function Capability Requirements document.

The `requires` set contains semantic capability identities such as:

```text
beebox.store.identity
beebox.store.credential
beebox.store.verification
beebox.store.entity
beebox.email.sender
beebox.transaction
```

These are semantic guarantees, not provider selections.

A requirement such as:

```text
beebox.store.verification
```

must never be reinterpreted as:

```text
Redis
```

Capability planning remains derived from the concrete Function Definition semantics. For example, the current signup definition containing email OTP verification requires Verification Store and Email Sender; a same-kind definition without verification does not receive those requirements merely because its `kind` matches.

A complete Manifest is semantically invalid if its requirement set does not correspond to the concrete Function Definition according to the maintained Capability Spec planning semantics. JSON Schema is not turned into a general-purpose planning rule engine; this cross-document consistency remains validator/runtime planning responsibility.

## Language neutrality

Canonical Manifest fields do not contain:

- TypeScript AST nodes or method chains;
- Java classes/interfaces;
- Go structs/interfaces;
- Python modules/protocols;
- language-specific runtime type names;
- source-position-dependent execution semantics.

Equivalent TypeScript, Java, Go, and Python declarations must be able to produce semantically equivalent Manifest content.

SDK syntax is not normative. Canonical contracts are normative.

## Semantic determinism

BeeBox requires semantic determinism, not byte-for-byte JSON identity.

Equivalent declarations must agree on:

- explicit Manifest version;
- logical function identities;
- nested Function Spec versions and semantics;
- nested Capability Spec versions;
- required capability set membership;
- all Function/Capability normalization rules already defined by their specs.

Ordering does not gain hidden meaning where the underlying specs say it is irrelevant:

- JSON object-property order is irrelevant;
- Manifest `functions` order is irrelevant;
- Capability `requires` order is irrelevant;
- Function field order is irrelevant;
- enum-value order is irrelevant.

Duplicate logical function names are invalid rather than resolved by last-write-wins or first-write-wins behavior.

## JSON serialization and canonicalization

JSON is the v1 serialization format.

Manifest v1 does **not** define a custom byte-level canonical JSON algorithm. No property sorting, whitespace profile, signature format, Merkle structure, protobuf, CBOR, or binary encoding is required.

This keeps the contract focused on semantic interoperability.

If future registry signing, artifact digests, or attestations require deterministic bytes, BeeBox should define a deliberate canonical encoding/signing layer without retroactively changing Manifest v1 semantic meaning.

## Manifest identity and metadata

Manifest v1 has no required manifest ID, project ID, environment ID, generated timestamp, producer version, or source-language metadata.

None is needed for the first Runtime vertical slice, and several would reduce portability or introduce irrelevant nondeterminism.

Application/project/environment identity belongs elsewhere unless a concrete semantic use case later requires a versioned protocol field.

## Source diagnostics metadata

Manifest v1 does not serialize source files, absolute paths, line numbers, local module paths, or source language.

This avoids local-path privacy leakage and keeps nonsemantic diagnostics from changing canonical semantic artifacts.

Tooling may keep source diagnostics out-of-band. If Protocol later standardizes diagnostic metadata, it must be explicitly nonsemantic and must not use absolute developer filesystem paths as required canonical data.

## Unknown fields

Manifest v1 is fail-closed for unknown fields.

`manifest.schema.json` sets `additionalProperties: false` at the Manifest envelope. Function and Capability documents retain their own existing unknown-field rules through their authoritative specs.

Typos do not become implicit extensions.

Manifest v1 intentionally has no arbitrary `extensions`, `options`, or `metadata` map. New canonical semantics should evolve through explicit versioned fields/specs.

## Infrastructure separation

The Manifest contains semantic WHAT only.

It must not contain WHERE configuration such as:

```text
DATABASE_URL
PostgreSQL host / port
Redis host / password
Resend API key
AWS credentials
GCP credentials
runtime port
region
container hostname
```

Provider configuration remains YAML/ENV/runtime configuration.

The same Manifest should be portable across environments, for example:

```text
same beebox Manifest
+ staging provider config
= staging execution

same beebox Manifest
+ production provider config
= production execution
```

Function semantics do not change merely because WHERE changes.

## Secrets and declaration data

The Manifest is a declaration artifact, not a secret store.

It must never contain runtime secret values such as:

- plaintext user passwords;
- API keys;
- access/refresh tokens;
- database credentials;
- provider secret values.

A Function Definition may declare password **semantics** such as `type: password`, validation, sensitivity, and `argon2id` hashing. It must not contain an actual user's password.

## Manifest vs request payload

This belongs in the Manifest:

```json
{
  "name": "email",
  "type": "email",
  "required": true,
  "generated": false,
  "unique": true,
  "sensitive": true
}
```

This does not:

```json
{
  "email": "alice@example.com",
  "password": "user-secret"
}
```

The first is backend declaration semantics. The second is per-request execution data.

Manifest v1 defines the first plane only.

## Runtime conceptual consumption

The simplest v1 Runtime input model is:

```text
JSON Manifest artifact/file
        |
        v
Runtime startup / planning
        |
        +-- validate manifestVersion
        +-- validate Capability documents
        +-- validate nested Function documents
        +-- validate cross-document semantics
        +-- resolve semantic capabilities against configured providers
```

This PR defines the contract only. It does not implement a loader, startup sequence, registry transport, hot reload, streaming updates, or remote control channel.

## Unsupported and malformed inputs

The fail-early/fail-explicitly philosophy applies to the protocol boundary.

A Runtime/validator must reject rather than reinterpret:

- missing or malformed `manifestVersion`;
- unsupported Manifest version;
- malformed Manifest structure;
- unsupported nested Function Spec version;
- malformed nested Function Definition;
- unsupported nested Capability Spec version;
- malformed Capability Requirements document;
- duplicate logical function names;
- Capability Requirements inconsistent with the concrete Function Definition;
- required capabilities that configured providers cannot satisfy;
- ambiguous provider resolution.

Unsupported versions must not be parsed as the nearest known version.

## Validation diagnostics

Manifest v1 does not freeze a complete diagnostic wire format.

Validators should provide actionable errors with enough path/context to locate a failure, but fields such as diagnostic code/severity/source location remain outside Protocol v1 until there is a concrete interoperability requirement.

Manifest validation diagnostics are distinct from function execution/business errors.

## `auth.signup` reference Manifest

`v1/examples/auth-signup-manifest.json` is the complete canonical reference.

It contains one function named `signup` with the Function Spec v1 semantics already established by the merged signup reference:

- generated UUIDv7 `id`;
- required unique email;
- optional unique phone number;
- required password with `minLength: 12`;
- Argon2id password hashing semantics;
- `status` enum with explicit `pending_verification` default;
- email OTP verification;
- `ttlSeconds: 600`;
- `maxAttempts: 5`.

Its Capability Spec v1 requirements are:

```json
{
  "requires": [
    "beebox.store.identity",
    "beebox.store.credential",
    "beebox.store.verification",
    "beebox.email.sender",
    "beebox.transaction"
  ]
}
```

The only additional protocol-level semantic compared with the standalone merged Function reference is the explicit logical function `name`, required because a Manifest is a collection.

## CRUD reference Manifest

`v1/examples/crud-entity-manifest.json` proves the envelope is not auth-specific.

It contains a function named `article` with:

- generated UUIDv7 `id`;
- required `title` string;
- `beebox.crud.entity` kind;
- `beebox.store.entity` capability requirement.

No CRUD implementation, provider query API, SQL type, transaction engine, or generic database abstraction is introduced.

## Out of scope

Manifest / Protocol v1 does not define or implement:

- production Go Manifest loader;
- Runtime startup or dispatcher;
- Runtime HTTP server;
- SDK serializers or invocation clients;
- provider resolver implementation;
- PostgreSQL/Redis/MongoDB adapters;
- auth.signup execution;
- CRUD execution;
- provider connection configuration;
- migrations;
- cloud/control-plane calls;
- remote registry transport;
- manifest signing/digests/attestations;
- hot reload;
- streaming Manifest updates;
- gRPC/protobuf/CBOR;
- SDK-to-Runtime authentication;
- function invocation payload schema;
- business execution error protocol;
- diagnostic wire protocol;
- arbitrary extensions/options maps;
- Kafka, Kubernetes, Wasm, or plugin systems.

## Design review

Before freezing v1:

1. Manifest semantics are language-neutral.
2. Manifest does not mirror Go structs or TypeScript AST syntax.
3. Function semantics are owned by Function Spec and not duplicated.
4. Capability semantics are owned by Capability Spec and not duplicated.
5. Provider/infrastructure configuration does not leak into the Manifest.
6. Per-request values and secrets do not belong in definition artifacts.
7. Function identities are explicit and duplicate logical names fail.
8. Semantic determinism is defined separately from byte-level JSON canonicalization.
9. Unknown fields fail rather than acting as extension bags.
10. Manifest, Function, and Capability versions remain explicit and independently meaningful.
11. TypeScript, Java, Go, and Python can represent equivalent output.
12. The same Manifest can be paired with different WHERE configuration.
13. v1 is intentionally small enough for the next Runtime validation/loading vertical slice.

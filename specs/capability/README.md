# BeeBox Capability Specification

The BeeBox Capability Specification is the normative, language-neutral contract for the semantic infrastructure guarantees that maintained BeeBox functions require in order to execute correctly.

```text
Canonical Function Definition
(conforms to Function Spec)
        |
        | maintained function semantics require
        v
Function Capability Requirements
(conforms to Capability Spec)
        |
        v
Runtime Provider Resolver
        |
        v
Provider Adapter
        |
        v
Customer Infrastructure
```

A **capability** says what semantic behavior a function may rely on. A **provider** says how and where that behavior is fulfilled.

Capability Spec does not define provider APIs, connection details, runtime resolution code, or database abstractions.

## Core invariant

BeeBox functions depend on semantic capabilities, not directly on PostgreSQL, Redis, MongoDB, Resend, AWS, GCP, or any other provider.

For example, a maintained function may require:

```text
beebox.store.identity
beebox.store.credential
beebox.store.verification
beebox.email.sender
beebox.transaction
```

A future Runtime provider resolver may satisfy those requirements using configured providers, but provider selection and mapping are outside this specification.

**SOURCE CODE / CANONICAL SEMANTICS = WHAT. YAML / ENV = WHERE.**

Capability identities and required semantics are canonical WHAT. Provider configuration, credentials, hosts, ports, DSNs, and deployment settings remain WHERE.

## Capability Spec v1 documents

Capability Spec v1 uses JSON Schema Draft 2020-12 and:

```text
specVersion: beebox.capability/v1
$id: urn:beebox:spec:capability:v1
```

The schema supports two intentionally small canonical document forms.

### Capability Definition

A Capability Definition identifies one normative semantic guarantee contract:

```json
{
  "specVersion": "beebox.capability/v1",
  "id": "beebox.store.identity"
}
```

The JSON document does not repeat semantic guarantees as arbitrary prose or an untyped map. The normative guarantee associated with each v1 identity is defined by this specification.

### Function Capability Requirements

A Function Capability Requirements document identifies the mandatory capability set for a maintained function kind:

```json
{
  "specVersion": "beebox.capability/v1",
  "functionKind": "beebox.auth.signup",
  "requires": [
    "beebox.store.identity",
    "beebox.store.credential",
    "beebox.store.verification",
    "beebox.email.sender",
    "beebox.transaction"
  ]
}
```

`requires` is a semantic set. Every capability appears at most once, and array order has no behavioral meaning.

v1 models only **required** capabilities. There is no optional-capability mechanism in v1 because no current vertical slice needs one. A required capability cannot be silently omitted to degrade behavior.

## Relationship to Function Spec

Function Spec and Capability Spec are separate normative contracts.

Function Spec v1 defines the canonical function definition: function kind, fields, validation, defaults, generation, security, verification, and related business semantics.

Capability Spec v1 defines the semantic infrastructure guarantees required by maintained function semantics.

Function Spec v1 does **not** gain a `requires` field in this PR. This preserves the already-merged `beebox.function/v1` document shape. Instead, the Function-to-Capability planning boundary has its own canonical Function Capability Requirements document keyed by explicit `functionKind`.

A future Canonical BeeBox Manifest / IR may compose the canonical Function Definition and its Capability Requirements. This PR does not design Manifest / IR v1.

SDKs do not get to remove mandatory requirements. Semantically equivalent TypeScript, Java, Go, and Python declarations of the same maintained function semantics must lead to the same capability requirement set.

## Capability identity

Capability identities are provider-neutral, language-neutral, stable identifiers. v1 uses the `beebox.` namespace and intentionally defines a closed MVP vocabulary.

They are not:

- Go interface names;
- Java interface names;
- TypeScript types;
- Python protocols;
- provider names;
- database method names.

Breaking the semantic meaning of an existing capability identity requires an explicit Capability Spec version change. v1 does not reinterpret an existing identity silently.

## Initial v1 capability vocabulary

v1 intentionally includes only capabilities needed to prove the first auth/signup and basic CRUD vertical slices.

```text
beebox.store.identity
beebox.store.credential
beebox.store.verification
beebox.store.entity
beebox.email.sender
beebox.transaction
```

SessionStore, CacheStore, RateLimitStore, BlobStore, and PubSub are not part of v1 because the current Function Spec vertical slices do not require those semantics yet.

### `beebox.store.identity`

Semantic role: identity persistence with identity-specific correctness guarantees.

A provider claiming this capability must guarantee at least:

- durable persistence of BeeBox identity records and their canonical identifiers;
- atomic enforcement of identity fields declared `unique` by the function semantics;
- duplicate/conflicting identity creation or mutation fails explicitly rather than overwriting another identity;
- reads and mutations preserve the logical identity represented by the canonical fields.

This capability does not prescribe SQL tables, indexes, document collections, key formats, or query APIs.

### `beebox.store.credential`

Semantic role: persistence of credential material bound to an identity.

A provider claiming this capability must guarantee at least:

- durable association of runtime-produced credential material with the correct identity;
- credential state is treated as security-sensitive state rather than ordinary profile/entity data;
- the provider does not require BeeBox to persist a plaintext password in order to satisfy the capability;
- credential replacement or removal is applied to the intended identity without silently affecting another identity.

Password validation and Argon2id hashing remain Runtime/function semantics defined by Function Spec and maintained function behavior. The SDK does not hash passwords.

### `beebox.store.verification`

Semantic role: expiring one-time verification state.

A provider claiming this capability must guarantee at least:

- verification challenge state can expire according to the positive whole-second TTL required by function semantics;
- attempt accounting can enforce the declared maximum attempts;
- a successful one-time verification is consumed atomically so the same successful challenge cannot be replayed;
- expired, exhausted, or already-consumed verification state fails explicitly.

This capability does not prescribe Redis, key formats, verification tables, OTP plaintext storage, resend policy, or email-provider behavior.

### `beebox.store.entity`

Semantic role: persistence for declared BeeBox CRUD entities without pretending every database exposes one universal API.

A provider claiming this capability must guarantee at least:

- durable create/read/update/delete semantics for a declared BeeBox entity;
- one logical entity mutation does not leave a partially applied record state;
- fields declared `unique` are enforced as semantic uniqueness requirements;
- conflicts and unsupported semantics fail explicitly rather than being silently ignored.

The capability does not define `Database.Query`, `Insert`, `Update`, `Delete`, a generic query language, SQL types, document operators, or provider-specific indexes.

### `beebox.email.sender`

Semantic role: submit an email message for delivery.

A provider claiming this capability must guarantee at least:

- it can accept the recipient and message produced by maintained BeeBox function behavior;
- success means the configured provider accepted the send request for delivery;
- provider rejection or submission failure is surfaced explicitly.

Capability v1 does **not** promise inbox delivery, exactly-once delivery, a specific email vendor, templates, retry policy, or provider credentials.

### `beebox.transaction`

Semantic role: an atomic storage transaction scope for maintained function operations that explicitly participate in that scope.

A provider arrangement satisfying this capability must guarantee at least:

- all enrolled storage operations commit together or roll back together;
- failure or cancellation before commit does not produce a partial commit among enrolled participants;
- if selected stores cannot participate in the required atomic boundary, the capability is not satisfied.

This does not mean every function operation is transactional. External side effects such as email submission are not implicitly part of a storage transaction. Which storage operations a maintained function enrolls belongs to maintained function execution semantics, not to a generic database API in this spec.

## `auth.signup` reference requirements

The canonical reference is checked in at `v1/examples/auth-signup-requirements.json`.

```json
{
  "specVersion": "beebox.capability/v1",
  "functionKind": "beebox.auth.signup",
  "requires": [
    "beebox.store.identity",
    "beebox.store.credential",
    "beebox.store.verification",
    "beebox.email.sender",
    "beebox.transaction"
  ]
}
```

These requirements are intentional:

- **Identity Store** is required because signup creates identity state and Function Spec requires semantic uniqueness for fields such as email/phone when declared unique.
- **Credential Store** is required because the password semantic produces security-sensitive derived credential material that must be bound to the identity.
- **Verification Store** is required because `email_otp` has TTL, max-attempt, one-time state semantics.
- **Email Sender** is required because `email_otp` must submit the verification message through an email delivery capability.
- **Transaction** is required so the maintained signup persistence phase can preserve atomic identity/credential consistency. The exact enrolled storage operations are maintained function semantics; email delivery is not part of the storage transaction.

Capabilities deliberately not required by signup v1:

- **RateLimitStore**: important for future abuse protection, but Function Spec v1 does not yet define rate-limit semantics. Adding it here would invent a requirement not present in the current contract.
- **SessionStore**: signup v1 does not define session creation.
- **CacheStore**: caching is not a correctness requirement for signup.
- **EntityStore**: identity semantics use the narrower identity capability instead of routing auth through a universal CRUD store.

## CRUD reference requirements

The canonical reference is checked in at `v1/examples/crud-entity-requirements.json`.

```json
{
  "specVersion": "beebox.capability/v1",
  "functionKind": "beebox.crud.entity",
  "requires": [
    "beebox.store.entity"
  ]
}
```

Basic CRUD requires only `beebox.store.entity` in v1. The Entity Store capability carries the semantic guarantees needed for one entity operation, including uniqueness and non-partial record mutation. A separate Transaction capability is not added merely because a relational provider might internally use transactions.

This proves the capability model generalizes beyond auth without becoming a fake universal database interface.

## Capability parameters and constraints

v1 has no arbitrary capability parameter or constraint bag.

There is no shape such as:

```json
{
  "requirements": {
    "anything": "anything"
  }
}
```

The initial capability identities already define the semantic guarantees required by the first vertical slices. If a future function requires a meaningfully different guarantee that v1 cannot express, BeeBox should introduce a deliberate typed contract/version rather than silently attaching provider-specific options.

## Provider resolution behavior

Actual resolution code is outside this PR, but the correctness invariant is normative:

- if a function requires a capability that configured providers cannot guarantee, Runtime planning/startup must fail early and explicitly;
- Runtime must not silently weaken function semantics because a provider lacks a guarantee;
- if multiple configured providers can satisfy the same requirement and selection is not unambiguous, Runtime must fail and require explicit resolution rather than guessing;
- provider priority, selection syntax, YAML shape, adapter lifecycle, and resolver implementation are not defined here.

A provider may implement several semantic capabilities, and several capabilities may ultimately be backed by the same infrastructure. Capability identity does not imply one process, one database, one table, or one adapter instance.

## Language neutrality and determinism

Canonical Capability Spec documents contain no Go interfaces, Java classes, TypeScript unions, Python runtime types, or provider SDK concepts.

The same maintained function semantics must produce the same required capability set across TypeScript, Java, Go, and Python SDKs.

`requires` order has no semantic meaning. The set membership does. SDK/source syntax must not add or remove required capabilities based on language-specific conventions.

## Versioning

Every v1 document declares:

```json
{
  "specVersion": "beebox.capability/v1"
}
```

The schema `$id` is:

```text
urn:beebox:spec:capability:v1
```

An incompatible structural change or a breaking change to the guarantee represented by an existing capability identity requires an explicit new Capability Spec version. Consumers must not silently reinterpret an existing v1 document.

The v1 vocabulary is intentionally small and closed. New capability identities, optional-capability semantics, or typed constraints should be introduced deliberately in a later explicit spec evolution rather than through untyped extension bags.

## Validation boundary

`v1/capability.schema.json` validates both v1 document forms and rejects unknown top-level fields.

The schema enforces, among other things:

- explicit `specVersion`;
- known v1 capability identities;
- explicit function kind syntax;
- at least one required capability in a requirement set;
- no duplicate required capability identities;
- no arbitrary top-level options or provider configuration.

`v1/contract_test.go` provides automated positive and negative contract validation using the repository's existing JSON Schema test dependency.

Provider support, actual function-kind-to-requirement resolution, and whether configured providers can jointly satisfy Transaction remain Runtime semantic/planning validation, not JSON Schema concerns.

## Out of scope

Capability Spec v1 does not define:

- Go provider interfaces;
- Java/TypeScript/Python provider APIs;
- provider registry implementation;
- resolver algorithms;
- provider priority;
- adapter lifecycle;
- PostgreSQL, Redis, MongoDB, Resend, AWS, or GCP mappings;
- connection strings, hosts, ports, secrets, or credentials;
- YAML provider-selection implementation;
- runtime startup or health checks;
- function execution code;
- migrations;
- session/cache/rate-limit/blob/pubsub capability contracts;
- generic query languages;
- arbitrary extension/options maps;
- plugin marketplaces, Wasm, Kafka, or Kubernetes;
- Canonical Manifest / IR schema.

## Design review

Before freezing v1:

1. No generic universal database abstraction is present.
2. Every included capability has normative semantic guarantees, not only a label.
3. No provider-specific configuration leaks into the contract.
4. No Go, TypeScript, Java, or Python implementation type is canonical.
5. Function Spec remains a separate contract and Function Definition v1 remains unchanged.
6. v1 has only required capabilities; no speculative optional/conditional system exists.
7. v1 has no arbitrary constraint or feature-negotiation map.
8. Unsupported capability semantics fail early and explicitly.
9. Ambiguous provider resolution must fail rather than guess.
10. The vocabulary is limited to signup + basic CRUD needs.
11. Auth and CRUD both fit without routing through a universal database API.
12. Versioning prevents silent reinterpretation of existing capability identities.

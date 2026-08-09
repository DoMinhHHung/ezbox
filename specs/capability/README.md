# BeeBox Capability Specification

The BeeBox Capability Specification is the normative, language-neutral contract for the semantic infrastructure guarantees that maintained BeeBox functions require in order to execute correctly.

```text
Canonical Function Definition
(conforms to its Function Spec version)
        |
        | maintained-function semantic planning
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

**Capability requirements derive from the complete semantics of a concrete Canonical Function Definition. Function kind participates in planning, but it is not sufficient by itself when fields, verification, security, or other typed function semantics affect infrastructure guarantees.**

A future Runtime provider resolver may satisfy the derived requirements using configured providers, but provider selection and mapping are outside this specification.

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

A Function Capability Requirements document is a derived planning artifact associated with one **concrete Canonical Function Definition**:

```json
{
  "specVersion": "beebox.capability/v1",
  "functionDefinition": {
    "specVersion": "beebox.function/v1",
    "kind": "beebox.auth.signup",
    "fields": [
      "... complete canonical fields ..."
    ],
    "verification": {
      "method": "email_otp",
      "field": "email",
      "ttlSeconds": 600,
      "maxAttempts": 5
    }
  },
  "requires": [
    "beebox.store.identity",
    "beebox.store.credential",
    "beebox.store.verification",
    "beebox.email.sender",
    "beebox.transaction"
  ]
}
```

The nested `functionDefinition` is the complete Canonical Function Definition that was used as planning input. It is not a partial selector and must not be reduced to only `kind` or only capability-relevant-looking fields.

The nested definition remains governed by the Function Spec selected by its own `functionDefinition.specVersion`. Capability Spec does not duplicate or reinterpret Function Spec fields. Before capability planning, the definition must independently validate under that Function Spec.

`requires` is a semantic set. Every capability appears at most once, and array order has no behavioral meaning.

v1 models only **required** capabilities. There is no optional-capability mechanism in v1 because no current vertical slice needs one. A required capability cannot be silently omitted to degrade behavior.

## Relationship to Function Spec

Function Spec and Capability Spec are independently versioned normative contracts.

Function Spec defines the concrete canonical function semantics: function kind, fields, validation, defaults, generation, security, verification, and future typed function semantics.

Capability Spec defines the semantic infrastructure guarantees derived from those maintained function semantics.

Function Spec v1 does **not** gain a `requires` field in this PR. This preserves the already-merged `beebox.function/v1` document shape. Instead, maintained-function planning consumes the concrete Function Definition and produces a separate Capability Requirements artifact that carries that complete definition as its semantic association.

This avoids hidden lockstep versioning. For example:

```text
Capability Spec: beebox.capability/v1
Function Spec:   beebox.function/v1
```

are two explicit values. `beebox.capability/v1` does not mean or imply `beebox.function/v1`. A future definition declaring `beebox.function/v2` remains distinguishable even if its `kind` string is unchanged. A maintained planner must explicitly support the Function Spec version it interprets; unsupported combinations fail early rather than being silently reinterpreted.

A future Canonical BeeBox Manifest / IR may compose or reference the Function Definition and its Capability Requirements without duplicating data. This PR does not design Manifest / IR v1.

SDKs do not choose or remove mandatory requirements. Semantically equivalent TypeScript, Java, Go, and Python declarations must normalize to equivalent Canonical Function Definitions and therefore produce equivalent capability requirement sets.

## Why function kind is not the sole key

Function kind identifies the maintained behavior family, but Function Spec v1 intentionally permits canonical semantics that vary within that kind.

In particular, `verification` is optional in `beebox.function/v1`. Therefore these two definitions can share:

```text
kind = beebox.auth.signup
```

while requiring different infrastructure semantics.

For the checked-in signup definition that includes:

```json
{
  "verification": {
    "method": "email_otp",
    "field": "email",
    "ttlSeconds": 600,
    "maxAttempts": 5
  }
}
```

maintained-function planning requires `beebox.store.verification` and `beebox.email.sender`.

For a concrete signup definition with the same Function Spec version, same kind, and same fields but **without** `verification`, those two capabilities are not required merely because the kind is `beebox.auth.signup`.

The same rule applies generally: capability planning may depend on concrete field semantics, verification, security semantics, or future typed Function Spec options. BeeBox does not infer capabilities from arbitrary field names, and Capability Spec does not add a generic condition language.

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

SessionStore, CacheStore, RateLimitStore, BlobStore, and PubSub are not part of v1 because current vertical slices do not require those contracts yet.

### `beebox.store.identity`

Semantic role: identity persistence with identity-specific correctness guarantees.

A provider claiming this capability must guarantee at least:

- durable persistence of BeeBox identity records and their canonical identifiers;
- atomic enforcement of identity fields declared `unique` by the concrete function semantics;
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

The verified signup reference is checked in at `v1/examples/auth-signup-requirements.json`.

Its nested `functionDefinition` is the same concrete `beebox.function/v1` definition checked in by Function Spec at `../function/v1/examples/auth-signup.json`, including `verification.method = email_otp`.

For that concrete definition, the derived requirement set is:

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

These requirements are intentional for this concrete definition:

- **Identity Store** is required because maintained signup semantics create identity state and declared unique identity fields require semantic uniqueness.
- **Credential Store** is required because this definition contains a password semantic whose derived credential material must be bound to the identity.
- **Verification Store** is required because this definition contains `email_otp` with TTL, max-attempt, and one-time state semantics.
- **Email Sender** is required because this definition contains email OTP verification and maintained behavior must submit the verification message.
- **Transaction** is required for the maintained signup persistence phase that enrolls identity and credential storage operations atomically. Email submission is not part of the storage transaction.

The contrasting reference `v1/examples/auth-signup-without-verification-requirements.json` uses the same Function Spec version, same `beebox.auth.signup` kind, and the same fields, but omits `verification`. Its requirement set is:

```json
{
  "requires": [
    "beebox.store.identity",
    "beebox.store.credential",
    "beebox.transaction"
  ]
}
```

It does **not** require `beebox.store.verification` or `beebox.email.sender` solely because its kind is `beebox.auth.signup`.

Capabilities deliberately not introduced for these signup references:

- **RateLimitStore**: abuse protection matters, but Function Spec v1 does not define rate-limit semantics.
- **SessionStore**: signup v1 does not define session creation.
- **CacheStore**: caching is not a correctness requirement for signup.
- **EntityStore**: identity semantics use the narrower identity capability instead of routing auth through a universal CRUD store.

## CRUD reference requirements

The canonical planning reference is checked in at `v1/examples/crud-entity-requirements.json`.

It contains a concrete `beebox.function/v1` Function Definition with kind `beebox.crud.entity` and derives:

```json
{
  "requires": [
    "beebox.store.entity"
  ]
}
```

The Entity Store capability carries the semantic guarantees needed for the basic declared-entity path, including uniqueness and non-partial logical mutation. A separate Transaction capability is not added merely because a relational provider might internally use transactions.

This example demonstrates that the capability model generalizes beyond auth without becoming a fake universal database interface. It does not define a CRUD runtime API or query language.

## Required capabilities only

v1 has no optional-capability model.

If a concrete Function Definition's maintained semantics require a capability, that capability appears in `requires`. If those semantics do not require it, the capability is absent. This is not an optional/fallback mechanism; it is deterministic planning from the concrete function semantics.

A future use case that genuinely needs optional semantics should receive a deliberate typed spec evolution rather than an ad hoc optional flag.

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

- if a concrete Function Definition derives a capability that configured providers cannot guarantee, Runtime planning/startup must fail early and explicitly;
- Runtime must not silently weaken function semantics because a provider lacks a guarantee;
- if multiple configured providers can satisfy the same requirement and selection is not unambiguous, Runtime must fail and require explicit resolution rather than guessing;
- provider priority, selection syntax, YAML shape, adapter lifecycle, and resolver implementation are not defined here.

A provider may implement several semantic capabilities, and several capabilities may ultimately be backed by the same infrastructure. Capability identity does not imply one process, one database, one table, or one adapter instance.

## Language neutrality and determinism

Canonical Capability Spec documents contain no Go interfaces, Java classes, TypeScript unions, Python runtime types, or provider SDK concepts.

The planning invariant is:

```text
semantically equivalent Canonical Function Definition
+ same supported Function Spec semantics
= equivalent required capability set
```

The same semantics expressed from TypeScript, Java, Go, or Python must therefore lead to equivalent requirements.

`requires` order has no semantic meaning. The set membership does. Function Definition object-property order, field order, and enum-value order likewise do not become capability-planning semantics merely because the complete definition is associated with the requirement artifact.

## Versioning

Every Capability Spec v1 document declares:

```json
{
  "specVersion": "beebox.capability/v1"
}
```

The schema `$id` is:

```text
urn:beebox:spec:capability:v1
```

Every Function Capability Requirements document also carries the complete nested Function Definition, including that definition's own Function Spec version, for example:

```json
{
  "functionDefinition": {
    "specVersion": "beebox.function/v1",
    "kind": "beebox.auth.signup"
  }
}
```

The Capability Spec version and Function Spec version evolve independently. An incompatible Capability Spec structural/semantic change requires a new Capability Spec version. An incompatible Function Spec semantic change requires a new Function Spec version. Neither version silently reinterprets the other.

Capability identities do not receive unnecessary per-capability version suffixes. A breaking change to the meaning of an existing capability identity still requires explicit Capability Spec evolution rather than silent reinterpretation.

## Validation boundary

`v1/capability.schema.json` validates both Capability Spec v1 document forms and rejects unknown top-level fields.

The Capability schema enforces, among other things:

- explicit Capability Spec version;
- known v1 capability identities;
- presence of a concrete `functionDefinition` association for requirement documents;
- an explicit Function Spec version and function kind inside that associated definition;
- at least one required capability;
- no duplicate required capability identities;
- no arbitrary top-level options or provider configuration.

Capability Spec intentionally does **not** duplicate the entire Function Spec schema inside `functionDefinition`. The complete nested definition must be independently validated by the Function Spec selected through its own `specVersion`. The contract tests validate all current nested `beebox.function/v1` examples against the actual Function Spec v1 schema.

The tests also prove the semantic distinction that matters for this v1 fix: two signup definitions with the same Function Spec version and same function kind have different requirement sets when one includes email OTP verification and the other does not.

Provider support, actual maintained-function planning code, and whether configured providers can jointly satisfy Transaction remain Runtime semantic/planning concerns, not JSON Schema concerns.

## Out of scope

Capability Spec v1 does not define:

- Go provider interfaces;
- Java/TypeScript/Python provider APIs;
- provider registry implementation;
- resolver algorithms;
- a generic capability condition/expression language;
- provider priority or feature negotiation;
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
5. Capability requirements derive from a concrete Canonical Function Definition, not only its `kind`.
6. The requirement artifact carries the Function Definition's own Function Spec version; Capability Spec does not imply it.
7. Function Spec v1 remains structurally unchanged and optional verification remains optional.
8. v1 has only required capabilities; no speculative optional/conditional framework exists.
9. v1 has no arbitrary constraint, expression, or feature-negotiation map.
10. Unsupported capability semantics fail early and explicitly.
11. Ambiguous provider resolution must fail rather than guess.
12. The vocabulary remains limited to signup + basic CRUD needs.
13. Auth and CRUD both fit without routing through a universal database API.
14. Capability and Function Spec versioning prevent silent reinterpretation.

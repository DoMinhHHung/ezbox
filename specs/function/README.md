# BeeBox Function Specification

The BeeBox Function Specification is the normative, language-neutral contract that defines what one BeeBox function declaration means.

```text
Language-native DSL
        |
        v
Canonical Function Definition
(conforms to Function Spec v1)
        |
        v
Canonical BeeBox Manifest / IR
        |
        v
BeeBox Runtime
```

These are distinct layers:

- **Function Spec** defines valid structure, semantics, normalization, security, verification, and versioning rules.
- A **Canonical Function Definition** is a concrete document conforming to Function Spec v1.
- A future **Canonical BeeBox Manifest / IR** may compose one or more canonical Function Definitions plus manifest-level information.
- **BeeBox Runtime** ultimately consumes the Canonical Manifest / IR.

SDK syntax is not normative. Function Spec is normative. This PR does **not** define Manifest / IR v1 and does not invent manifest fields.

## Core invariant

**Function Spec describes WHAT the backend capability means. It does not describe WHERE PostgreSQL, Redis, email, or other infrastructure runs.**

Business fields, validation, defaults, generation, security behavior, and verification semantics originate from source code (`.ts`, `.java`, `.go`, `.py`, ...). YAML/ENV is reserved for runtime/provider configuration and must not define BeeBox fields or business schema.

## Versioning

A Canonical Function Definition v1 declares:

```json
{
  "specVersion": "beebox.function/v1"
}
```

`specVersion` selects the normative Function Spec semantics used to interpret the definition. Consumers must not silently reinterpret an existing `beebox.function/v1` definition under incompatible semantics. An incompatible structural or semantic change requires a new explicit Function Spec version.

The v1 schema uses JSON Schema Draft 2020-12 and keeps:

```text
urn:beebox:spec:function:v1
```

Unknown top-level properties are rejected.

### Pre-runtime corrective amendment to v1

Function Spec v1 was merged before BeeBox had a production Runtime manifest consumer or an implemented language SDK. Its initial schema accidentally encoded the first reference choices (`uuidv7` and `argon2id`) as the only legal choices rather than as members of a maintained developer-selectable vocabulary.

This corrective amendment intentionally keeps `beebox.function/v1` because:

- there is no released Runtime or SDK consumer whose claimed v1 support would be broken;
- all existing checked-in v1 definitions remain valid without reinterpretation;
- the correction expands finite accepted strategy vocabularies while preserving the existing field/security/generation shapes and invariants;
- introducing `beebox.function/v2` before any consumer exists would add versioning ceremony without protecting a real compatibility boundary.

This is a pre-freeze exception, not a general versioning policy. After a Runtime/SDK release claims support for a Function Spec version, BeeBox must not add new values under that version if older conforming consumers would reject or mis-execute them. Such evolution requires an explicit compatibility/version decision.

## Function identity

`kind` and `name` are separate:

- `kind` is the required semantic behavior identifier, for example `beebox.auth.signup`;
- `name` is optional logical identity for a function instance;
- `name` is not an implementation version;
- `kind` must not be inferred from fields, source variable names, or schema shape;
- an SDK must not use a local variable name as hidden canonical identity.

## Canonical fields

Every field serializes these members explicitly:

- `name`
- BeeBox semantic `type`
- caller-input `required`
- `generated`
- semantic `unique`
- `sensitive`

Optional typed members such as `default`, `enum`, `validation`, and `security` are emitted only when the corresponding semantics exist. They are omitted rather than serialized as `null`.

`required` means required **caller input**.

### Semantic field types

v1 stays intentionally small:

```text
id
email
phone
password
string
boolean
integer
enum
timestamp
```

Language-specific types such as `java.lang.String`, TypeScript `string`, Go `string`, Python runtime classes, `time.Duration`, or Java `Duration` are not canonical semantic types.

### Field type vs strategy choice vs BeeBox invariant

These are different layers of meaning:

- a **semantic field type** says what kind of data the field represents, such as `id` or `password`;
- a **developer-selectable strategy** chooses one supported maintained behavior for that semantic type, such as `uuidv4` generation or `bcrypt` hashing;
- a **BeeBox invariant** is mandatory behavior that does not become an optional DSL knob, such as passwords being sensitive or generated IDs not being caller-controlled.

BeeBox exposes finite typed strategy vocabularies. Developers choose one explicitly in source code; SDKs serialize that choice; Runtime executes exactly that canonical choice. Arbitrary algorithm strings and silent fallback are not part of the contract.

## Deterministic source-to-canonical normalization

Equivalent TypeScript, Java, Go, and Python declarations must produce semantically equivalent Canonical Function Definitions. SDKs must not invent language-specific defaults.

### Explicit booleans

`required`, `unique`, and `sensitive` are always serialized as JSON booleans. Omission is not an alternative spelling for `false`.

### ID generation strategies

A BeeBox-generated ID declaration must explicitly select one supported strategy. Function Spec v1 supports:

```text
uuidv7
uuidv4
ulid
```

For example:

```json
{
  "type": "id",
  "required": false,
  "generated": {
    "strategy": "uuidv7"
  },
  "unique": true,
  "sensitive": false
}
```

and:

```json
{
  "type": "id",
  "required": false,
  "generated": {
    "strategy": "uuidv4"
  },
  "unique": true,
  "sensitive": false
}
```

are distinct explicit semantics.

Strategy semantics:

- **`uuidv7`**: BeeBox Runtime/function behavior generates standards-based UUIDv7 identifiers. The time-ordered layout is useful for approximate temporal locality, but BeeBox does not promise strict creation-order monotonicity under concurrency, clock behavior, or same-time generation.
- **`uuidv4`**: BeeBox Runtime/function behavior generates random UUIDv4 identifiers. No chronological ordering semantic is implied.
- **`ulid`**: BeeBox Runtime/function behavior generates ULIDs using the canonical 26-character uppercase Crockford Base32 textual representation. The timestamp component supports lexicographic time locality, but BeeBox does not promise strict monotonic ordering among values generated for the same timestamp.

Normative rules for every BeeBox-generated ID strategy:

- generation is Runtime/function behavior, not SDK implementation;
- a generated field has semantic type `id`;
- generated caller input is forbidden, so `required` is `false`;
- a generated field cannot have a caller-provided `default`;
- a generated ID has `unique: true`; storage must enforce uniqueness so a collision fails instead of overwriting an existing identity;
- a generated ID normalizes to `sensitive: false`;
- unsupported strategies fail explicitly; Runtime must never substitute another strategy.

A non-generated field always serializes:

```json
{
  "generated": false
}
```

`generated: false` is a distinct caller-input semantic. It is not shorthand for a hidden BeeBox generation strategy. Database-generated IDs are also not modeled as equivalent to BeeBox-generated IDs in v1.

### Requiredness and defaults

Normalization is:

- explicit required caller input -> `required: true`;
- explicit optional caller input -> `required: false`;
- explicit default -> `required: false`;
- generated field -> `required: false`.

A declaration that leaves requiredness unresolved and has neither generation nor a default must not receive a language-specific hidden default. An SDK must require an explicit or otherwise normatively defined BeeBox semantic choice before serialization.

`default` means “use this value when caller input omits the field”. Therefore:

```json
{
  "required": true,
  "default": "active"
}
```

is invalid. BeeBox v1 defines neither “required wins” nor “default wins”.

If no default exists, `default` is omitted. The first enum value is never an implicit default.

A field value default and a behavior strategy are different concepts. Omitting a generation or hashing strategy must never select one by accident.

### Uniqueness

`unique: true` is a semantic storage guarantee, not provider DDL.

Normalization is:

- explicit unique declaration -> `unique: true`;
- otherwise a non-generated field -> `unique: false`;
- every BeeBox-generated ID strategy -> `unique: true`.

The Function Spec does not prescribe a PostgreSQL index, MongoDB index, Redis key scheme, or other provider mechanism.

### Sensitivity

v1 normalization is:

- `email` -> `sensitive: true`;
- `phone` -> `sensitive: true`;
- `password` -> `sensitive: true`;
- BeeBox-generated `id` -> `sensitive: false`;
- other semantic types -> `sensitive: false` unless source code explicitly marks the field sensitive.

Email and phone sensitivity is a v1 semantic invariant, not an example-only convention.

### Password hashing strategies

`password` is a security-sensitive semantic type, not a generic string.

A password field requires an explicit maintained hash strategy. Function Spec v1 supports:

```text
argon2id
bcrypt
scrypt
```

For example:

```json
{
  "type": "password",
  "generated": false,
  "unique": false,
  "sensitive": true,
  "security": {
    "hash": {
      "algorithm": "argon2id"
    }
  }
}
```

and:

```json
{
  "type": "password",
  "generated": false,
  "unique": false,
  "sensitive": true,
  "security": {
    "hash": {
      "algorithm": "bcrypt"
    }
  }
}
```

represent different explicit developer choices.

Strategy semantics:

- **`argon2id`**: maintained BeeBox Runtime behavior uses Argon2id password hashing;
- **`bcrypt`**: maintained BeeBox Runtime behavior uses bcrypt password hashing and must fail explicitly rather than silently truncate or otherwise weaken unsupported password input;
- **`scrypt`**: maintained BeeBox Runtime behavior uses scrypt password hashing.

The selected canonical value chooses the algorithm family. v1 deliberately does not expose arbitrary work-factor/tuning parameters. Those are maintained Runtime security-profile behavior and the stored hash representation must carry the information required for verification. BeeBox can introduce typed algorithm-specific parameters later only when a concrete portability/product requirement justifies them.

Regardless of selected hashing strategy:

- `password` is always sensitive;
- plaintext password must not be persisted;
- plaintext password must not be returned;
- plaintext password must not be logged;
- password defaults are forbidden;
- password is not generated by this field contract;
- password uniqueness is false;
- unsupported algorithms fail explicitly and must never fall back to another hash algorithm.

Password validation and hashing are separate semantics. Hashing belongs to Runtime/function behavior, not SDK implementation. Hash bytes are intentionally nondeterministic where algorithms use salts; semantic determinism concerns the selected algorithm and invariants, not byte-identical password hashes.

### Textual length validation

For textual fields, `validation.minLength` and `validation.maxLength` count Unicode code points in the caller-provided textual input. They do not count encoded bytes, UTF-16 code units, or locale-dependent grapheme clusters. For example, `"a"`, `"é"`, and `"😀"` each have BeeBox textual length 1, while `"a😀b"` has BeeBox textual length 3.

### Enum

An enum separates allowed values from its optional explicit default:

```json
{
  "type": "enum",
  "required": false,
  "default": "pending_verification",
  "enum": {
    "values": [
      "pending_verification",
      "active",
      "suspended"
    ]
  }
}
```

Rules:

- `enum.values` must not contain duplicate JSON values;
- enum ordering has no behavioral meaning;
- an enum default must be a member of `enum.values`;
- an explicit enum default forces `required: false`;
- there is no first-value implicit default.

Default membership remains semantic cross-reference validation rather than a complicated JSON Schema rule.

### Verification and duration normalization

Function Spec v1 currently supports one verification method, and that method is still explicit rather than a hidden default:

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

SDK syntax may differ:

```text
TypeScript: "10m"
Java:       Duration.ofMinutes(10)
Go:         10 * time.Minute
Python:     timedelta(minutes=10)
```

All normalize to:

```json
{
  "ttlSeconds": 600
}
```

`ttlSeconds` must be a positive whole number. SDKs must reject durations that cannot be represented exactly as positive whole seconds; they must not silently round.

Semantic validation must ensure `verification.field` references a declared field of semantic type `email` for `email_otp`.

`email_magic_link` and `sms_otp` are intentionally deferred from this corrective PR. Their method-specific payload semantics differ, and `sms_otp` would also require deliberate phone/sender capability planning. When BeeBox adds another verification method it should use a typed method-specific variant rather than a generic object full of irrelevant optional properties.

The Function Spec does not define Redis keys, verification tables, provider configuration, resend policy, credentials, or provider-specific persistence.

## Capability boundary

Function Spec v1 does not embed capability requirements in the Canonical Function Definition schema.

Capability planning consumes the **concrete Canonical Function Definition**, including its own `specVersion`, `kind`, fields, verification, security semantics, and other typed Function Spec semantics. `kind` participates in maintained-function planning, but it is not the sole semantic key when other parts of the concrete definition affect required infrastructure guarantees.

For example, `verification` is optional in `beebox.function/v1`. A concrete `beebox.auth.signup` definition containing `verification.method = email_otp` may derive Verification Store and Email Sender requirements; another valid definition with the same kind but no verification must not receive those requirements solely because its kind string matches.

ID generation and password hashing strategies in this v1 vocabulary are maintained Runtime/function behavior. They do not create provider capabilities such as `UUIDProvider`, `ULIDProvider`, `Argon2Provider`, or `BcryptProvider`.

Capability Spec v1 represents the derived requirement set together with the complete Canonical Function Definition that produced it. The nested definition remains governed by its own Function Spec version, so `beebox.capability/v1` does not implicitly mean `beebox.function/v1`.

This keeps the `beebox.function/v1` document shape compatible: existing Function Definitions do not gain a new `requires` field, verification remains optional, and Capability Spec does not redefine Function Spec semantics.

See `../capability/README.md` for the Capability Spec v1 contract. PostgreSQL/Redis mappings and provider selection remain outside both specs.

## Determinism across SDKs

Semantically equivalent TypeScript, Java, Go, and Python declarations must agree on:

- `specVersion`;
- explicit `kind`;
- semantic field types;
- explicit canonical booleans;
- requiredness;
- selected ID generation strategy when generated;
- uniqueness and sensitivity;
- defaults and enum semantics;
- validation/security semantics;
- selected password hash algorithm;
- normalized verification method, TTL, and max attempts.

JSON object property order, field order, and enum-value order have no behavioral meaning. This is semantic determinism, not a byte-for-byte JSON ordering requirement.

## Validation boundary

`v1/function.schema.json` is the machine-checkable schema for one Canonical Function Definition conforming to Function Spec v1. It is **not** the Canonical Manifest / IR schema.

The JSON Schema rejects structural/local invalid states including:

- missing `kind`;
- unknown semantic field types;
- duplicate enum values;
- unknown top-level fields;
- unsupported or omitted BeeBox-generated ID strategy;
- unknown generation strategy properties;
- password with `sensitive: false`;
- unsupported or omitted password hash algorithm;
- unknown password hash properties;
- generated field with `required: true`;
- generated ID with `unique: false`;
- generated ID with a caller-provided default;
- email/phone with `sensitive: false`;
- non-positive OTP TTL;
- `required: true` together with `default`.

Some cross-reference rules remain normative semantic validation requirements because forcing them into JSON Schema would make the schema disproportionately complex:

- field names unique within a function;
- enum default belongs to `enum.values`;
- `validation.minLength <= validation.maxLength`;
- `verification.field` references a declared email field for `email_otp`;
- fields/options are supported by the selected function `kind`.

`v1/contract_test.go` adds lightweight automated JSON Schema contract checks for canonical examples, supported strategy choices, and critical negative structural cases. It does not implement a second semantic validation framework.

## `auth.signup` mapping

Illustrative TypeScript developer syntax:

```ts
const signup = beebox.function(
  auth.signUp(),
  field.id("id").uuidv7(),
  field.email("email").required().unique(),
  field.phone("phoneNumber").optional().unique(),
  field.password("password").required().minLength(12).hash(hash.argon2id()),
  field.enum("status", [
    "pending_verification",
    "active",
    "suspended",
  ]).default("pending_verification"),
  verify.emailOtp({
    ttl: "10m",
    maxAttempts: 5,
  }),
)
```

The TypeScript is illustrative only. Its canonical meaning is checked in at `v1/examples/auth-signup.json`.

The same language-native DSL model can expose other supported explicit choices without changing canonical semantics, for example conceptually:

```text
TypeScript: field.id("id").uuidv4()
Go:         field.ID("id").ULID()
Java:       field.id("id").uuidV7()
Python:     field.id("id").uuidv4()

TypeScript: field.password("password").hash(hash.bcrypt())
Go:         field.Password("password").Hash(hash.Argon2ID())
```

These are illustrative API shapes only; SDK implementation is outside this spec PR.

The JSON file is a **Canonical Function Definition** conforming to Function Spec v1. It is not the complete BeeBox Manifest / IR.

Key normalized fields include:

```json
{
  "specVersion": "beebox.function/v1",
  "kind": "beebox.auth.signup",
  "fields": [
    {
      "name": "id",
      "type": "id",
      "required": false,
      "generated": {
        "strategy": "uuidv7"
      },
      "unique": true,
      "sensitive": false
    },
    {
      "name": "email",
      "type": "email",
      "required": true,
      "generated": false,
      "unique": true,
      "sensitive": true
    },
    {
      "name": "password",
      "type": "password",
      "required": true,
      "generated": false,
      "unique": false,
      "sensitive": true,
      "validation": {
        "minLength": 12
      },
      "security": {
        "hash": {
          "algorithm": "argon2id"
        }
      }
    }
  ],
  "verification": {
    "method": "email_otp",
    "field": "email",
    "ttlSeconds": 600,
    "maxAttempts": 5
  }
}
```

See `v1/examples/auth-signup.json` for the complete canonical definition including `phoneNumber` and the explicit `status` enum default.

## In scope vs out of scope

Function Spec v1 contains **WHAT**: kind, optional logical identity, fields, semantic types, validation, requiredness, explicit generation strategy, uniqueness, defaults, sensitivity/security behavior, explicit password hashing strategy, and verification semantics.

It does not contain **WHERE** or implementation details: PostgreSQL DDL, Redis keys, DSNs, table names, SQL types, indexes, email API keys, secrets, runtime ports/timeouts, provider locations, credentials, SDK-specific runtime types, Go structs as the normative model, Runtime execution code, signup implementation, migrations, arbitrary untyped `options`, or a Manifest / IR schema.

## Design review

Before freezing v1:

1. Function Spec, Canonical Function Definition, Canonical Manifest / IR, and Runtime are distinct.
2. Nothing canonical is TypeScript-, Java-, Go-, or Python-specific.
3. Nothing canonical is PostgreSQL-, Redis-, MongoDB-, or provider-specific.
4. Semantic field type, developer-selectable strategy, and BeeBox-enforced invariant are distinct concepts.
5. Password, email, phone, and sensitivity invariants remain mandatory regardless of strategy choice.
6. `specVersion` prevents silent reinterpretation after a real compatibility boundary exists.
7. `required: true` plus `default` is invalid.
8. Generated-ID and password-hash strategies are explicit finite choices; no hidden default or arbitrary-string fallback exists.
9. Runtime behavior strategies are not confused with infrastructure provider capabilities.
10. Every implicit value used by the checked-in signup DSL example has a normative normalization rule.
11. v1 remains intentionally small: three ID generation choices, three password hash choices, and one currently supported verification method.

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

## Deterministic source-to-canonical normalization

Equivalent TypeScript, Java, Go, and Python declarations must produce semantically equivalent Canonical Function Definitions. SDKs must not invent language-specific defaults.

### Explicit booleans

`required`, `unique`, and `sensitive` are always serialized as JSON booleans. Omission is not an alternative spelling for `false`.

### Generation

A UUIDv7 generation declaration normalizes to:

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

Normative rules:

- UUIDv7 generation is Runtime/function behavior, not SDK implementation;
- a generated field has semantic type `id`;
- generated caller input is forbidden, so `required` is `false`;
- a generated field cannot have a caller-provided `default`;
- a UUIDv7-generated ID has `unique: true`; storage must enforce uniqueness so a collision fails instead of overwriting an existing identity;
- a UUIDv7-generated ID normalizes to `sensitive: false`.

A non-generated field always serializes:

```json
{
  "generated": false
}
```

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

### Uniqueness

`unique: true` is a semantic storage guarantee, not provider DDL.

Normalization is:

- explicit unique declaration -> `unique: true`;
- otherwise a non-generated field -> `unique: false`;
- UUIDv7-generated ID -> `unique: true`.

The Function Spec does not prescribe a PostgreSQL index, MongoDB index, Redis key scheme, or other provider mechanism.

### Sensitivity

v1 normalization is:

- `email` -> `sensitive: true`;
- `phone` -> `sensitive: true`;
- `password` -> `sensitive: true`;
- UUIDv7-generated `id` -> `sensitive: false`;
- other semantic types -> `sensitive: false` unless source code explicitly marks the field sensitive.

Email and phone sensitivity is a v1 semantic invariant, not an example-only convention.

### Password

`password` is a security-sensitive semantic type, not a generic string.

A password field requires:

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

Its `required` value still reflects caller-input semantics for the specific function.

Plaintext password:

- must not be persisted;
- must not be returned;
- must not be logged.

Password defaults are forbidden. Validation and hashing are separate semantics. Hashing belongs to Runtime/function behavior, not SDK implementation. `argon2id` is the only v1 hash algorithm. Hash tuning parameters are intentionally outside v1 until there is a concrete portability requirement.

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

v1 email OTP verification is:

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

Semantic validation must ensure `verification.field` references a declared field of semantic type `email`.

The Function Spec does not define Redis keys, verification tables, provider configuration, resend policy, credentials, or provider-specific persistence.

## Capability boundary

Function Spec v1 does not embed capability requirements in the Canonical Function Definition schema.

Capability planning consumes the **concrete Canonical Function Definition**, including its own `specVersion`, `kind`, fields, verification, security semantics, and other typed Function Spec semantics. `kind` participates in maintained-function planning, but it is not the sole semantic key when other parts of the concrete definition affect required infrastructure guarantees.

For example, `verification` is optional in `beebox.function/v1`. A concrete `beebox.auth.signup` definition containing `verification.method = email_otp` may derive Verification Store and Email Sender requirements; another valid definition with the same kind but no verification must not receive those requirements solely because its kind string matches.

Capability Spec v1 represents the derived requirement set together with the complete Canonical Function Definition that produced it. The nested definition remains governed by its own Function Spec version, so `beebox.capability/v1` does not implicitly mean `beebox.function/v1`.

This keeps the `beebox.function/v1` schema backward-compatible: existing Function Definitions do not gain a new `requires` field, verification remains optional, and Capability Spec does not redefine Function Spec semantics. A future Canonical Manifest / IR may compose or reference the Function Definition and its derived Capability Requirements.

See `../capability/README.md` for the Capability Spec v1 contract. PostgreSQL/Redis mappings and provider selection remain outside both specs.

## Determinism across SDKs

Semantically equivalent TypeScript, Java, Go, and Python declarations must agree on:

- `specVersion`;
- explicit `kind`;
- semantic field types;
- explicit canonical booleans;
- requiredness;
- generation;
- uniqueness and sensitivity;
- defaults and enum semantics;
- validation/security semantics;
- normalized verification TTL and max attempts.

JSON object property order, field order, and enum-value order have no behavioral meaning. This is semantic determinism, not a byte-for-byte JSON ordering requirement.

## Validation boundary

`v1/function.schema.json` is the machine-checkable schema for one Canonical Function Definition conforming to Function Spec v1. It is **not** the Canonical Manifest / IR schema.

The JSON Schema rejects structural/local invalid states including:

- missing `kind`;
- unknown semantic field types;
- duplicate enum values;
- unknown top-level fields;
- password with `sensitive: false`;
- unsupported password hash algorithm;
- generated field with `required: true`;
- generated UUIDv7 ID with `unique: false`;
- email/phone with `sensitive: false`;
- non-positive OTP TTL;
- `required: true` together with `default`.

Some cross-reference rules remain normative semantic validation requirements because forcing them into JSON Schema would make the schema disproportionately complex:

- field names unique within a function;
- enum default belongs to `enum.values`;
- `validation.minLength <= validation.maxLength`;
- `verification.field` references a declared email field;
- fields/options are supported by the selected function `kind`.

`v1/contract_test.go` adds lightweight automated JSON Schema contract checks for the canonical positive example and critical negative structural cases. It does not implement a second semantic validation framework.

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

That JSON file is a **Canonical Function Definition** conforming to Function Spec v1. It is not the complete BeeBox Manifest / IR.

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

Function Spec v1 contains **WHAT**: kind, optional logical identity, fields, semantic types, validation, requiredness, generation, uniqueness, defaults, sensitivity/security behavior, password hashing semantics, and verification semantics.

It does not contain **WHERE** or implementation details: PostgreSQL DDL, Redis keys, DSNs, table names, SQL types, indexes, email API keys, secrets, runtime ports/timeouts, provider locations, credentials, SDK-specific runtime types, Go structs as the normative model, Runtime execution code, signup implementation, migrations, arbitrary untyped `options`, or a Manifest / IR schema.

## Design review

Before freezing v1:

1. Function Spec, Canonical Function Definition, Canonical Manifest / IR, and Runtime are distinct.
2. Nothing canonical is TypeScript-, Java-, Go-, or Python-specific.
3. Nothing canonical is PostgreSQL-, Redis-, MongoDB-, or provider-specific.
4. Password, email, phone, and sensitivity semantics are explicit.
5. `specVersion` prevents silent reinterpretation.
6. `required: true` plus `default` is invalid.
7. Every implicit value used by the checked-in signup DSL example has a normative normalization rule.
8. v1 remains intentionally small: one compact type vocabulary, UUIDv7, Argon2id, and email OTP.

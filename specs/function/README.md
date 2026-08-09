# BeeBox Function Specification

The BeeBox Function Specification is the canonical, language-neutral contract for what a `beebox.function(...)` declaration means.

```text
TypeScript DSL ─┐
Java DSL ───────┤
Go DSL ─────────┼──> Canonical BeeBox Function Spec ──> BeeBox Runtime
Python DSL ─────┘
```

SDK syntax is not normative. The Function Spec is.

## Core invariant

**Function Spec describes WHAT the backend capability means. It does not describe WHERE PostgreSQL, Redis, email, or other infrastructure runs.**

Business fields, validation, defaults, generation, security behavior, and verification semantics originate from source code (`.ts`, `.java`, `.go`, `.py`, ...). YAML/ENV is reserved for runtime/provider configuration and must not define BeeBox fields or business schema.

## Versioning

v1 uses:

```json
{
  "specVersion": "beebox.function/v1"
}
```

`specVersion` is part of the semantic contract. Consumers must not silently reinterpret a document under different semantics. An incompatible structural or semantic change requires a new explicit Function Spec version.

The v1 schema uses JSON Schema Draft 2020-12 and `$id`:

```text
urn:beebox:spec:function:v1
```

Unknown top-level properties are rejected in v1 rather than ignored.

## Function identity

`kind` and `name` are separate concepts:

- `kind` is required semantic behavior, for example `beebox.auth.signup`.
- `name` is optional logical identity for a function instance when needed.
- `name` is not an implementation version.
- `kind` must never be inferred from field names.
- an SDK must not use a local source variable name as hidden canonical identity.

Implementation package versions and provider adapters are separate concerns.

## Canonical fields

Every field explicitly declares:

- `name`
- BeeBox semantic `type`
- caller-input `required`
- `generated`
- semantic `unique`
- `sensitive`

Optional typed structures cover `default`, `enum`, `validation`, and `security`.

`required` means required **caller input**. A non-required field may still receive an explicit default or generated value after execution.

### Semantic field types

v1 intentionally stays small:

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

Language-specific types such as `java.lang.String`, TypeScript `string`, or Go `string` are not canonical semantic types.

## Generated IDs

v1 supports UUIDv7:

```json
{
  "generated": {
    "strategy": "uuidv7"
  }
}
```

A generated field is runtime-produced, is not user-controlled input, must use semantic type `id`, and must have `required: false`.

Non-generated fields use:

```json
{
  "generated": false
}
```

## Requiredness, uniqueness, and defaults

Requiredness is explicit: there is no implicit required/optional default.

`unique: true` means the selected storage capability must guarantee semantic uniqueness. It does **not** prescribe SQL indexes or any PostgreSQL-specific DDL.

Defaults are explicit. BeeBox v1 never treats the first enum value as an automatic default.

```json
{
  "default": "pending_verification"
}
```

## Enum semantics

An enum separates allowed values from its optional explicit default:

```json
{
  "type": "enum",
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

Enum values must be unique. Their order has no behavioral meaning. Semantic validation must ensure an enum default is one of the allowed values.

## Password semantics

`password` is a security-sensitive semantic type, not a generic string.

For v1:

- `sensitive` must be `true`;
- `generated` must be `false`;
- `unique` must be `false`;
- password defaults are forbidden;
- validation and hashing are distinct semantics;
- the supported hash algorithm is `argon2id`.

```json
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
```

A plaintext password represented by this field **must not be persisted, returned, or logged**. Enforcement code is outside this specification-only PR, but every consumer of Function Spec v1 must preserve that semantic contract.

Hash cost parameters are intentionally not standardized in v1 because there is not yet a concrete portability requirement for them.

## Verification semantics

v1 supports email OTP verification:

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

The canonical TTL is a positive whole number of seconds. SDKs may expose idiomatic duration syntax such as `"10m"` or `Duration.ofMinutes(10)`, but must normalize it to `ttlSeconds: 600`.

Semantic validation must ensure `verification.field` references a declared field with semantic type `email`.

The Function Spec does not define Redis keys, verification tables, email-provider configuration, or provider-specific persistence.

## Capability boundary

Function Spec v1 deliberately does **not** define Capability Spec v1.

A maintained function kind such as `beebox.auth.signup` may later require semantic capabilities such as `IdentityStore`, `CredentialStore`, `VerificationStore`, `EmailSender`, and `Transaction`.

Those requirements belong at the Function-to-Capability planning boundary. They do not belong in PostgreSQL/Redis mappings or an untyped `options` bag.

v1 intentionally does not add a provisional capability-reference field because that would freeze naming/versioning before Capability Spec v1 exists.

## Determinism across SDKs

Semantically equivalent TypeScript, Java, Go, and Python declarations must produce semantically equivalent Function Spec documents.

They must agree on:

- `specVersion`;
- explicit `kind`;
- semantic field types;
- requiredness;
- generation strategy;
- uniqueness and sensitivity;
- explicit defaults;
- validation/security semantics;
- normalized verification TTL and max attempts.

JSON object property order has no semantic meaning. Field order and enum-value order also have no behavioral meaning, though SDKs may preserve source order for readability.

## Validation boundary

`v1/function.schema.json` validates the language-neutral structure without becoming a runtime implementation.

The schema rejects, among other things:

- missing `kind`;
- unknown semantic field types;
- duplicate enum values;
- unsupported password hash algorithms;
- invalid/non-positive verification TTL;
- unknown top-level fields;
- password fields that are not sensitive;
- generated fields that are required caller input.

A few cross-reference rules remain normative semantic-validation requirements because encoding them in JSON Schema would add disproportionate complexity:

- field names must be unique within a function;
- enum default must be present in `enum.values`;
- `validation.minLength <= validation.maxLength` when both exist;
- `verification.field` must reference a declared `email` field;
- options/fields must be supported by the selected function `kind`.

This PR does not add a custom validation framework solely for these checks.

## `auth.signup` mapping

Illustrative developer syntax:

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

The syntax above is illustrative only. Its canonical v1 meaning is checked in at `v1/examples/auth-signup.json`:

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
      "name": "phoneNumber",
      "type": "phone",
      "required": false,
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
    },
    {
      "name": "status",
      "type": "enum",
      "required": false,
      "generated": false,
      "unique": false,
      "sensitive": false,
      "default": "pending_verification",
      "enum": {
        "values": [
          "pending_verification",
          "active",
          "suspended"
        ]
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

## In scope vs out of scope

Function Spec v1 contains WHAT: kind, optional logical identity, fields, semantic types, validation, requiredness, generation, uniqueness, defaults, sensitivity/security behavior, and verification.

It does not contain WHERE or implementation details: PostgreSQL DDL, Redis keys, DSNs, email API keys, secrets, runtime ports/timeouts, provider locations, SDK-specific types, Go structs as the normative model, Runtime execution code, signup implementation, migrations, or arbitrary untyped `options`.

## Design review

Before finalizing v1:

1. Nothing canonical is TypeScript-specific.
2. Nothing canonical is Go-specific.
3. Nothing is PostgreSQL/Redis-specific.
4. Java can represent all v1 semantics.
5. Go can represent all v1 semantics.
6. Python can represent all v1 semantics.
7. Password and sensitivity semantics are explicit.
8. `specVersion` prevents silent reinterpretation.
9. Ambiguous defaults are avoided.
10. v1 remains intentionally small: one compact type vocabulary, UUIDv7, Argon2id, and email OTP.

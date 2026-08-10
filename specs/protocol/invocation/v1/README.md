# BeeBox Runtime Invocation Protocol v1

Status: pre-alpha, first semantic execution-plane contract.

Protocol identity:

```text
beebox.invocation/v1
```

This version axis is independent from:

```text
Function Spec:       beebox.function/v1
Capability Spec:     beebox.capability/v1
Manifest Protocol:   beebox.manifest/v1
Runtime Config:      beebox.runtime/v1
Invocation Protocol: beebox.invocation/v1
```

A future breaking change to the invocation envelope, result semantics, or public error classification requires an Invocation Protocol version decision independently of those other contracts.

## Purpose

BeeBox separates the definition plane from the execution plane:

```text
source / Canonical Manifest
        = WHAT exists

Runtime Invocation Protocol
        = one semantic call to an existing logical function

Runtime YAML / ENV
        = WHERE providers and runtime security material live
```

Invocation v1 is transport-neutral. It defines JSON request and response documents only. It does **not** define HTTP methods, paths, status codes, headers, gRPC services, protobuf messages, request IDs, authentication, authorization, idempotency, batching, streaming, or observability metadata.

A future HTTP/gRPC/local-IPC binding MUST preserve these semantics rather than redefining them.

## Supported operations

Invocation v1 covers only maintained execution that exists today:

- `invoke` for `beebox.auth.signup`;
- `verify` for consuming an `email_otp` challenge previously issued by that logical signup function.

A canonical Manifest may legally contain another definition-plane function such as `beebox.crud.entity`; that does not imply Runtime execution exists for it. Invocation distinguishes a missing logical function from a function whose maintained execution is unsupported.

## Logical function identity

Every request MUST identify the canonical logical function by `function`.

The value uses the same logical-name grammar as the current Function Spec:

```text
^[A-Za-z][A-Za-z0-9_.-]*$
```

Array position, source-language symbol, Go method name, TypeScript variable name, file path, and transport route are not function identity.

## Signup invocation

Example request:

```json
{
  "protocolVersion": "beebox.invocation/v1",
  "operation": "invoke",
  "function": "signup",
  "input": {
    "email": "alice@example.com",
    "password": "dummy-password-for-example"
  }
}
```

The Invocation Schema validates only the execution envelope. `input` remains function-specific caller data and is validated by maintained function execution against the already-planned Function Definition. Invocation v1 MUST NOT duplicate each function's field schema or capability derivation.

Unknown envelope fields fail closed. Unknown function input fields remain maintained function-input validation failures.

### Exact integers

When a declared Function field has semantic type `integer`, its Invocation JSON value is a JSON number with an integral mathematical value. Runtime consumers MUST preserve the value exactly and MUST NOT route it through IEEE-754 `float64`/JavaScript `number` semantics.

Values larger than `Number.MAX_SAFE_INTEGER` remain valid when the Function Definition permits them. Integral JSON spellings such as `9007199254740993`, `9007199254740993.0`, or an equivalent exponent form have the same exact integer meaning. Fractional values remain caller-input failures for an integer field.

## Verification consumption

Example request:

```json
{
  "protocolVersion": "beebox.invocation/v1",
  "operation": "verify",
  "function": "signup",
  "verification": {
    "method": "email_otp",
    "challengeId": "opaque-challenge-id",
    "candidate": "123456"
  }
}
```

The caller supplies only:

- logical function identity;
- current typed verification method `email_otp`;
- opaque challenge identity;
- candidate value.

The caller MUST NOT supply email, identity ID/reference, target field/value, verifier material, verification key, provider ID, or provider configuration to locate/validate the challenge. Durable correlation remains function + challenge → bound identity/target context.

The protocol deliberately does not require a six-digit candidate shape. Malformed/wrong string candidates remain maintained verification attempts so an attacker cannot gain a free path around canonical failed-attempt accounting.

A `verify` operation against a function that does not declare current `email_otp` fails as `unsupported_operation`; it is not misreported as a missing challenge.

## Success envelope

Success has one shared envelope:

```json
{
  "protocolVersion": "beebox.invocation/v1",
  "ok": true,
  "result": {}
}
```

Object property order has no semantic meaning.

### Signup success

Signup result contains:

```json
{
  "identity": {
    "id": "019...",
    "status": "pending_verification"
  },
  "verification": {
    "challengeId": "opaque-challenge-id"
  }
}
```

`verification` is absent when the signup function has no verification.

`identity` contains developer-declared maintained identity fields that are **not sensitive**. Any field whose canonical Function Definition has `sensitive: true` MUST NOT be echoed in a normal Invocation success result. Passwords MUST NEVER be returned. This means current email/phone fields, which Function Spec marks sensitive, are not part of the public result even though maintained internal execution may retain them for storage/verification behavior.

Provider-internal identity references, credential hashes, OTPs, verifiers, verification keys, provider IDs, and deployment configuration MUST NOT appear.

### Verification success

Successful email OTP consumption returns only:

```json
{
  "challengeId": "opaque-challenge-id"
}
```

It means durable BeeBox verification completion occurred for the bound challenge/target. It does not create a session/token and does not imply or mutate developer fields such as `status`, `active`, `verified`, or `emailVerified`.

## Failure envelope

Failures use:

```json
{
  "protocolVersion": "beebox.invocation/v1",
  "ok": false,
  "error": {
    "code": "...",
    "message": "safe diagnostic text"
  }
}
```

`error.code` is the stable machine-readable compatibility contract. `message` is optional safe diagnostic text; exact wording is not a compatibility guarantee.

Raw Go error type names/messages and provider errors MUST NOT be serialized.

### v1 error codes

Current vocabulary is intentionally finite:

```text
invalid_request
function_not_found
unsupported_function
unsupported_operation
execution_unavailable
identity_conflict
verification_invalid
verification_expired
verification_exhausted
verification_consumed
verification_challenge_not_found
verification_dispatch_failed
internal_error
```

Provider-specific classifications such as PostgreSQL constraint names, SQLSTATE, Gmail/SMTP codes, DSNs, or provider IDs do not belong here.

### Validation issues

Maintained caller-input failures map to `invalid_request`. Where current maintained execution has reliable field context, Runtime may include deterministic issues:

```json
{
  "code": "invalid_request",
  "issues": [
    {
      "field": "email",
      "reason": "required"
    }
  ]
}
```

Current v1 issue reasons are only:

```text
required
unknown_field
invalid_type
invalid_value
```

The protocol does not expose rejected values or a generic JSON-Schema diagnostics framework.

### Identity conflict

`identity_conflict` may expose only the safe logical field identity:

```json
{
  "code": "identity_conflict",
  "field": "email"
}
```

The conflicting value, database index/table, SQL, and provider identity remain private.

### Verification lifecycle failures

Maintained lifecycle outcomes remain distinct:

```text
wrong eligible candidate       → verification_invalid
expired challenge              → verification_expired
attempt budget exhausted       → verification_exhausted
already consumed / replay      → verification_consumed
function/challenge not found   → verification_challenge_not_found
```

Failed-attempt counters are not public protocol data.

## Post-commit verification dispatch failure

Verified signup commits Identity + optional Credential + Verification Challenge before invoking `EmailSender`.

If email submission then fails or is uncertain, Runtime MUST NOT serialize the call as an ordinary rolled-back failure. Invocation v1 represents this as a failure classification **with the durable signup correlation result retained**:

```json
{
  "protocolVersion": "beebox.invocation/v1",
  "ok": false,
  "error": {
    "code": "verification_dispatch_failed"
  },
  "result": {
    "identity": {
      "id": "019...",
      "status": "pending_verification"
    },
    "verification": {
      "challengeId": "opaque-challenge-id"
    }
  }
}
```

Normative meaning:

- signup/challenge storage is already durable;
- BeeBox is **not** claiming the email definitely did not reach the provider;
- no automatic resend/retry/exactly-once delivery behavior is defined;
- raw EmailSender/provider error text is not public.

No other v1 failure code carries `result`.

## Cancellation and deadlines

Transport/runtime cancellation can prevent a normal response from reaching the caller. Invocation v1 does not define HTTP timeout status behavior.

When Runtime can produce a semantic response before durable success, cancellation/dependency interruption may classify as `execution_unavailable`. Existing maintained commit/consume guarantees remain authoritative: a transition already known to be durable MUST NOT be reinterpreted as rolled back merely because cancellation races with later cleanup/dispatch behavior.

## Provider and language neutrality

Invocation documents contain no PostgreSQL/Gmail/SMTP/provider IDs/DSNs/Runtime YAML. Provider resolution remains deployment WHERE state.

The JSON contract uses only language-neutral strings, booleans, objects, arrays where defined, and exact JSON integer values. No Go type names, Java exceptions, Python exceptions, JavaScript `undefined`, or JavaScript BigInt syntax are protocol semantics.

A TypeScript, Java, Go, or Python caller must be able to represent the same request and interpret the same semantic response without knowing BeeBox's provider implementation.

## Version validation and strictness

Only exact `beebox.invocation/v1` is v1. `beebox.invocation/v2`, `beebox.invocation/latest`, prefixes, aliases, and downgrade guessing are invalid.

Unknown operations and unknown envelope fields fail closed. `invoke` requires `input`; `verify` requires `verification`; operation-specific fields cannot be mixed.

## Explicitly out of scope

Invocation v1 does not define:

- HTTP/gRPC/WebSocket transport bindings or status mappings;
- SDK runtime clients;
- API keys, bearer tokens, JWT, sessions, signin, logout, reset;
- request/trace IDs;
- idempotency/deduplication;
- batching/streaming/async operation handles;
- retry/outbox/worker/DLQ behavior;
- provider configuration, provider migration/rename policy, or automatic database migrations;
- Redis/MySQL/generic SMTP/Resend/SendGrid;
- CRUD execution merely because CRUD definitions are canonical-valid;
- OpenAPI/protobuf/code generation.

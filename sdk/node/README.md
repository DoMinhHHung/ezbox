# BeeBox TypeScript SDK foundation

> Status: pre-alpha declaration/serialization + Runtime transport foundation. This package is not ready for production use.

This is BeeBox's first language SDK. It produces the language-neutral contracts under `specs/` and now transports exact `beebox.invocation/v1` calls to a configured BeeBox Runtime. The TypeScript API is not the semantic source of truth.

```text
TypeScript source
      |
      v
Typed embedded DSL
      |
      v
Canonical Manifest v1
      |
      v
BeeBox Runtime (Go)
      ^
      |
Node Runtime client
      |
      +-- exact beebox.invocation/v1 over POST /invocations
```

UUID/ULID generation, password hashing, OTP generation/validation, email sending, persistence, transactions, provider selection, and maintained function execution remain Runtime/function/provider responsibilities. The Node client does not implement them.

## Function identity and kind

Logical identity is explicit and separate from the maintained function kind:

```ts
beebox.function("signup", auth.signUp(), ...items)
```

- `"signup"` is the canonical logical function `name` required by Manifest v1.
- `auth.signUp()` is the explicit semantic `kind` (`beebox.auth.signup`).
- BeeBox never infers a canonical name from a TypeScript variable name.

The same real `FunctionDeclaration` is reused by the Runtime client. Developers do not repeat a free-form function name:

```text
FunctionDeclaration.name
→ Manifest function identity
→ Invocation function identity
```

## Auth signup declaration

```ts
import { auth, beebox, field, hash, verify } from "@beebox/node";

const signup = beebox.function(
  "signup",
  auth.signUp(),
  field.id("id").uuidv7(),
  field.email("email").required().unique(),
  field.phone("phoneNumber").optional().unique(),
  field.password("password")
    .required()
    .minLength(12)
    .hash(hash.argon2id()),
  field.enum(
    "status",
    "pending_verification",
    "active",
    "suspended",
  ).default("pending_verification"),
  verify.emailOtp({
    field: "email",
    ttl: "10m",
    maxAttempts: 5,
  }),
);
```

The declaration normalizes to existing `beebox.function/v1` semantics. In particular:

- generated IDs are not caller input, are unique, and are not sensitive;
- email and phone are sensitive;
- password is sensitive, non-generated, non-unique, and has no default;
- ID generation and password hash strategies remain explicit developer choices;
- `"10m"` normalizes exactly to `ttlSeconds: 600`.

There is no hidden UUID, password-hash, or verification default. The example `status` field is ordinary developer-declared data; successful verification does not imply `status = active` or any field-name-based mutation.

## Runtime client

Construct one small client from the `beebox` namespace:

```ts
import {
  BeeBoxInvocationError,
  BeeBoxTransportError,
  auth,
  beebox,
  field,
  hash,
  verify,
} from "@beebox/node";

const signup = beebox.function(
  "signup",
  auth.signUp(),
  field.id("id").uuidv7(),
  field.email("email").required().unique(),
  field.password("password").required().hash(hash.argon2id()),
  verify.emailOtp({ field: "email", ttl: "10m", maxAttempts: 5 }),
);

const runtime = beebox.runtime({
  url: "http://127.0.0.1:8080",
});

try {
  const result = await runtime.invoke(signup, {
    email: "alice@example.com",
    password: "example-password",
  });

  if (result.verification) {
    await runtime.verifyEmailOtp(signup, {
      challengeId: result.verification.challengeId,
      candidate: "123456",
    });
  }
} catch (error) {
  if (error instanceof BeeBoxInvocationError) {
    console.error(error.code);
    // verification_dispatch_failed may carry error.result with the
    // already-durable identity/challenge correlation.
  } else if (error instanceof BeeBoxTransportError) {
    console.error(error.kind, error.outcomeUncertain);
  }
}
```

The configured URL must be an absolute `http:` or `https:` Runtime origin. Credentials, fragments, query strings, and path prefixes are rejected. The client currently calls exactly:

```text
POST /invocations
Content-Type: application/json
Accept: application/json
```

There is no `/auth/signup`, `/verify`, function path parameter, API key, bearer token, CORS policy, provider routing, or Cloud dependency in this client.

### Invocation semantics vs HTTP transport

HTTP 200 is only the successful transport of an Invocation response. Semantic success/failure is determined by the `beebox.invocation/v1` body:

```text
HTTP 200
→ parse exact Invocation response
→ ok=true  => return result
→ ok=false => throw BeeBoxInvocationError using stable error.code
```

`BeeBoxInvocationError.code` preserves current distinct codes including:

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

`invalid_request` preserves safe `issues[].field` / `issues[].reason`. `identity_conflict` preserves only the safe logical `field`, never the conflicting value.

`verification_dispatch_failed` is the one Invocation v1 failure allowed to carry a durable partial result. `BeeBoxInvocationError.result` preserves its public signup identity and `verification.challengeId`; the client does not discard that correlation or reinterpret the operation as rolled back.

HTTP non-200, network/abort failures, and structurally invalid Runtime responses use the separate `BeeBoxTransportError`. A network failure, abort after transmission, HTTP 5xx, or invalid response may have an uncertain execution outcome; the client does not claim the Runtime rolled back or did not execute.

### No automatic retry

One public Runtime client call makes at most one HTTP POST. The client does **not** automatically retry network failures, HTTP 5xx, `execution_unavailable`, or `verification_dispatch_failed` because current signup has no idempotency contract.

Callers may pass an `AbortSignal`:

```ts
await runtime.invoke(signup, input, { signal: controller.signal });
```

An already-aborted signal fails before transmission. If cancellation happens after transmission, `BeeBoxTransportError.outcomeUncertain` is true. The SDK does not invent an Invocation cancellation field or fixed client timeout; callers can compose platform `AbortSignal` behavior explicitly.

### Exact Invocation integers

JavaScript `number` cannot exactly represent every JSON integer. The Runtime client therefore uses the supported Node platform's exact JSON facilities at the Invocation boundary:

- `bigint` is emitted with `JSON.rawJSON` as an unquoted JSON integer token;
- unsafe integer-like JavaScript `number` inputs are rejected before transmission with guidance to use `bigint`;
- safe integer response tokens become `number`;
- integer response tokens outside the JavaScript safe range become `bigint`;
- fractional JSON numbers remain fractional `number` values and are never truncated to `bigint`.

Example:

```ts
const result = await runtime.invoke(signupWithRevision, {
  revision: 900719925474099312345678901234567890n,
});

// Wire JSON contains the exact unquoted integer digits.
// An exact unsafe integer returned by Runtime is a bigint again.
```

The exact-integer codec is transport machinery only. Maintained Runtime validation remains authoritative for whether a particular function field is semantically an integer.

### Sensitive data

The client does not log request or response bodies. Validation and transport errors do not copy passwords, OTP candidates, email addresses, or arbitrary caller input values into error messages. Public response filtering remains the Runtime/Invocation contract's responsibility.

## CRUD declaration

The same declaration primitive is not auth-specific:

```ts
import { beebox, crud, field } from "@beebox/node";

const article = beebox.function(
  "article",
  crud.entity(),
  field.id("id").uuidv7(),
  field.string("title").required(),
);
```

This declares `beebox.crud.entity`; it does not implement CRUD execution or a database API. Passing it to `runtime.invoke(...)` does not create SDK-side CRUD behavior; the current Runtime remains authoritative and reports `unsupported_function` where maintained execution does not exist.

## Supported Function Spec v1 surface

Semantic field constructors:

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

BeeBox-managed ID strategies:

```text
uuidv7
uuidv4
ulid
```

Password hash choices:

```text
argon2id
bcrypt
scrypt
```

Verification:

```text
email_otp
```

The TypeScript type surface prevents obvious misuse where practical. Local runtime validation still protects JavaScript callers and dynamic inputs. The Go Runtime independently validates every generated Manifest and every Invocation; SDK validation is not a trust boundary.

## Requiredness and immutable builders

Non-generated fields do not receive a TypeScript-specific requiredness default. A declaration must resolve requiredness with `required()`, `optional()`, or an explicit default before it can become canonical output.

Builders are immutable snapshots. Branching from one builder does not mutate other declarations:

```ts
const base = field.string("title");
const requiredTitle = base.required();
const optionalTitle = base.optional();
```

## Exact canonical integers

Integer-oriented DSL inputs accept `number | bigint`:

- safe whole JavaScript numbers are accepted;
- unsafe `number` values are rejected with guidance to use `bigint`;
- `bigint` preserves exact canonical integer semantics without imposing a `2^53` contract limit;
- `beebox.serialize(...)` emits large `bigint` values as JSON number tokens using `JSON.rawJSON` in the supported Node runtime.

`bigint` is an SDK representation only. It does not create a new canonical type.

## Capability requirements

Developers do not manually write `requires` arrays.

The SDK contains a deliberately narrow Capability Spec v1 projection for currently maintained declarations:

- `beebox.auth.signup` derives Identity Store; a password adds Credential Store and requires Transaction; email OTP adds Verification Store + Email Sender and also requires Transaction, including passwordless verified signup;
- `beebox.crud.entity` derives Entity Store;
- CRUD verification is rejected because current maintained CRUD semantics do not support it.

This mapping is not treated as a competing semantic authority. Tests compare SDK output with checked-in Capability/Protocol examples, and CI sends SDK-generated Manifests through the actual Go Runtime, which independently validates requirement consistency.

## Manifest and serialization

```ts
const manifest = beebox.manifest([signup, article]);
const json = beebox.serialize(manifest, 2);
```

`beebox.manifest(...)` returns a frozen canonical semantic snapshot. `beebox.serialize(...)` is the explicit JSON serialization boundary. It does not write files, add timestamps, generate IDs, or insert deployment metadata.

The Manifest contains WHAT only. DSNs, Redis URLs, API keys, ports, regions, provider selection, and other WHERE configuration do not belong in it.

## Development

From `sdk/node`:

```sh
npm ci
npm run typecheck
npm test
npm run build
```

Repository CI additionally:

1. emits a Manifest from this SDK and checks that the Go Runtime accepts it;
2. starts the actual Go Runtime HTTP transport against disposable PostgreSQL after explicit test migrations;
3. invokes a Node-created `FunctionDeclaration` through `beebox.runtime(...)` and verifies an exact bigint survives Node → HTTP → Go Runtime → PostgreSQL → HTTP → Node.

No real Gmail credentials or email delivery are required by this SDK client slice.

# BeeBox TypeScript SDK foundation

> Status: pre-alpha declaration/serialization foundation. This package does not execute backend functions and is not ready for production use.

This is BeeBox's first language SDK. It is a **producer** of the language-neutral contracts under `specs/`; the TypeScript API is not the semantic source of truth.

```text
TypeScript source
      |
      v
Typed embedded DSL
      |
      v
local validation / normalization
      |
      v
Canonical Function Definition
      |
      v
Capability Requirements
      |
      v
Canonical Manifest v1
      |
      v
BeeBox Runtime (Go)
```

The current package intentionally stops at canonical declaration and serialization. UUID/ULID generation, password hashing, OTP generation, email sending, persistence, transactions, provider selection, and function execution remain Runtime/function/provider responsibilities.

## Function identity and kind

Logical identity is explicit and separate from the maintained function kind:

```ts
beebox.function("signup", auth.signUp(), ...items)
```

- `"signup"` is the canonical logical function `name` required by Manifest v1.
- `auth.signUp()` is the explicit semantic `kind` (`beebox.auth.signup`).
- BeeBox never infers a canonical name from a TypeScript variable name.

This is deliberately portable to future Java, Go, and Python SDKs even though their syntax will differ.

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

The declaration normalizes to the existing `beebox.function/v1` semantics. In particular:

- generated IDs are not caller input, are unique, and are not sensitive;
- email and phone are sensitive;
- password is sensitive, non-generated, non-unique, and has no default;
- ID generation and password hash strategies remain explicit developer choices;
- `"10m"` normalizes exactly to `ttlSeconds: 600`.

There is no hidden UUID, password-hash, or verification default. The example `status` field is ordinary developer-declared data; successful verification does not imply `status = active` or any other field-name-based mutation.

## CRUD declaration

The same primitive is not auth-specific:

```ts
import { beebox, crud, field } from "@beebox/node";

const article = beebox.function(
  "article",
  crud.entity(),
  field.id("id").uuidv7(),
  field.string("title").required(),
);
```

This declares `beebox.crud.entity`; it does not implement CRUD execution or a database API.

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

The TypeScript type surface prevents obvious misuse where practical (for example, hashing an email field, adding a password default, or selecting an undeclared enum default). Local runtime validation still protects JavaScript callers and dynamic inputs. The Go Runtime independently validates every generated Manifest; SDK validation is not a trust boundary.

## Requiredness and immutable builders

Non-generated fields do not receive a TypeScript-specific requiredness default. A declaration must resolve requiredness with `required()`, `optional()`, or an explicit default before it can become canonical output.

Builders are immutable snapshots. Branching from one builder does not mutate other declarations:

```ts
const base = field.string("title");
const requiredTitle = base.required();
const optionalTitle = base.optional();
```

## Exact canonical integers

JavaScript `number` cannot exactly represent every JSON integer. Integer-oriented DSL inputs therefore accept `number | bigint`.

- safe whole JavaScript numbers are accepted;
- unsafe `number` values are rejected with guidance to use `bigint`;
- `bigint` preserves exact canonical integer semantics without imposing a `2^53` contract limit;
- `beebox.serialize(...)` emits large `bigint` values as JSON number tokens using the standardized `JSON.rawJSON` serialization facility available in the supported Node runtime.

`bigint` is an SDK implementation representation only. It does not appear as a new canonical type or field in the Manifest.

## Capability requirements

Developers do not manually write `requires` arrays.

The SDK contains a deliberately narrow Capability Spec v1 projection for the currently maintained declarations:

- `beebox.auth.signup` derives Identity Store; a password adds Credential Store and requires Transaction; email OTP adds Verification Store + Email Sender and also requires Transaction, including passwordless verified signup;
- `beebox.crud.entity` derives Entity Store;
- CRUD verification is rejected because current maintained CRUD semantics do not support it.

This mapping is not treated as a competing semantic authority. Tests compare SDK output with the checked-in Capability/Protocol examples, and CI sends an SDK-generated Manifest through the actual Go Runtime, which independently validates requirement consistency.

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

Repository CI additionally emits a Manifest from this SDK and starts the Go Runtime with that generated artifact. The checked-in JSON Schemas and Runtime remain independent validators of SDK output.

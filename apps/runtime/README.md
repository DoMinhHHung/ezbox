# BeeBox Runtime

This directory contains the Go Runtime implementation. The Runtime consumes the canonical BeeBox contracts under `specs/`; Runtime configuration, provider resolution, and HTTP transport are deployment/runtime concerns rather than Function/Capability/Manifest semantics.

## WHAT, WHERE, and invocation

BeeBox keeps application semantics, deployment configuration, and one execution call separate:

```text
source / Canonical Manifest = WHAT
Runtime YAML + ENV          = WHERE
beebox.invocation/v1        = one semantic execution call
HTTP                        = transport binding only
```

The Manifest describes function kinds, fields, validation, hashing, verification, and required semantic capabilities. It does not contain PostgreSQL DSNs, Gmail credentials, provider IDs, HTTP listen addresses, or provider bindings.

Runtime deployment configuration is selected with environment variables such as:

```text
BEEBOX_MANIFEST_PATH=/path/to/beebox.manifest.json
BEEBOX_RUNTIME_CONFIG_PATH=/path/to/beebox.runtime.yaml
BEEBOX_RUNTIME_HTTP_ADDR=:8080
```

`BEEBOX_MANIFEST_PATH` remains required by the current Runtime binary.

## Definition-only mode

When `BEEBOX_RUNTIME_HTTP_ADDR` is absent or whitespace, Runtime keeps the existing definition-plane behavior:

```text
Manifest load + validation
→ deterministic Runtime Plan
→ optional Runtime provider bootstrap when BEEBOX_RUNTIME_CONFIG_PATH is present
→ exit
```

This mode preserves SDK interoperability and Manifest/planning smoke tests without starting a network server.

A canonical-valid Manifest may still be non-executable for one deployment. Provider executability is checked when Runtime provider bootstrap is requested.

## HTTP execution mode (pre-alpha)

Setting:

```text
BEEBOX_RUNTIME_HTTP_ADDR=:8080
```

enables the first production-shaped HTTP transport. In this mode `BEEBOX_RUNTIME_CONFIG_PATH` is mandatory. Runtime does not open the listener until all of these steps succeed:

```text
load canonical Manifest
→ validate
→ build provider-neutral Runtime Plan
→ load beebox.runtime/v1 WHERE config
→ resolve and construct providers
→ build resolved Executor
→ build one Invocation Handler
→ bind configured HTTP address
→ serve
```

Provider/configuration failures therefore fail startup before the Runtime becomes HTTP-ready. Runtime never starts an invocation server with unresolved providers.

### Public route surface

Current HTTP surface is intentionally small:

```text
POST /invocations
GET  /health/live
GET  /health/ready
```

There are no `/auth/signup`, `/verify`, or `/functions/{name}` routes. Logical function identity remains inside the exact Invocation Protocol request body, so HTTP cannot introduce a second conflicting function identity.

### Invocation body binding

For `POST /invocations`:

```text
Content-Type: application/json
HTTP body = exact beebox.invocation/v1 request JSON
```

Normal media-type parameters such as `application/json; charset=utf-8` are accepted. Other media types are rejected; there is no content sniffing, gzip request decoding, batching, NDJSON, streaming, or upload behavior.

The HTTP layer does not parse function input, OTP semantics, exact integers, or business errors. It reads at most 1 MiB and passes those exact bytes to the prebuilt `invocation.Handler.HandleJSON(r.Context(), body)`.

This preserves Invocation v1 handling for malformed JSON, exact arbitrary-precision integers, sensitive-field filtering, semantic error mapping, verification lifecycle behavior, and post-commit partial success.

### HTTP status policy

Invocation Protocol v1 is the semantic authority. Every request that is successfully transported into Invocation handling returns:

```text
HTTP 200
Content-Type: application/json
body = exact beebox.invocation/v1 response JSON
```

This includes both `ok=true` and `ok=false` responses such as:

```text
invalid_request
function_not_found
unsupported_function
identity_conflict
verification_invalid
verification_expired
verification_exhausted
verification_consumed
verification_challenge_not_found
verification_dispatch_failed
internal_error
```

The HTTP binding deliberately does **not** map those codes to 4xx/5xx statuses. In particular, `verification_dispatch_failed` remains HTTP 200 because signup/challenge state is already durable and a generic 5xx retry could repeat a semantic action.

Non-200 statuses are reserved for transport failures before a normal Invocation response exists:

```text
404 unknown path
405 wrong method
413 body larger than 1 MiB
415 unsupported Content-Type
500 transport/body/serialization failure
```

`405` includes the route's `Allow` header. Transport error bodies are small transport-only JSON and do not masquerade as Invocation Protocol responses.

### Health

`GET /health/live` returning 200 means the Runtime HTTP process/server is alive.

`GET /health/ready` returning 200 means the Manifest and Runtime config have been loaded, providers have been resolved/constructed, and the Invocation Handler/server are ready to accept calls. Readiness does **not** mean Gmail was recently authenticated, email delivery is currently working, PostgreSQL was actively probed just now, or migrations were run automatically.

During graceful shutdown the transport marks readiness non-ready before listener shutdown. Liveness can remain 200 during that short drain window.

### Server limits and timeouts

Current pre-alpha defaults are explicit and intentionally conservative:

```text
max invocation body       = 1 MiB
ReadHeaderTimeout         = 5s
ReadTimeout               = 30s
server WriteTimeout       = disabled (0)
response write deadline   = 30s, starting immediately before response write
IdleTimeout               = 2m
MaxHeaderBytes            = 1 MiB
graceful shutdown         = 30s
```

The server-level `WriteTimeout` is deliberately disabled because Go starts that deadline from request-header handling, so maintained execution would otherwise consume the same budget. A bounded 30s response-write deadline is established only after BeeBox has finished Invocation handling and is ready to write the semantic response. This keeps transport writes bounded without allowing PostgreSQL work or a currently valid Gmail submission of up to two minutes to expire the HTTP response budget before serialization starts. These are internal Runtime transport defaults, not a new canonical protocol version axis.

### Request context and retries

The transport passes `r.Context()` directly to the Invocation Handler. Client disconnect/cancellation therefore propagates into maintained execution according to existing transaction and verification durability guarantees.

The HTTP layer performs no automatic retries. One HTTP request causes at most one Invocation execution attempt.

### Graceful shutdown and provider ownership

The Runtime process handles `SIGINT` and `SIGTERM` with the following ordering:

```text
signal/context cancellation
→ mark HTTP readiness false
→ stop accepting new requests
→ wait up to 30s for in-flight requests
→ close HTTP server
→ close Runtime bootstrap/provider resources
→ exit
```

PostgreSQL pools therefore remain alive while in-flight requests are draining. Unexpected listener/server failure causes the Runtime process to fail rather than silently remaining alive with a broken transport.

The initial listener is plain HTTP. Production deployments that require TLS are expected to terminate TLS in an external ingress/reverse proxy for now; this PR does not define certificate management, proxy trust, forwarded-header semantics, CORS, or Runtime authentication policy.

## Runtime config v1

The first pre-alpha WHERE contract remains:

```text
beebox.runtime/v1
```

Example (`configs/runtime.example.yaml`):

```yaml
configVersion: beebox.runtime/v1
runtime:
  verificationKeyEnv: BEEBOX_VERIFICATION_KEY
providers:
  postgres-main:
    kind: postgres
    dsnEnv: BEEBOX_POSTGRES_DSN
  gmail-main:
    kind: gmail-smtp
    accountEnv: BEEBOX_GMAIL_ACCOUNT
    appPasswordEnv: BEEBOX_GMAIL_APP_PASSWORD
    timeout: 30s
bindings:
  signup:
    beebox.store.identity: postgres-main
    beebox.store.credential: postgres-main
    beebox.store.verification: postgres-main
    beebox.transaction: postgres-main
    beebox.email.sender: gmail-main
```

Runtime YAML contains environment-variable references, never secret values. The parser is strict and bounded to 1 MiB. This provider configuration remains pre-alpha/internal.

## Provider resolution and domains

Current provider capability ownership remains:

```text
postgres
  → beebox.store.identity
  → beebox.store.credential
  → beebox.store.verification
  → beebox.transaction

gmail-smtp
  → beebox.email.sender
```

For each already-derived `plan.Function.RequiredCapabilities` entry:

```text
0 matching providers  → fail
1 matching provider   → auto-resolve
>1 matching providers → fail unless explicitly bound
```

For current `beebox.auth.signup`, required transactional storage capabilities must resolve to the same provider instance as `beebox.transaction`; Gmail remains outside that storage transaction.

A configured PostgreSQL provider ID has durable semantic-domain meaning. Two functions bound to the same ID share one IdentityStore uniqueness/verification domain. Different PostgreSQL provider IDs represent separate domains even when they use the same physical database/schema.

**Renaming a configured PostgreSQL provider ID when existing provider-owned state exists is therefore not guaranteed to be a cosmetic configuration rename.** No provider-domain rename/migration tooling is implemented here.

## Secrets and provider lifecycle

Provider/runtime secret material remains ENV-only:

```text
PostgreSQL DSN      ← dsnEnv
Gmail account       ← accountEnv
Gmail App Password  ← appPasswordEnv
verification key    ← runtime.verificationKeyEnv
```

For current `email_otp`, the verification-key value must be standard base64 and decode to at least 32 bytes. Secrets are not copied into Manifest/Plan/Invocation documents or HTTP logs.

Provider construction remains finite and explicit. PostgreSQL pools live for the resolved Runtime bootstrap lifetime and are closed after HTTP graceful shutdown. Gmail construction performs no live SMTP send/authentication probe at bootstrap.

Runtime provider bootstrap **does not run PostgreSQL migrations**. HTTP mode does not change that invariant. Deployment/test schema preparation remains explicit and separate.

## Logging boundary

The Runtime does not log raw Invocation request or response bodies. Those bodies may contain passwords, OTP candidates, email addresses, challenge IDs, or arbitrary sensitive developer fields. Startup logging remains structural and may include the configured/bound listen address, function count, config version, and provider count; it must not dump Runtime YAML, ENV secret values, or provider credentials.

## Still out of scope

The Runtime HTTP slice does not add:

- HTTP business-error status mappings;
- API keys, bearer auth, JWT, sessions, signin, logout, or reset flows;
- CORS, proxy trust, forwarded-IP semantics, or rate limiting;
- SDK Runtime clients;
- request IDs or idempotency keys;
- retries, outbox, worker, DLQ, batching, streaming, or async handles;
- TLS certificate management;
- gRPC/protobuf/WebSocket transport;
- OpenAPI generation;
- provider hot reload or remote configuration fetch;
- Redis, MySQL, generic SMTP, Resend, SendGrid, or EntityStore providers;
- distributed transactions;
- automatic PostgreSQL migrations;
- BeeBox Cloud/account/registry/entitlement/license calls in self-hosted startup or request paths.

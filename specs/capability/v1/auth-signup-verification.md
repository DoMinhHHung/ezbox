# auth.signup verification lifecycle — Capability Spec v1 clarification

This document is a normative clarification of `beebox.capability/v1` for `beebox.auth.signup` with Function Spec v1 `email_otp` verification. It preserves the existing capability identities and JSON document shapes.

## Derived requirements

Verification remains optional. For `beebox.auth.signup` without verification, no Verification Store or Email Sender requirement is derived merely from function kind or from the presence of an email field.

For `beebox.auth.signup + email_otp`, maintained planning requires:

```text
beebox.store.identity
beebox.store.verification
beebox.email.sender
beebox.transaction
```

When the concrete signup definition also contains a password credential, it additionally requires:

```text
beebox.store.credential
```

Therefore:

```text
verified password signup
→ Identity + Credential + Verification + Email + Transaction

verified passwordless signup
→ Identity + Verification + Email + Transaction
```

The `beebox.transaction` requirement is caused by the atomic signup storage boundary whenever either credential persistence or verification challenge persistence participates in signup. A passwordless verified signup still requires the transaction because identity creation and verification challenge creation must commit together.

## `beebox.store.verification`

Semantic role: durable one-time verification lifecycle state bound to a specific maintained verification context.

A provider arrangement claiming this capability must guarantee at least:

- a durable challenge can be created for the intended logical function, identity subject, verification target, and challenge identity;
- the challenge can carry or reference the maintained non-recoverable verifier material required by Runtime security behavior without requiring durable plaintext OTP storage;
- challenge expiry is enforced according to the positive whole-second TTL declared by Function Spec semantics;
- failed verification candidate checks are accounted against the declared `maxAttempts` limit;
- attempt accounting is concurrency-safe so racing requests cannot exceed the configured failed-attempt budget;
- expired or exhausted challenge state fails explicitly;
- successful verification consumes an eligible challenge atomically so the same challenge cannot succeed again;
- concurrent correct attempts cannot produce more than one successful consume;
- successful consume durably records BeeBox-owned verification completion for the bound identity subject and verification target;
- later maintained behavior can distinguish an active challenge, an expired challenge, an exhausted challenge, an already-consumed challenge, and a target that has successfully completed verification;
- successful verification state is not inferred from arbitrary developer field names or values.

This capability intentionally does not prescribe Redis, SQL tables, key formats, row locks, Lua scripts, provider method names, OTP plaintext storage, or a generic CRUD API.

Extending the existing `beebox.store.verification` identity is sufficient here because durable challenge lifecycle and durable completion recognition are two parts of the same one-time verification semantic guarantee. A separate capability would split one correctness boundary without a distinct provider/lifecycle need.

## Challenge correlation

Verification state must be unambiguously correlated to the context that created it. The semantic binding is equivalent to:

```text
logical function identity
+ identity subject
+ verification target
+ challenge identity
```

For email OTP, the verification target includes the declared email field and concrete target value being verified for that subject. A provider must not satisfy this capability by looking up whichever identity happens to own the email at verification time.

Exact storage keys, internal identifiers, and any future opaque challenge identifier exposed by an invocation protocol remain implementation details.

## Atomic signup storage phase

For signup with verification, the maintained storage phase enrolls these state changes in one semantic transaction:

```text
Identity
+ Credential(s), when present
+ Verification Challenge
```

Normative outcomes:

```text
failure before commit
→ no enrolled signup state is committed

successful commit
→ identity and required challenge state exist together
```

BeeBox must not durably create an identity whose declared signup semantics require verification while failing to durably create the challenge needed to complete that verification.

The same rule applies to passwordless verified signup: Identity + Verification Challenge commit atomically even when no Credential Store participates.

`beebox.transaction` remains a semantic guarantee, not a declaration that every provider must expose a generic transaction API. If the selected provider arrangement cannot atomically enroll the required stores, the capability is not satisfied and Runtime/provider planning must fail explicitly.

## Email side-effect ordering

Email submission is an external side effect and is not part of the semantic storage transaction.

Maintained execution ordering is equivalent to:

```text
prepare signup
prepare verification secret/verifier
        ↓
BEGIN semantic storage transaction
        ↓
create identity
store credential(s), when present
create verification challenge
        ↓
COMMIT
        ↓
submit verification email
```

The transaction must not remain open while waiting for EmailSender. Email delivery cannot be rolled back by the storage transaction.

## `beebox.email.sender`

For verified signup, Email Sender retains its provider-neutral meaning:

- it accepts the recipient and message produced by maintained BeeBox behavior;
- success means the configured provider accepted the submission request for delivery;
- provider rejection or submission failure surfaces explicitly;
- inbox delivery is not guaranteed;
- exactly-once delivery is not guaranteed;
- storage rollback after provider acceptance is not promised;
- provider credentials, endpoint configuration, templates, and vendor wiring remain runtime/infrastructure configuration.

Email Sender is email-specific. Future `sms_otp` semantics require deliberately designed SMS sender/capability semantics; `EmailSender` must not be stretched into a generic hypothetical `MessageSender` in v1.

## Post-commit email failure

A verified signup may have durable committed signup/challenge state when email submission fails or becomes uncertain.

The maintained execution boundary must distinguish:

```text
pre-commit failure
→ no enrolled signup state committed

post-commit email dispatch failure
→ signup/challenge state is already committed
→ provider submission failed or its outcome is uncertain
```

A later executor must surface post-commit dispatch failure distinctly and must not report it as if the storage transaction rolled back. Capability Spec v1 does not define the public HTTP/gRPC error envelope for that condition.

## Dispatch failure window and outbox scope

The initial synchronous ordering:

```text
storage commit
→ email submission
```

contains a crash/failure window. Capability Spec v1 does not claim crash-safe dispatch recovery or exactly-once submission.

This clarification does not require a transactional outbox, retry queue, worker, dead-letter queue, generic idempotency store, or request-idempotency middleware. A future concrete production requirement may justify those mechanisms without retroactively pretending they exist in v1.

## Developer fields are not auth state

Verification completion is BeeBox-owned lifecycle state under Verification Store semantics. It must not mutate or infer arbitrary developer fields such as `status`, `state`, `active`, `verified`, or `emailVerified`.

The checked-in signup example currently contains a developer-defined `status = pending_verification` enum default. That remains ordinary developer data only. Keeping the fixture unchanged avoids unrelated canonical-example churn while this clarification explicitly removes any possible auth-state-machine interpretation.

## Future verification variants

Function Spec v1 supports only `email_otp`. Future `sms_otp` or `email_magic_link` support requires deliberate typed method-specific semantics and capability derivation. No arbitrary verification strategy strings, generic options bags, `SmsSender`, or generic `MessageSender` are introduced by this clarification.

## Versioning decision

This is a pre-release/pre-alpha correction that preserves the `beebox.capability/v1` document shape and existing capability vocabulary. It strengthens the previously underspecified `beebox.store.verification` guarantee and corrects deterministic requirement derivation so verification itself requires the atomic signup transaction.

No released provider or Runtime contract exists whose claimed v1 semantics would be broken, and previously valid canonical documents remain structurally valid. Creating `beebox.capability/v2` only for ceremony would not protect a real compatibility boundary at this stage.

After release, incompatible changes to an existing capability identity require an explicit version/compatibility decision rather than silent reinterpretation.
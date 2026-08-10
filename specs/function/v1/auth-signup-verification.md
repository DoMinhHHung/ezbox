# auth.signup verification lifecycle — Function Spec v1 clarification

This document is a normative clarification of `beebox.function/v1` for `beebox.auth.signup` verification semantics. It does not change the v1 JSON shape and does not introduce a new verification method.

## Presence is the developer choice

Verification is optional and is selected only by the presence of the canonical `verification` member.

```text
verification absent
→ signup has no verification lifecycle

verification present
→ the declared verification lifecycle applies
```

BeeBox must not infer verification from function kind, email fields, field names, defaults, or provider configuration. There is no hidden default verification method.

## Current v1 method

Function Spec v1 currently supports exactly one typed verification variant:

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

For `email_otp`:

- `field` must reference a declared canonical field of semantic type `email`;
- `ttlSeconds` is a positive whole-number lifetime in seconds;
- `maxAttempts` is a positive whole-number upper bound on failed candidate checks before the challenge is exhausted;
- unsupported verification methods fail explicitly and must not fall back to `email_otp` or to no verification.

`email_otp` is the currently supported v1 variant, not an eternal architecture limitation. Future methods such as `sms_otp` or `email_magic_link` require deliberate typed, method-specific semantics. `sms_otp` would target a `phone` semantic field and require deliberately designed sender capabilities; `EmailSender` must not be reused as an SMS abstraction. Function Spec v1 does not add those methods now.

## Challenge lifetime

`ttlSeconds` defines the lifetime of the created challenge. The lifetime begins when VerificationStore creates/enrolls the verification challenge state inside the maintained signup storage transaction.

The storage transaction determines whether that enrolled state becomes durable: rollback means the challenge never exists durably. COMMIT does not reset or restart the TTL. A verified signup must not successfully commit a challenge whose TTL has already elapsed; if an enrolled challenge is expired before commit, the signup storage transaction fails and rolls back its enrolled Identity, Credential, and Verification Challenge state. Email submission remains strictly after successful storage commit and therefore does not run for that rollback path.

The challenge creation/enrollment origin must be durably represented as part of challenge state when the transaction commits. After the lifetime has elapsed, verification must fail explicitly as expired. SDK duration syntax must normalize exactly to positive whole seconds and must not round. Provider clocks, timestamp column types, SQL time functions, Redis TTL commands, key layouts, and other provider mechanisms are not Function Spec semantics.

## Attempt semantics and concurrency

`maxAttempts` limits failed verification candidate checks for one challenge.

A maintained implementation must enforce the attempt budget as one semantic state transition. Concurrent verification attempts must not bypass the configured limit. Once the challenge is exhausted, later attempts must fail explicitly as exhausted even when requests race.

A successful candidate does not need a separate failed-attempt increment; success atomically consumes the challenge. If exhaustion and success race, only a transition that observes an eligible active challenge may succeed. Implementation mechanisms such as locks, transactions, compare-and-swap, Redis scripts, or SQL statements remain provider/runtime details.

## One-time success and replay prevention

Successful verification is one-time behavior:

```text
eligible active challenge
+ correct OTP
→ atomically consume challenge
→ durably record successful verification state
→ same challenge cannot succeed again
```

Concurrent successful attempts must not produce more than one successful consume. Expired, exhausted, or consumed challenges fail explicitly.

## Verification security invariants

Maintained `email_otp` execution is security-sensitive Runtime/function behavior. The developer does not select arbitrary OTP cryptographic knobs in v1.

The maintained implementation must satisfy all of these invariants:

- OTP/challenge secret generation uses a cryptographically secure random source;
- plaintext OTP is not durably persisted;
- plaintext OTP is not logged;
- plaintext OTP is not emitted through ordinary telemetry;
- plaintext OTP is not included in normal error messages;
- durable challenge material uses a non-recoverable verifier representation appropriate for a low-entropy OTP secret;
- a plain fast unkeyed digest of the small OTP space is not sufficient offline-compromise protection by itself;
- exact verifier construction, keying, algorithm choice, work profile, OTP alphabet/length, and other cryptographic implementation details are maintained Runtime security-profile behavior rather than arbitrary developer-selected strings or parameter bags in v1.

Function Spec v1 therefore does not add DSL options for OTP digits, alphabet, verifier/hash algorithm, HMAC algorithm, or work factor.

## Challenge correlation

A challenge must be bound unambiguously to the verification context that created it. The semantic binding is equivalent to:

```text
logical function identity
+ identity subject
+ verification target
+ challenge identity
```

For `email_otp`, the verification target includes the declared email field and the concrete target value being verified for that identity subject. Verification must not locate a subject using a weak convention such as "whichever identity currently has this email".

Exact internal subject identifiers, challenge identifiers, provider keys, table layouts, and any future opaque public challenge token remain implementation/protocol concerns. Function Spec v1 does not define a public verification request schema.

## BeeBox verification state vs developer fields

Successful verification establishes BeeBox-owned verification state for the bound identity subject and target. It must not infer or mutate arbitrary developer-declared fields based on names or values.

In particular, maintained verification must not implement conventions such as:

```text
OTP success → status = active
OTP success → verified = true
OTP success → emailVerified = true
```

unless a future canonical contract explicitly declares that behavior.

Fields named `status`, `state`, `active`, `verified`, `emailVerified`, or similar remain ordinary developer-declared business data. Existing examples that contain a `status = pending_verification` default illustrate ordinary enum/default semantics only; that field is not a BeeBox auth state machine and verification completion must not mutate it implicitly.

## Capability boundary

The canonical `verification` object declares WHAT lifecycle applies. The semantic storage, sender, and transaction guarantees required to execute that lifecycle are defined by Capability Spec v1.

For `beebox.auth.signup + email_otp`, maintained planning requires Verification Store, Email Sender, and the signup storage transaction in addition to the normal signup capabilities. Verification absence remains a first-class mode and does not derive verification/email capabilities.

## Versioning decision

This is a pre-release/pre-alpha clarification of existing `beebox.function/v1` semantics. It preserves the canonical document shape, keeps `verification` optional, keeps `email_otp` as the only accepted method, and does not invalidate previously valid definitions. The enrollment-time TTL origin and pre-commit expiry rule correct an underspecified lifecycle before a released compatibility boundary exists; no public DSL or canonical JSON shape changes.

No released Runtime/SDK compatibility boundary exists that would be protected by creating `beebox.function/v2` solely for this clarification. After a released consumer claims support for a Function Spec version, incompatible semantic reinterpretation requires an explicit version decision.

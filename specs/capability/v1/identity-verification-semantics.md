# Identity and verification storage — Capability Spec v1 clarification

This document is a normative, language-neutral clarification of `beebox.capability/v1`. It does not change the Capability Definition or Function Capability Requirements JSON shapes.

## Identity Store uniqueness domain

One resolved `beebox.store.identity` semantic domain owns one identity uniqueness namespace.

For fields whose concrete Function Spec semantics declare `unique: true`, that IdentityStore domain must atomically reject a second identity with the same field identity and semantically equal canonical value. Logical function name is not part of this namespace.

The equality key is semantically equivalent to:

```text
field identity
+ canonical value type
+ canonical value
```

so values of different canonical types are not collapsed merely because a provider can encode them as the same raw text. Conflict must fail explicitly without overwriting or partially appending another identity.

Separate resolved IdentityStore domains are separate namespaces. Capability Spec v1 does not introduce hidden tenant, role, function, provider, or database partitioning inside one resolved IdentityStore domain.

Provider mechanisms such as SQL indexes, advisory locks, table layouts, document indexes, or key formats remain non-canonical.

## Verification enrollment and TTL

For `beebox.store.verification`, `ttlSeconds` begins when VerificationStore creates/enrolls the challenge state inside the maintained signup storage transaction. The storage transaction determines whether that enrolled state becomes durable, but COMMIT does not reset or restart the TTL.

A provider satisfying the verified-signup transaction must not successfully commit an already-expired enrolled challenge. Before COMMIT, the provider arrangement must determine that every challenge enrolled by that transaction is still within its declared TTL. If an enrolled challenge has expired, the storage transaction fails and rolls back all enrolled Identity, Credential, and Verification Challenge state.

Rollback means the challenge never becomes durable. Email submission remains outside the transaction and therefore must not occur when this pre-commit eligibility check fails.

The challenge enrollment origin must be durable challenge state when the transaction commits. Provider clocks, timestamp column types, SQL time functions, Redis expiry commands, and storage layouts remain implementation details.

## Transaction interaction

`beebox.transaction` continues to guarantee that enrolled storage operations commit together or roll back together. For verified signup, that atomic boundary includes the pre-commit rule above: a transaction that would commit an expired verification challenge does not satisfy the required semantics.

No generic transaction-validation framework, worker, queue, outbox, or scheduler is implied by this clarification.

## Versioning decision

This is a pre-release/pre-alpha semantic clarification discovered while proving the first real provider. It keeps `beebox.capability/v1`: no canonical JSON field or capability identity is added, existing requirement documents remain structurally valid, and there is no released compatibility boundary with a conflicting documented uniqueness or TTL-origin rule. After release, incompatible semantic changes require an explicit Capability Spec version decision.

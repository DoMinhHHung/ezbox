# identity uniqueness — Function Spec v1 clarification

This document is a normative, language-neutral clarification of `beebox.function/v1` uniqueness semantics. It does not change the canonical JSON shape.

## `unique:true` domain

A field declared with `unique: true` is unique within one resolved semantic IdentityStore domain.

Within the same IdentityStore domain, the same field identity plus a semantically equal canonical value conflicts even when the identities are created by different logical function names.

```text
same IdentityStore domain
+ same field identity
+ same canonical value type
+ same canonical value
→ identity uniqueness conflict
```

Logical `function.name` is not part of the uniqueness namespace. A provider must not make two otherwise-conflicting values coexist merely because they were created through different logical signup function names.

Separate resolved IdentityStore domains are separate uniqueness namespaces. Function Spec v1 does not define tenant-, role-, auth-kind-, application-, or provider-specific partitioning inside one IdentityStore domain. Any future identity partitioning requires deliberate canonical semantics rather than a hidden provider rule.

Canonical value identity remains type-safe. For example, integer `1` and string `"1"` are not the same canonical value merely because a provider can render both as textual bytes.

The contract does not prescribe PostgreSQL indexes, advisory locks, table layouts, Redis keys, MongoDB indexes, or another provider mechanism.

## Versioning decision

This is a pre-release/pre-alpha clarification discovered while proving the first real provider. It keeps `beebox.function/v1`: no JSON field is added, existing definitions remain structurally valid, and there is no released compatibility boundary whose previously documented namespace would be reinterpreted. After a released consumer claims support for a Function Spec version, incompatible semantic changes require an explicit version decision.

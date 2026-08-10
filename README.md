# BeeBox

[English](#english) · [Tiếng Việt](#tiếng-việt)

> Status: pre-alpha foundation. `sdk/node` provides the first language-native Typed DSL/Manifest serialization surface and the first Runtime HTTP client. The Go Runtime executes maintained `beebox.auth.signup` including email OTP issuance/consumption, resolves PostgreSQL and Gmail SMTP providers, serves `beebox.invocation/v1` over `POST /invocations`, and now has an explicit self-hosted PostgreSQL migration CLI workflow. Redis, additional maintained functions/providers, additional language SDKs, Runtime authentication/idempotency, and production hardening remain future work.

---

## English

BeeBox is an open-source-first backend capability runtime. Developers declare reusable backend behavior directly in normal application code through language-native typed APIs, while BeeBox owns the maintained runtime behavior underneath.

### Core idea

Backend fields and function behavior belong in source code:

```ts
const signup = beebox.function(
  "signup",
  auth.signUp(),
  field.email("email").required().unique(),
  field.password("password").required().hash(hash.argon2id()),
  verify.emailOtp({ field: "email", ttl: "10m", maxAttempts: 5 }),
)
```

The TypeScript surface above declares canonical semantics only; it does not execute signup. Java, Go, Python, TypeScript, and future SDKs may use different idiomatic syntax, but they must represent the same BeeBox semantics.

```text
Language-native Typed DSL
        |
        v
Canonical Function Definition
(conforms to Function Spec)
        |
        v
Canonical BeeBox Manifest / IR
        |
        v
BeeBox Runtime (Go)
```

Function Spec, Capability Spec, and Protocol Spec remain distinct normative contracts. Manifest v1 is defined under `specs/protocol/v1/` and composes the existing Function and Capability contracts; it is not another name for those specs.

Infrastructure configuration stays outside business schemas. YAML and environment variables are reserved for runtime/provider configuration only:

```yaml
runtime:
  environment: ${BEEBOX_ENV}
  port: ${BEEBOX_PORT}

resources:
  database:
    driver: postgres
    url: ${DATABASE_URL}

  cache:
    driver: redis
    url: ${REDIS_URL}
```

**Rule:** source code defines **what** the backend does; YAML/ENV defines **where/how** infrastructure runs. Fields are never defined in YAML.

### Architecture

```text
Customer Application
        |
        v
    BeeBox SDK
        |
        v
Canonical BeeBox Manifest / IR
        |
        v
   BeeBox Runtime
        |
        v
     Functions
        |
        v
Semantic Capability Resolution
        |
        v
Provider Adapters
        |
        v
Customer Infrastructure
```

BeeBox Cloud is a separate control plane and must not sit on the hot path of self-hosted production requests.

Initial control-plane boundaries:

- Account Service
- Registry Service
- Entitlement Service
- Billing Service

### Repository

```text
beebox/
├── apps/
│   ├── runtime/
│   ├── registry-service/
│   ├── entitlement-service/
│   ├── account-service/
│   └── billing-service/
├── sdk/
│   ├── node/
│   ├── go/
│   ├── python/
│   └── java/
├── functions/
│   ├── auth/
│   ├── crud/
│   └── collaboration/
├── adapters/
│   ├── postgres/
│   ├── mysql/
│   ├── mongodb/
│   └── redis/
├── specs/
│   ├── function/
│   ├── capability/
│   └── protocol/
├── configs/
└── cli/
```

The Go code currently uses one root Go module. Service boundaries are deployable/runtime boundaries, not automatically Go module boundaries.

### Business model

BeeBox is intended to follow a free/open-source-core + paid managed-platform model:

- **BeeBox Core:** runtime, SDKs, typed DSL, CLI, core functions, basic adapters, local development, and self-hosting.
- **BeeBox Cloud:** managed runtime/deployment, private registry, team management, observability, migration/security management, governance, enterprise controls, and support.

Principle: **Free to build. Free to self-host. Pay when BeeBox helps operate, manage, secure, and scale production.**

> Licensing for the open-source core has not been selected yet. A license must be chosen before an official open-source release.

---

## Tiếng Việt

BeeBox là một backend capability runtime theo hướng open-source-first. Developer khai báo backend behavior có thể tái sử dụng trực tiếp trong source code bằng Typed API/DSL của chính programming language đang dùng, còn BeeBox chịu trách nhiệm cho runtime behavior được maintain phía dưới.

### Ý tưởng cốt lõi

Fields và function behavior nằm trong source code:

```java
var signup = beebox.function(
    "signup",
    auth.signUp(),
    field.email("email").required().unique(),
    field.password("password").required().hash(hash.argon2id()),
    verify.emailOtp()
        .field("email")
        .ttl(Duration.ofMinutes(10))
        .maxAttempts(5)
);
```

Java, Go, Python, TypeScript và các SDK sau này có thể có syntax khác nhau theo từng language, nhưng phải biểu diễn cùng BeeBox semantics. Hiện `sdk/node` là language SDK đầu tiên có declaration/serialization foundation và Runtime HTTP client; phần Java ở trên vẫn chỉ là ví dụ syntax tương lai.

```text
Language-native Typed DSL
        |
        v
Canonical Function Definition
(conforms to Function Spec)
        |
        v
Canonical BeeBox Manifest / IR
        |
        v
BeeBox Runtime (Go)
```

Function Spec, Capability Spec và Protocol Spec vẫn là các normative contract riêng biệt. Manifest v1 được định nghĩa trong `specs/protocol/v1/` và compose các Function/Capability contract hiện có; nó không phải tên khác của các spec đó.

Infrastructure configuration không chứa business schema. YAML và environment variables chỉ dùng cho runtime/provider configuration:

```yaml
runtime:
  environment: ${BEEBOX_ENV}
  port: ${BEEBOX_PORT}

resources:
  database:
    driver: postgres
    url: ${DATABASE_URL}

  cache:
    driver: redis
    url: ${REDIS_URL}
```

**Nguyên tắc:** source code định nghĩa backend **làm gì**; YAML/ENV định nghĩa infrastructure **chạy ở đâu/chạy như thế nào**. Không khai báo fields trong YAML.

### Kiến trúc

```text
Customer Application
        |
        v
    BeeBox SDK
        |
        v
Canonical BeeBox Manifest / IR
        |
        v
   BeeBox Runtime
        |
        v
     Functions
        |
        v
Semantic Capability Resolution
        |
        v
Provider Adapters
        |
        v
Customer Infrastructure
```

BeeBox Cloud là control plane riêng và không được nằm trên hot path của production request khi customer self-host.

Các control-plane boundaries ban đầu:

- Account Service
- Registry Service
- Entitlement Service
- Billing Service

### Cấu trúc repository

```text
beebox/
├── apps/
│   ├── runtime/
│   ├── registry-service/
│   ├── entitlement-service/
│   ├── account-service/
│   └── billing-service/
├── sdk/
│   ├── node/
│   ├── go/
│   ├── python/
│   └── java/
├── functions/
│   ├── auth/
│   ├── crud/
│   └── collaboration/
├── adapters/
│   ├── postgres/
│   ├── mysql/
│   ├── mongodb/
│   └── redis/
├── specs/
│   ├── function/
│   ├── capability/
│   └── protocol/
├── configs/
└── cli/
```

Go code hiện dùng một root Go module. Microservice/service boundary là deployable/runtime boundary, không bắt buộc phải là Go module boundary.

### Business model

BeeBox định hướng free/open-source core + paid managed platform:

- **BeeBox Core:** runtime, SDK, typed DSL, CLI, core functions, basic adapters, local development và self-hosting.
- **BeeBox Cloud:** managed runtime/deployment, private registry, team management, observability, migration/security management, governance, enterprise controls và support.

Nguyên tắc: **Free to build. Free to self-host. Pay when BeeBox helps operate, manage, secure, and scale production.**

> License cho open-source core chưa được chọn. Cần chốt license trước khi BeeBox có official open-source release.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { auth, beebox, crud, field, hash, verify } from "../dist/index.js";

function readJSON(relativePath) {
  return JSON.parse(readFileSync(new URL(relativePath, import.meta.url), "utf8"));
}

function assertDeepFrozenOwnGraph(value) {
  assert.equal(Object.isFrozen(value), true);
  for (const child of Object.values(value)) {
    if (child !== null && typeof child === "object") {
      assertDeepFrozenOwnGraph(child);
    }
  }
}

function canonicalSignup() {
  return beebox.function(
    "signup",
    auth.signUp(),
    field.id("id").uuidv7(),
    field.email("email").required().unique(),
    field.phone("phoneNumber").optional().unique(),
    field.password("password").required().minLength(12).hash(hash.argon2id()),
    field.enum("status", "pending_verification", "active", "suspended").default("pending_verification"),
    verify.emailOtp({ field: "email", ttl: "10m", maxAttempts: 5 }),
  );
}

function canonicalArticle() {
  return beebox.function(
    "article",
    crud.entity(),
    field.id("id").uuidv7(),
    field.string("title").required(),
  );
}

test("auth.signup DSL reproduces the checked-in canonical Function Definition and Manifest", () => {
  const signup = canonicalSignup();
  const { name: _name, ...standaloneDefinition } = signup.functionDefinition;
  assert.deepStrictEqual(
    standaloneDefinition,
    readJSON("../../../specs/function/v1/examples/auth-signup.json"),
  );

  assert.deepStrictEqual(
    beebox.manifest([signup]),
    readJSON("../../../specs/protocol/v1/examples/auth-signup-manifest.json"),
  );
});

test("CRUD DSL reproduces the checked-in canonical Manifest", () => {
  assert.deepStrictEqual(
    beebox.manifest([canonicalArticle()]),
    readJSON("../../../specs/protocol/v1/examples/crud-entity-manifest.json"),
  );
});

test("all explicit ID generation choices are preserved without fallback", () => {
  const choices = [
    ["uuidv7", () => field.id("id").uuidv7()],
    ["uuidv4", () => field.id("id").uuidv4()],
    ["ulid", () => field.id("id").ulid()],
  ];

  for (const [expected, buildID] of choices) {
    const declaration = beebox.function(`article-${expected}`, crud.entity(), buildID());
    assert.equal(declaration.functionDefinition.fields[0].generated.strategy, expected);
  }
});

test("all explicit password hash choices are preserved without fallback", () => {
  const choices = [
    ["argon2id", hash.argon2id],
    ["bcrypt", hash.bcrypt],
    ["scrypt", hash.scrypt],
  ];

  for (const [expected, chooseHash] of choices) {
    const declaration = beebox.function(
      `signup-${expected}`,
      auth.signUp(),
      field.password("password").required().hash(chooseHash()),
    );
    assert.equal(declaration.functionDefinition.fields[0].security.hash.algorithm, expected);
  }
});

test("maintained factory values require exact runtime provenance", () => {
  const forgedHash = {
    ...hash.argon2id(),
    algorithm: "md5",
  };
  assert.throws(
    () => field.password("password").required().hash(forgedHash),
    /unsupported password hash choice/,
  );

  const forgedKind = {
    ...auth.signUp(),
    kind: "beebox.unsupported",
  };
  assert.throws(
    () => beebox.function("forged-kind", forgedKind, field.string("title").required()),
    /explicit BeeBox function kind is required/,
  );

  const original = canonicalArticle();
  const forgedDeclaration = {
    ...original,
    requiredCapabilities: ["beebox.not-real"],
  };
  assert.throws(
    () => beebox.manifest([forgedDeclaration]),
    /Manifest contains an unsupported function declaration/,
  );
  assert.deepStrictEqual(
    beebox.manifest([original]),
    readJSON("../../../specs/protocol/v1/examples/crud-entity-manifest.json"),
  );
});

test("field and verification declarations require exact runtime provenance", () => {
  const sourceField = field.string("title").required();
  const forgedField = {
    ...sourceField,
    toCanonical() {
      return {
        name: "title",
        type: "boolean",
        required: false,
        generated: false,
        unique: false,
        sensitive: false,
        default: "yes",
      };
    },
  };
  assert.throws(
    () => beebox.function("forged-field", crud.entity(), forgedField),
    /unsupported function option/,
  );
  const genuineFieldDeclaration = beebox.function("genuine-field", crud.entity(), sourceField);
  assert.equal(genuineFieldDeclaration.functionDefinition.fields[0].type, "string");

  const sourceVerification = verify.emailOtp({ field: "email", ttl: "10m", maxAttempts: 5 });
  const forgedVerification = {
    ...sourceVerification,
    toCanonical() {
      return {
        method: "email_otp",
        field: "email",
        ttlSeconds: 0,
        maxAttempts: 0,
      };
    },
  };
  assert.throws(
    () =>
      beebox.function(
        "forged-verification",
        auth.signUp(),
        field.email("email").required(),
        forgedVerification,
      ),
    /unsupported function option/,
  );
  const genuineVerificationDeclaration = beebox.function(
    "genuine-verification",
    auth.signUp(),
    field.email("email").required(),
    sourceVerification,
  );
  assert.equal(genuineVerificationDeclaration.functionDefinition.verification.ttlSeconds, 600);
});

test("genuine field declarations keep immutable runtime semantics", () => {
  const declarations = [
    field.string("text").required().minLength(2),
    field.boolean("enabled").optional(),
    field.integer("count").optional(),
    field.id("callerId").optional(),
    field.id("generatedId").uuidv7(),
    field.id("unresolvedId"),
    field.password("password").required().hash(hash.argon2id()),
    field.enum("state", "draft", "published").optional(),
  ];

  for (const declaration of declarations) {
    assertDeepFrozenOwnGraph(declaration);
    assert.equal(Object.isFrozen(Object.getPrototypeOf(declaration)), true);
  }

  const title = field.string("title").required();
  const forgedCanonical = () => ({
    name: "title",
    type: "boolean",
    required: false,
    generated: false,
    unique: false,
    sensitive: false,
    default: "yes",
  });

  assert.throws(() => {
    title.toCanonical = forgedCanonical;
  }, TypeError);
  assert.throws(() => {
    Object.getPrototypeOf(title).toCanonical = forgedCanonical;
  }, TypeError);

  const ownedState = Object.values(title).find(
    (value) => value !== null && typeof value === "object",
  );
  assert.ok(ownedState);
  assert.throws(
    () => Object.defineProperty(ownedState, "tampered", { value: true }),
    TypeError,
  );

  const declaration = beebox.function("immutable-field", crud.entity(), title);
  assert.deepStrictEqual(declaration.functionDefinition.fields[0], {
    name: "title",
    type: "string",
    required: true,
    generated: false,
    unique: false,
    sensitive: false,
  });
});

test("genuine verification declarations keep immutable runtime semantics", () => {
  const verification = verify.emailOtp({ field: "email", ttl: "10m", maxAttempts: 5 });
  assertDeepFrozenOwnGraph(verification);
  assert.equal(Object.isFrozen(Object.getPrototypeOf(verification)), true);

  const forgedCanonical = () => ({
    method: "email_otp",
    field: "email",
    ttlSeconds: 0,
    maxAttempts: 0,
  });
  assert.throws(() => {
    verification.toCanonical = forgedCanonical;
  }, TypeError);
  assert.throws(() => {
    Object.getPrototypeOf(verification).toCanonical = forgedCanonical;
  }, TypeError);

  const ownedOptions = Object.values(verification).find(
    (value) => value !== null && typeof value === "object",
  );
  assert.ok(ownedOptions);
  assert.throws(
    () => Object.defineProperty(ownedOptions, "tampered", { value: true }),
    TypeError,
  );

  const declaration = beebox.function(
    "immutable-verification",
    auth.signUp(),
    field.email("email").required(),
    verification,
  );
  assert.deepStrictEqual(declaration.functionDefinition.verification, {
    method: "email_otp",
    field: "email",
    ttlSeconds: 600,
    maxAttempts: 5,
  });
});

test("Manifest serialization requires exact SDK provenance", () => {
  const manifest = beebox.manifest([canonicalArticle()]);
  assert.deepStrictEqual(
    JSON.parse(beebox.serialize(manifest)),
    readJSON("../../../specs/protocol/v1/examples/crud-entity-manifest.json"),
  );

  assert.throws(
    () =>
      beebox.serialize({
        manifestVersion: "beebox.manifest/v999",
        functions: [],
      }),
    /expected a Manifest created by beebox\.manifest\(\)/,
  );

  const forgedVersion = {
    ...manifest,
    manifestVersion: "beebox.manifest/v999",
  };
  assert.throws(
    () => beebox.serialize(forgedVersion),
    /expected a Manifest created by beebox\.manifest\(\)/,
  );

  const forgedFunctions = {
    ...manifest,
    functions: [],
  };
  assert.throws(
    () => beebox.serialize(forgedFunctions),
    /expected a Manifest created by beebox\.manifest\(\)/,
  );
});

test("capability requirements are derived from concrete maintained semantics", () => {
  const withVerification = canonicalSignup();
  assert.deepStrictEqual(withVerification.requiredCapabilities, [
    "beebox.store.identity",
    "beebox.store.credential",
    "beebox.store.verification",
    "beebox.email.sender",
    "beebox.transaction",
  ]);

  const withoutVerification = beebox.function(
    "signup-without-verification",
    auth.signUp(),
    field.id("id").uuidv7(),
    field.email("email").required().unique(),
    field.password("password").required().hash(hash.argon2id()),
  );
  assert.deepStrictEqual(withoutVerification.requiredCapabilities, [
    "beebox.store.identity",
    "beebox.store.credential",
    "beebox.transaction",
  ]);
  assert.deepStrictEqual(canonicalArticle().requiredCapabilities, ["beebox.store.entity"]);
});

test("builders are immutable and branching does not mutate earlier declarations", () => {
  const base = field.string("title");
  const required = beebox.function("required-title", crud.entity(), base.required());
  const optional = beebox.function("optional-title", crud.entity(), base.optional());

  assert.equal(required.functionDefinition.fields[0].required, true);
  assert.equal(optional.functionDefinition.fields[0].required, false);
  assert.throws(() => beebox.function("unresolved-title", crud.entity(), base), /requiredness is unresolved/);
});

test("verification declarations snapshot caller-owned options", () => {
  const options = {
    field: "email",
    ttl: "10m",
    maxAttempts: 5,
  };
  const verification = verify.emailOtp(options);

  options.field = "changedEmail";
  options.ttl = "20m";
  options.maxAttempts = 20;

  const declaration = beebox.function(
    "verification-snapshot",
    auth.signUp(),
    field.email("email").required(),
    field.email("changedEmail").optional(),
    verification,
  );

  assert.deepStrictEqual(declaration.functionDefinition.verification, {
    method: "email_otp",
    field: "email",
    ttlSeconds: 600,
    maxAttempts: 5,
  });
});

test("valid scalar defaults preserve canonical runtime types", () => {
  const declaration = beebox.function(
    "scalar-defaults",
    crud.entity(),
    field.boolean("enabled").default(true),
    field.timestamp("createdAt").default("2026-08-09T00:00:00Z"),
  );

  assert.equal(declaration.functionDefinition.fields[0].default, true);
  assert.equal(declaration.functionDefinition.fields[1].default, "2026-08-09T00:00:00Z");
});

test("plain JavaScript runtime boundaries reject values that violate canonical types", () => {
  assert.throws(
    () => field.boolean("enabled").default("yes"),
    /field "enabled": default must be a boolean/,
  );
  assert.throws(
    () => field.timestamp("createdAt").default(123),
    /field "createdAt": default must be a string/,
  );
  assert.throws(
    () => field.enum("state", 1),
    /field "state": enum values must be non-empty strings/,
  );
  assert.throws(
    () => field.enum("state", "active", null),
    /field "state": enum values must be non-empty strings/,
  );
  assert.throws(
    () => field.enum("state", "active").default(1),
    /field "state": enum default must be a string/,
  );
  assert.throws(
    () => beebox.function(null, crud.entity(), field.string("title").required()),
    /function logical name: expected a string/,
  );
  assert.throws(
    () => field.string(null),
    /field name: expected a string/,
  );
  assert.throws(
    () => verify.emailOtp({ field: null, ttl: "10m", maxAttempts: 5 }),
    /verification field: expected a string/,
  );
  assert.throws(
    () => field.string("label").default(123),
    /field "label": default must be a string/,
  );
  assert.throws(
    () => field.email("email").default(false),
    /field "email": default must be a string/,
  );
  assert.throws(
    () => field.phone("phone").default({}),
    /field "phone": default must be a string/,
  );
  assert.throws(
    () => field.id("id").default(123),
    /field "id": default must be a string/,
  );
  assert.throws(
    () => field.id("id").optional().default(123),
    /field "id": default must be a string/,
  );
});

test("BeeBox invariants are normalized without redundant developer knobs", () => {
  const signup = canonicalSignup();
  const fields = Object.fromEntries(signup.functionDefinition.fields.map((value) => [value.name, value]));

  assert.deepStrictEqual(fields.id, {
    name: "id",
    type: "id",
    required: false,
    generated: { strategy: "uuidv7" },
    unique: true,
    sensitive: false,
  });
  assert.equal(fields.email.sensitive, true);
  assert.equal(fields.phoneNumber.sensitive, true);
  assert.equal(fields.password.generated, false);
  assert.equal(fields.password.unique, false);
  assert.equal(fields.password.sensitive, true);
});

test("all current semantic field constructors reduce to language-neutral data", () => {
  const declaration = beebox.function(
    "field-types",
    crud.entity(),
    field.id("id").uuidv4(),
    field.email("email").optional(),
    field.phone("phone").optional(),
    field.string("label").required(),
    field.boolean("enabled").default(true),
    field.integer("revision").default(3),
    field.enum("state", "draft", "published").default("draft"),
    field.timestamp("publishedAt").optional(),
  );
  assert.deepStrictEqual(
    declaration.functionDefinition.fields.map((value) => value.type),
    ["id", "email", "phone", "string", "boolean", "integer", "enum", "timestamp"],
  );
});

test("exact canonical integers can exceed JavaScript safe integer range", () => {
  const declaration = beebox.function(
    "large-integer",
    crud.entity(),
    field.id("id").uuidv7(),
    field.integer("revision").default(9007199254740993n),
  );
  const manifest = beebox.manifest([declaration]);
  const json = beebox.serialize(manifest);
  assert.match(json, /"default":9007199254740993(?:[,}])/);
  assert.doesNotMatch(json, /9007199254740992/);
});

test("duration normalization is exact and deliberately small", () => {
  const signup = canonicalSignup();
  assert.equal(signup.functionDefinition.verification.ttlSeconds, 600);

  assert.throws(
    () =>
      beebox.function(
        "fractional-ttl",
        auth.signUp(),
        field.email("email").required(),
        verify.emailOtp({ field: "email", ttl: "1.5m", maxAttempts: 5 }),
      ),
    /must be a positive whole duration/,
  );
  assert.throws(
    () =>
      beebox.function(
        "zero-ttl",
        auth.signUp(),
        field.email("email").required(),
        verify.emailOtp({ field: "email", ttl: "0m", maxAttempts: 5 }),
      ),
    /verification\.ttl must be positive/,
  );

  const coercibleDuration = {
    toString() {
      return "10m";
    },
  };
  assert.throws(
    () =>
      beebox.function(
        "coercible-ttl",
        auth.signUp(),
        field.email("email").required(),
        verify.emailOtp({ field: "email", ttl: coercibleDuration, maxAttempts: 5 }),
      ),
    /verification\.ttl must be a string duration/,
  );
});

test("invalid declarations fail locally with developer-facing context", () => {
  assert.throws(
    () => beebox.function("missing-id-choice", crud.entity(), field.id("id")),
    /function "missing-id-choice": field "id": ID semantics are unresolved/,
  );
  assert.throws(
    () =>
      beebox.function(
        "missing-hash",
        auth.signUp(),
        field.password("password").required(),
      ),
    /function "missing-hash": field "password": hash strategy is required/,
  );
  assert.throws(
    () => field.enum("status", "pending", "active").default("archived"),
    /enum default "archived" is not in enum values/,
  );
  assert.throws(
    () =>
      beebox.function(
        "duplicate-fields",
        crud.entity(),
        field.string("title").required(),
        field.string("title").optional(),
      ),
    /duplicate field name "title"/,
  );
  assert.throws(
    () =>
      beebox.function(
        "bad-min-max",
        crud.entity(),
        field.string("title").required().minLength(20).maxLength(10),
      ),
    /validation\.minLength 20 exceeds validation\.maxLength 10/,
  );
  assert.throws(
    () =>
      beebox.function(
        "bad-otp-target",
        auth.signUp(),
        field.string("email").required(),
        verify.emailOtp({ field: "email", ttl: "10m", maxAttempts: 5 }),
      ),
    /must reference an email field/,
  );
  assert.throws(
    () =>
      beebox.function(
        "missing-otp-target",
        auth.signUp(),
        field.email("otherEmail").required(),
        verify.emailOtp({ field: "email", ttl: "10m", maxAttempts: 5 }),
      ),
    /does not reference a declared field/,
  );
  assert.throws(
    () =>
      beebox.function(
        "crud-verification",
        crud.entity(),
        field.email("email").required(),
        verify.emailOtp({ field: "email", ttl: "10m", maxAttempts: 5 }),
      ),
    /verification is not supported for this function kind/,
  );
  assert.throws(
    () => field.password("password").required().hash({ algorithm: "md5" }),
    /unsupported password hash choice/,
  );
  assert.throws(
    () => beebox.function("unsupported-option", crud.entity(), field.string("title").required(), {}),
    /unsupported function option/,
  );
});

test("Manifest construction rejects duplicate logical identities", () => {
  const first = beebox.function("same-name", crud.entity(), field.string("title").required());
  const second = beebox.function("same-name", crud.entity(), field.string("other").required());
  assert.throws(() => beebox.manifest([first, second]), /duplicate logical function name "same-name"/);
});

test("canonical declaration and Manifest objects are frozen snapshots", () => {
  const declaration = canonicalSignup();
  const manifest = beebox.manifest([declaration]);
  assert.equal(Object.isFrozen(declaration), true);
  assert.equal(Object.isFrozen(declaration.functionDefinition), true);
  assert.equal(Object.isFrozen(declaration.functionDefinition.fields), true);
  assert.equal(Object.isFrozen(manifest), true);
  assert.equal(Object.isFrozen(manifest.functions), true);
});

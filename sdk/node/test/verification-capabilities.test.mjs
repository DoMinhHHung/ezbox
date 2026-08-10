import assert from "node:assert/strict";
import test from "node:test";

import { auth, beebox, field, verify } from "../dist/index.js";

test("passwordless email OTP signup requires the atomic verification lifecycle", () => {
  const signup = beebox.function(
    "passwordless-verified-signup",
    auth.signUp(),
    field.id("id").uuidv7(),
    field.email("email").required().unique(),
    verify.emailOtp({ field: "email", ttl: "10m", maxAttempts: 5 }),
  );

  assert.deepStrictEqual(signup.requiredCapabilities, [
    "beebox.store.identity",
    "beebox.store.verification",
    "beebox.email.sender",
    "beebox.transaction",
  ]);
});

test("signup without verification does not infer a verification lifecycle", () => {
  const signup = beebox.function(
    "passwordless-unverified-signup",
    auth.signUp(),
    field.id("id").uuidv7(),
    field.email("email").required().unique(),
    field.enum("status", "pending_verification", "active").default("pending_verification"),
  );

  assert.deepStrictEqual(signup.requiredCapabilities, ["beebox.store.identity"]);
});

test("email OTP attempt budget must be positive", () => {
  assert.throws(
    () =>
      beebox.function(
        "zero-attempts",
        auth.signUp(),
        field.email("email").required(),
        verify.emailOtp({ field: "email", ttl: "10m", maxAttempts: 0 }),
      ),
    /verification\.maxAttempts must be positive/,
  );
});

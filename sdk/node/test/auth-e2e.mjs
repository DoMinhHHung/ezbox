import { readFileSync, writeFileSync } from "node:fs";

import {
  auth,
  beebox,
  BeeBoxInvocationError,
  field,
  hash,
  verify,
} from "../dist/index.js";

const signup = beebox.function(
  "auth-e2e-signup",
  auth.signUp(),
  field.id("id").uuidv7(),
  field.email("email").required().unique(),
  field.password("password").required().minLength(12).hash(hash.argon2id()),
  verify.emailOtp({ field: "email", ttl: "10m", maxAttempts: 3 }),
);

function readStdin() {
  return readFileSync(0, "utf8").trim();
}

function writeJSON(value) {
  process.stdout.write(`${JSON.stringify(value)}\n`);
}

const [mode, first, second] = process.argv.slice(2);

switch (mode) {
  case "emit": {
    if (!first) {
      throw new Error("auth E2E emit requires an output path");
    }
    writeFileSync(first, `${beebox.serialize(beebox.manifest([signup]), 2)}\n`, "utf8");
    break;
  }
  case "signup": {
    if (!first) {
      throw new Error("auth E2E signup requires a Runtime URL");
    }
    let input;
    try {
      input = JSON.parse(readStdin());
    } catch {
      throw new Error("auth E2E signup input is invalid");
    }
    try {
      const result = await beebox.runtime({ url: first }).invoke(signup, input);
      if (typeof result.identity.id !== "string" || result.identity.id.length === 0) {
        throw new Error("auth E2E signup result is missing generated identity id");
      }
      if (
        Object.hasOwn(result.identity, "email") ||
        Object.hasOwn(result.identity, "password") ||
        Object.hasOwn(result.identity, "provider") ||
        Object.hasOwn(result.identity, "providerId") ||
        Object.hasOwn(result.identity, "identityRef")
      ) {
        throw new Error("auth E2E signup public result contains forbidden internal or sensitive identity data");
      }
      if (typeof result.verification?.challengeId !== "string" || result.verification.challengeId.length === 0) {
        throw new Error("auth E2E signup result is missing verification challenge correlation");
      }
      writeJSON({ identityId: result.identity.id, challengeId: result.verification.challengeId });
    } catch (error) {
      if (error instanceof BeeBoxInvocationError) {
        throw new Error(`auth E2E signup returned semantic failure ${error.code}`);
      }
      throw error;
    }
    break;
  }
  case "verify": {
    if (!first || !second) {
      throw new Error("auth E2E verify requires a Runtime URL and challenge id");
    }
    const candidate = readStdin();
    try {
      const result = await beebox.runtime({ url: first }).verifyEmailOtp(signup, {
        challengeId: second,
        candidate,
      });
      writeJSON({ ok: true, challengeId: result.challengeId });
    } catch (error) {
      if (error instanceof BeeBoxInvocationError) {
        writeJSON({ ok: false, code: error.code });
        break;
      }
      throw new Error("auth E2E verification transport failed");
    }
    break;
  }
  default:
    throw new Error(`unknown auth E2E helper mode ${JSON.stringify(mode)}`);
}

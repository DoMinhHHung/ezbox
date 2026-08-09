import { writeFileSync } from "node:fs";

import { auth, beebox, crud, field, hash, verify } from "../dist/index.js";

const output = process.argv[2];
if (!output) {
  throw new Error("usage: node test/emit-runtime-manifest.mjs <output-path>");
}

const signup = beebox.function(
  "signup",
  auth.signUp(),
  field.id("id").uuidv7(),
  field.email("email").required().unique(),
  field.phone("phoneNumber").optional().unique(),
  field.password("password").required().minLength(12).hash(hash.argon2id()),
  field.enum("status", "pending_verification", "active", "suspended").default("pending_verification"),
  verify.emailOtp({ field: "email", ttl: "10m", maxAttempts: 5 }),
);

const article = beebox.function(
  "article",
  crud.entity(),
  field.id("id").uuidv7(),
  field.string("title").required(),
);

writeFileSync(output, `${beebox.serialize(beebox.manifest([signup, article]), 2)}\n`, "utf8");

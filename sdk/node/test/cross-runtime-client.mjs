import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";

import { auth, beebox, field } from "../dist/index.js";

const signup = beebox.function(
  "runtime-client-signup",
  auth.signUp(),
  field.id("id").uuidv7(),
  field.integer("revision").required(),
);

const [mode, value] = process.argv.slice(2);

switch (mode) {
  case "emit": {
    if (!value) {
      throw new Error("cross-runtime client emit requires an output path");
    }
    writeFileSync(value, `${beebox.serialize(beebox.manifest([signup]), 2)}\n`, "utf8");
    break;
  }
  case "invoke": {
    if (!value) {
      throw new Error("cross-runtime client invoke requires a Runtime URL");
    }
    const exact = 900719925474099312345678901234567890n;
    const result = await beebox.runtime({ url: value }).invoke(signup, { revision: exact });
    assert.equal(typeof result.identity.id, "string");
    assert.equal(result.identity.revision, exact);
    assert.equal(typeof result.identity.revision, "bigint");
    break;
  }
  default:
    throw new Error(`unknown cross-runtime client mode ${JSON.stringify(mode)}`);
}

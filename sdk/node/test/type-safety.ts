import { auth, beebox, field, hash, verify } from "../src/index.js";

const generatedID = field.id("id").uuidv7();
// @ts-expect-error generated IDs are not caller-required fields
generatedID.required();
// @ts-expect-error generated IDs cannot accept caller defaults
generatedID.default("caller-value");

const password = field.password("password").required().hash(hash.argon2id());
// @ts-expect-error password uniqueness is a BeeBox invariant, not a developer knob
password.unique();
// @ts-expect-error password defaults are forbidden
password.default("secret");

const email = field.email("email").required();
// @ts-expect-error hashing belongs only to password fields
email.hash(hash.bcrypt());

const status = field.enum("status", "pending", "active");
status.default("pending");
// @ts-expect-error enum defaults are constrained to declared values
status.default("archived");

verify.emailOtp({ field: "email", ttl: "10m", maxAttempts: 5 });
// @ts-expect-error fractional duration spellings are not part of the typed duration surface
verify.emailOtp({ field: "email", ttl: "1.5m", maxAttempts: 5 });

beebox.function("signup", auth.signUp(), field.string("displayName").required());
// @ts-expect-error logical function identity must be explicit and cannot be inferred from a variable name
beebox.function(auth.signUp(), field.string("displayName").required());

// All current finite choices are present on the typed surface.
field.id("id").uuidv4();
field.id("id").ulid();
field.password("password").required().hash(hash.bcrypt());
field.password("password").required().hash(hash.scrypt());

// @ts-expect-error unsupported ID strategies are not arbitrary strings/methods
field.id("id").uuidv8();

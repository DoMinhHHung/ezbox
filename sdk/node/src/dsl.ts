import {
  canonicalInteger,
  deepFreeze,
  normalizeIntegerInput,
  type CanonicalVerification,
  type FunctionKindID,
  type PasswordHashAlgorithm,
} from "./canonical.js";
import type { IntegerInput } from "./field.js";
import {
  FUNCTION_KIND,
  HASH_CHOICE,
  VERIFICATION_DECLARATION,
  registerFunctionKindDeclaration,
  registerHashChoice,
  registerVerificationDeclaration,
  type BuildContext,
  type FunctionKindDeclaration,
  type HashChoice,
  type VerificationDeclaration,
} from "./internal.js";

export { field } from "./field.js";
export type { IntegerInput } from "./field.js";
export {
  isFieldDeclaration,
  isFunctionKindDeclaration,
  isVerificationDeclaration,
} from "./internal.js";
export type {
  BuildContext,
  FieldDeclaration,
  FunctionKindDeclaration,
  HashChoice,
  VerificationDeclaration,
} from "./internal.js";

export type Duration = `${bigint}${"s" | "m" | "h"}`;

class EmailOTPDeclaration implements VerificationDeclaration {
  readonly [VERIFICATION_DECLARATION] = registerVerificationDeclaration(this);

  constructor(
    private readonly options: {
      readonly field: string;
      readonly ttl: string;
      readonly maxAttempts: IntegerInput;
    },
  ) {
    deepFreeze(this);
  }

  toCanonical(context: BuildContext): CanonicalVerification {
    const ttlSeconds = parseDurationSeconds(this.options.ttl, context.functionName);
    const maxAttempts = normalizeIntegerInput(
      this.options.maxAttempts,
      `function ${JSON.stringify(context.functionName)}: verification.maxAttempts`,
    );
    if (maxAttempts <= 0n) {
      throw new Error(`function ${JSON.stringify(context.functionName)}: verification.maxAttempts must be positive`);
    }
    return deepFreeze({
      method: "email_otp",
      field: this.options.field,
      ttlSeconds: canonicalInteger(ttlSeconds),
      maxAttempts: canonicalInteger(maxAttempts),
    });
  }
}

Object.freeze(EmailOTPDeclaration.prototype);

function validateVerificationField(name: string): void {
  if (typeof name !== "string") {
    throw new Error("verification field: expected a string");
  }
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
    throw new Error(`verification field ${JSON.stringify(name)}: invalid canonical field name`);
  }
}

function parseDurationSeconds(value: string, functionName: string): bigint {
  if (typeof value !== "string") {
    throw new Error(`function ${JSON.stringify(functionName)}: verification.ttl must be a string duration`);
  }
  const match = /^([0-9]+)(s|m|h)$/.exec(value);
  if (match === null) {
    throw new Error(
      `function ${JSON.stringify(functionName)}: verification.ttl ${JSON.stringify(value)} must be a positive whole duration using s, m, or h`,
    );
  }
  const amountText = match[1];
  const unit = match[2];
  if (amountText === undefined || unit === undefined) {
    throw new Error(`function ${JSON.stringify(functionName)}: verification.ttl has invalid duration structure`);
  }
  const amount = BigInt(amountText);
  if (amount <= 0n) {
    throw new Error(`function ${JSON.stringify(functionName)}: verification.ttl must be positive`);
  }
  const multiplier = unit === "h" ? 3600n : unit === "m" ? 60n : 1n;
  return amount * multiplier;
}

function makeKind<K extends FunctionKindID>(kind: K): FunctionKindDeclaration<K> {
  const declaration = deepFreeze({ [FUNCTION_KIND]: true as const, kind }) as FunctionKindDeclaration<K>;
  return registerFunctionKindDeclaration(declaration);
}

function makeHash(algorithm: PasswordHashAlgorithm): HashChoice {
  const choice = deepFreeze({ [HASH_CHOICE]: true as const, algorithm }) as HashChoice;
  return registerHashChoice(choice);
}

export const auth = Object.freeze({
  signUp(): FunctionKindDeclaration<"beebox.auth.signup"> {
    return makeKind("beebox.auth.signup");
  },
});

export const crud = Object.freeze({
  entity(): FunctionKindDeclaration<"beebox.crud.entity"> {
    return makeKind("beebox.crud.entity");
  },
});

export const hash = Object.freeze({
  argon2id(): HashChoice {
    return makeHash("argon2id");
  },
  bcrypt(): HashChoice {
    return makeHash("bcrypt");
  },
  scrypt(): HashChoice {
    return makeHash("scrypt");
  },
});

export const verify = Object.freeze({
  emailOtp(options: {
    readonly field: string;
    readonly ttl: Duration;
    readonly maxAttempts: IntegerInput;
  }): VerificationDeclaration {
    validateVerificationField(options.field);
    return new EmailOTPDeclaration({
      field: options.field,
      ttl: options.ttl,
      maxAttempts: options.maxAttempts,
    });
  },
});

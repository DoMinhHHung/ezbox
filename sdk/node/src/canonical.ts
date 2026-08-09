export const FUNCTION_SPEC_VERSION = "beebox.function/v1" as const;
export const CAPABILITY_SPEC_VERSION = "beebox.capability/v1" as const;
export const MANIFEST_VERSION = "beebox.manifest/v1" as const;

export type SemanticFieldType =
  | "id"
  | "email"
  | "phone"
  | "password"
  | "string"
  | "boolean"
  | "integer"
  | "enum"
  | "timestamp";

export type IDGenerationStrategy = "uuidv7" | "uuidv4" | "ulid";
export type PasswordHashAlgorithm = "argon2id" | "bcrypt" | "scrypt";
export type FunctionKindID = "beebox.auth.signup" | "beebox.crud.entity";

export type CapabilityID =
  | "beebox.store.identity"
  | "beebox.store.credential"
  | "beebox.store.verification"
  | "beebox.store.entity"
  | "beebox.email.sender"
  | "beebox.transaction";

// JavaScript number cannot represent every JSON integer exactly. The SDK keeps
// exact larger values as bigint until the explicit JSON serialization boundary.
export type CanonicalIntegerValue = number | bigint;

export interface CanonicalValidation {
  readonly minLength?: CanonicalIntegerValue;
  readonly maxLength?: CanonicalIntegerValue;
}

export interface CanonicalEnumDefinition {
  readonly values: readonly string[];
}

export interface CanonicalSecurity {
  readonly hash: {
    readonly algorithm: PasswordHashAlgorithm;
  };
}

export interface CanonicalGeneratedID {
  readonly strategy: IDGenerationStrategy;
}

export interface CanonicalField {
  readonly name: string;
  readonly type: SemanticFieldType;
  readonly required: boolean;
  readonly generated: false | CanonicalGeneratedID;
  readonly unique: boolean;
  readonly sensitive: boolean;
  readonly default?: string | boolean | CanonicalIntegerValue;
  readonly enum?: CanonicalEnumDefinition;
  readonly validation?: CanonicalValidation;
  readonly security?: CanonicalSecurity;
}

export interface CanonicalVerification {
  readonly method: "email_otp";
  readonly field: string;
  readonly ttlSeconds: CanonicalIntegerValue;
  readonly maxAttempts: CanonicalIntegerValue;
}

export interface CanonicalFunctionDefinition {
  readonly specVersion: typeof FUNCTION_SPEC_VERSION;
  readonly kind: FunctionKindID;
  readonly name: string;
  readonly fields: readonly CanonicalField[];
  readonly verification?: CanonicalVerification;
}

export interface CanonicalFunctionRequirements {
  readonly specVersion: typeof CAPABILITY_SPEC_VERSION;
  readonly functionDefinition: CanonicalFunctionDefinition;
  readonly requires: readonly CapabilityID[];
}

export interface CanonicalManifest {
  readonly manifestVersion: typeof MANIFEST_VERSION;
  readonly functions: readonly CanonicalFunctionRequirements[];
}

const MAX_SAFE_INTEGER = BigInt(Number.MAX_SAFE_INTEGER);
const MIN_SAFE_INTEGER = BigInt(Number.MIN_SAFE_INTEGER);

export function normalizeIntegerInput(
  value: number | bigint,
  context: string,
): bigint {
  if (typeof value === "bigint") {
    return value;
  }
  if (!Number.isFinite(value) || !Number.isInteger(value)) {
    throw new Error(`${context}: expected a whole integer`);
  }
  if (!Number.isSafeInteger(value)) {
    throw new Error(`${context}: unsafe JavaScript number; use bigint for exact integer semantics`);
  }
  return BigInt(value);
}

export function canonicalInteger(value: bigint): CanonicalIntegerValue {
  if (value <= MAX_SAFE_INTEGER && value >= MIN_SAFE_INTEGER) {
    return Number(value);
  }
  return value;
}

export function compareCanonicalIntegers(
  left: CanonicalIntegerValue,
  right: CanonicalIntegerValue,
): number {
  const leftValue = typeof left === "bigint" ? left : BigInt(left);
  const rightValue = typeof right === "bigint" ? right : BigInt(right);
  if (leftValue < rightValue) {
    return -1;
  }
  if (leftValue > rightValue) {
    return 1;
  }
  return 0;
}

export function deepFreeze<T>(value: T): Readonly<T> {
  if (value !== null && typeof value === "object" && !Object.isFrozen(value)) {
    for (const child of Object.values(value as Record<string, unknown>)) {
      deepFreeze(child);
    }
    Object.freeze(value);
  }
  return value;
}

type JSONWithRawJSON = typeof JSON & {
  rawJSON?: (text: string) => unknown;
};

export function serializeCanonical(manifest: CanonicalManifest, space?: number): string {
  const rawJSON = (JSON as JSONWithRawJSON).rawJSON;
  const json = JSON.stringify(
    manifest,
    (_key: string, value: unknown): unknown => {
      if (typeof value !== "bigint") {
        return value;
      }
      if (rawJSON === undefined) {
        throw new Error(
          "serialize Manifest: this JavaScript runtime cannot emit exact bigint JSON numbers; JSON.rawJSON support is required",
        );
      }
      return rawJSON(value.toString());
    },
    space,
  );
  if (json === undefined) {
    throw new Error("serialize Manifest: canonical Manifest could not be serialized");
  }
  return json;
}

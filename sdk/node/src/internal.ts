import type {
  CanonicalField,
  CanonicalVerification,
  FunctionKindID,
  PasswordHashAlgorithm,
} from "./canonical.js";

export const FIELD_DECLARATION = Symbol("beebox.field");
export const VERIFICATION_DECLARATION = Symbol("beebox.verification");
export const FUNCTION_KIND = Symbol("beebox.function-kind");
export const HASH_CHOICE = Symbol("beebox.hash-choice");

export interface BuildContext {
  readonly functionName: string;
}

export interface FieldDeclaration {
  readonly [FIELD_DECLARATION]: true;
  toCanonical(context: BuildContext): CanonicalField;
}

export interface VerificationDeclaration {
  readonly [VERIFICATION_DECLARATION]: true;
  toCanonical(context: BuildContext): CanonicalVerification;
}

export interface FunctionKindDeclaration<K extends FunctionKindID = FunctionKindID> {
  readonly [FUNCTION_KIND]: true;
  readonly kind: K;
}

export interface HashChoice {
  readonly [HASH_CHOICE]: true;
  readonly algorithm: PasswordHashAlgorithm;
}

export function isFieldDeclaration(value: unknown): value is FieldDeclaration {
  return typeof value === "object" && value !== null && FIELD_DECLARATION in value;
}

export function isVerificationDeclaration(value: unknown): value is VerificationDeclaration {
  return typeof value === "object" && value !== null && VERIFICATION_DECLARATION in value;
}

export function isFunctionKindDeclaration(value: unknown): value is FunctionKindDeclaration {
  return typeof value === "object" && value !== null && FUNCTION_KIND in value;
}

export function isHashChoice(value: unknown): value is HashChoice {
  return typeof value === "object" && value !== null && HASH_CHOICE in value;
}

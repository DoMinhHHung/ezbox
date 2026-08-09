import {
  canonicalInteger,
  compareCanonicalIntegers,
  deepFreeze,
  normalizeIntegerInput,
  type CanonicalField,
  type CanonicalIntegerValue,
  type CanonicalValidation,
  type CanonicalVerification,
  type FunctionKindID,
  type IDGenerationStrategy,
  type PasswordHashAlgorithm,
} from "./canonical.js";

const FIELD_DECLARATION = Symbol("beebox.field");
const VERIFICATION_DECLARATION = Symbol("beebox.verification");
const FUNCTION_KIND = Symbol("beebox.function-kind");
const HASH_CHOICE = Symbol("beebox.hash-choice");

export type IntegerInput = number | bigint;
export type Duration = `${bigint}${"s" | "m" | "h"}`;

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

function validateFieldName(name: string): void {
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
    throw new Error(`field ${JSON.stringify(name)}: invalid canonical field name`);
  }
}

function fieldError(functionName: string, fieldName: string, message: string): Error {
  return new Error(`function ${JSON.stringify(functionName)}: field ${JSON.stringify(fieldName)}: ${message}`);
}

interface ValidationState {
  readonly minLength: bigint | undefined;
  readonly maxLength: bigint | undefined;
}

function emptyValidation(): ValidationState {
  return { minLength: undefined, maxLength: undefined };
}

function buildValidation(
  context: BuildContext,
  fieldName: string,
  validation: ValidationState,
): CanonicalValidation | undefined {
  if (validation.minLength !== undefined && validation.minLength < 0n) {
    throw fieldError(context.functionName, fieldName, "validation.minLength must be non-negative");
  }
  if (validation.maxLength !== undefined && validation.maxLength < 0n) {
    throw fieldError(context.functionName, fieldName, "validation.maxLength must be non-negative");
  }

  const minLength =
    validation.minLength === undefined ? undefined : canonicalInteger(validation.minLength);
  const maxLength =
    validation.maxLength === undefined ? undefined : canonicalInteger(validation.maxLength);

  if (
    minLength !== undefined &&
    maxLength !== undefined &&
    compareCanonicalIntegers(minLength, maxLength) > 0
  ) {
    throw fieldError(
      context.functionName,
      fieldName,
      `validation.minLength ${String(minLength)} exceeds validation.maxLength ${String(maxLength)}`,
    );
  }

  if (minLength === undefined && maxLength === undefined) {
    return undefined;
  }
  return deepFreeze({
    ...(minLength === undefined ? {} : { minLength }),
    ...(maxLength === undefined ? {} : { maxLength }),
  });
}

interface CommonState {
  readonly name: string;
  readonly required: boolean | undefined;
  readonly unique: boolean;
  readonly sensitive: boolean;
  readonly hasDefault: boolean;
}

function requireRequiredness(context: BuildContext, state: CommonState): boolean {
  if (state.required === undefined) {
    throw fieldError(
      context.functionName,
      state.name,
      "requiredness is unresolved; call required(), optional(), or declare a default/generation strategy",
    );
  }
  return state.required;
}

class TextFieldBuilder implements FieldDeclaration {
  readonly [FIELD_DECLARATION] = true as const;

  constructor(
    private readonly type: "email" | "phone" | "string",
    private readonly state: CommonState,
    private readonly validation: ValidationState,
    private readonly defaultValue: string | undefined,
  ) {}

  required(): TextFieldBuilder {
    if (this.state.hasDefault) {
      throw new Error(`field ${JSON.stringify(this.state.name)}: a field with a default cannot be required`);
    }
    return new TextFieldBuilder(this.type, { ...this.state, required: true }, this.validation, this.defaultValue);
  }

  optional(): TextFieldBuilder {
    return new TextFieldBuilder(this.type, { ...this.state, required: false }, this.validation, this.defaultValue);
  }

  unique(): TextFieldBuilder {
    return new TextFieldBuilder(this.type, { ...this.state, unique: true }, this.validation, this.defaultValue);
  }

  sensitive(): TextFieldBuilder {
    return new TextFieldBuilder(this.type, { ...this.state, sensitive: true }, this.validation, this.defaultValue);
  }

  minLength(value: IntegerInput): TextFieldBuilder {
    return new TextFieldBuilder(
      this.type,
      this.state,
      { ...this.validation, minLength: normalizeIntegerInput(value, `field ${JSON.stringify(this.state.name)} minLength`) },
      this.defaultValue,
    );
  }

  maxLength(value: IntegerInput): TextFieldBuilder {
    return new TextFieldBuilder(
      this.type,
      this.state,
      { ...this.validation, maxLength: normalizeIntegerInput(value, `field ${JSON.stringify(this.state.name)} maxLength`) },
      this.defaultValue,
    );
  }

  default(value: string): TextFieldBuilder {
    if (this.state.required === true) {
      throw new Error(`field ${JSON.stringify(this.state.name)}: a required field cannot have a default`);
    }
    return new TextFieldBuilder(
      this.type,
      { ...this.state, required: false, hasDefault: true },
      this.validation,
      value,
    );
  }

  toCanonical(context: BuildContext): CanonicalField {
    const required = requireRequiredness(context, this.state);
    const validation = buildValidation(context, this.state.name, this.validation);
    const sensitive = this.type === "email" || this.type === "phone" ? true : this.state.sensitive;

    return deepFreeze({
      name: this.state.name,
      type: this.type,
      required,
      generated: false,
      unique: this.state.unique,
      sensitive,
      ...(this.state.hasDefault ? { default: this.defaultValue as string } : {}),
      ...(validation === undefined ? {} : { validation }),
    });
  }
}

interface ScalarState<T> extends CommonState {
  readonly defaultValue: T | undefined;
}

class ScalarFieldBuilder<T extends "boolean" | "timestamp", D extends boolean | string>
  implements FieldDeclaration
{
  readonly [FIELD_DECLARATION] = true as const;

  constructor(
    private readonly type: T,
    private readonly state: ScalarState<D>,
  ) {}

  required(): ScalarFieldBuilder<T, D> {
    if (this.state.hasDefault) {
      throw new Error(`field ${JSON.stringify(this.state.name)}: a field with a default cannot be required`);
    }
    return new ScalarFieldBuilder(this.type, { ...this.state, required: true });
  }

  optional(): ScalarFieldBuilder<T, D> {
    return new ScalarFieldBuilder(this.type, { ...this.state, required: false });
  }

  unique(): ScalarFieldBuilder<T, D> {
    return new ScalarFieldBuilder(this.type, { ...this.state, unique: true });
  }

  sensitive(): ScalarFieldBuilder<T, D> {
    return new ScalarFieldBuilder(this.type, { ...this.state, sensitive: true });
  }

  default(value: D): ScalarFieldBuilder<T, D> {
    if (this.state.required === true) {
      throw new Error(`field ${JSON.stringify(this.state.name)}: a required field cannot have a default`);
    }
    return new ScalarFieldBuilder(this.type, {
      ...this.state,
      required: false,
      hasDefault: true,
      defaultValue: value,
    });
  }

  toCanonical(context: BuildContext): CanonicalField {
    const required = requireRequiredness(context, this.state);
    return deepFreeze({
      name: this.state.name,
      type: this.type,
      required,
      generated: false,
      unique: this.state.unique,
      sensitive: this.state.sensitive,
      ...(this.state.hasDefault ? { default: this.state.defaultValue as D } : {}),
    });
  }
}

interface IntegerState extends CommonState {
  readonly defaultValue: bigint | undefined;
}

class IntegerFieldBuilder implements FieldDeclaration {
  readonly [FIELD_DECLARATION] = true as const;

  constructor(private readonly state: IntegerState) {}

  required(): IntegerFieldBuilder {
    if (this.state.hasDefault) {
      throw new Error(`field ${JSON.stringify(this.state.name)}: a field with a default cannot be required`);
    }
    return new IntegerFieldBuilder({ ...this.state, required: true });
  }

  optional(): IntegerFieldBuilder {
    return new IntegerFieldBuilder({ ...this.state, required: false });
  }

  unique(): IntegerFieldBuilder {
    return new IntegerFieldBuilder({ ...this.state, unique: true });
  }

  sensitive(): IntegerFieldBuilder {
    return new IntegerFieldBuilder({ ...this.state, sensitive: true });
  }

  default(value: IntegerInput): IntegerFieldBuilder {
    if (this.state.required === true) {
      throw new Error(`field ${JSON.stringify(this.state.name)}: a required field cannot have a default`);
    }
    return new IntegerFieldBuilder({
      ...this.state,
      required: false,
      hasDefault: true,
      defaultValue: normalizeIntegerInput(value, `field ${JSON.stringify(this.state.name)} default`),
    });
  }

  toCanonical(context: BuildContext): CanonicalField {
    const required = requireRequiredness(context, this.state);
    return deepFreeze({
      name: this.state.name,
      type: "integer",
      required,
      generated: false,
      unique: this.state.unique,
      sensitive: this.state.sensitive,
      ...(this.state.hasDefault
        ? { default: canonicalInteger(this.state.defaultValue as bigint) }
        : {}),
    });
  }
}

interface CallerIDState extends CommonState {
  readonly defaultValue: string | undefined;
}

class CallerIDFieldBuilder implements FieldDeclaration {
  readonly [FIELD_DECLARATION] = true as const;

  constructor(private readonly state: CallerIDState) {}

  unique(): CallerIDFieldBuilder {
    return new CallerIDFieldBuilder({ ...this.state, unique: true });
  }

  sensitive(): CallerIDFieldBuilder {
    return new CallerIDFieldBuilder({ ...this.state, sensitive: true });
  }

  default(value: string): CallerIDFieldBuilder {
    if (this.state.required === true) {
      throw new Error(`field ${JSON.stringify(this.state.name)}: a required field cannot have a default`);
    }
    return new CallerIDFieldBuilder({
      ...this.state,
      required: false,
      hasDefault: true,
      defaultValue: value,
    });
  }

  toCanonical(context: BuildContext): CanonicalField {
    const required = requireRequiredness(context, this.state);
    return deepFreeze({
      name: this.state.name,
      type: "id",
      required,
      generated: false,
      unique: this.state.unique,
      sensitive: this.state.sensitive,
      ...(this.state.hasDefault ? { default: this.state.defaultValue as string } : {}),
    });
  }
}

class GeneratedIDFieldBuilder implements FieldDeclaration {
  readonly [FIELD_DECLARATION] = true as const;

  constructor(
    private readonly name: string,
    private readonly strategy: IDGenerationStrategy,
  ) {}

  toCanonical(_context: BuildContext): CanonicalField {
    return deepFreeze({
      name: this.name,
      type: "id",
      required: false,
      generated: { strategy: this.strategy },
      unique: true,
      sensitive: false,
    });
  }
}

class IDFieldBuilder implements FieldDeclaration {
  readonly [FIELD_DECLARATION] = true as const;

  constructor(private readonly name: string) {}

  uuidv7(): GeneratedIDFieldBuilder {
    return new GeneratedIDFieldBuilder(this.name, "uuidv7");
  }

  uuidv4(): GeneratedIDFieldBuilder {
    return new GeneratedIDFieldBuilder(this.name, "uuidv4");
  }

  ulid(): GeneratedIDFieldBuilder {
    return new GeneratedIDFieldBuilder(this.name, "ulid");
  }

  required(): CallerIDFieldBuilder {
    return new CallerIDFieldBuilder({
      name: this.name,
      required: true,
      unique: false,
      sensitive: false,
      hasDefault: false,
      defaultValue: undefined,
    });
  }

  optional(): CallerIDFieldBuilder {
    return new CallerIDFieldBuilder({
      name: this.name,
      required: false,
      unique: false,
      sensitive: false,
      hasDefault: false,
      defaultValue: undefined,
    });
  }

  default(value: string): CallerIDFieldBuilder {
    return new CallerIDFieldBuilder({
      name: this.name,
      required: false,
      unique: false,
      sensitive: false,
      hasDefault: true,
      defaultValue: value,
    });
  }

  toCanonical(context: BuildContext): CanonicalField {
    throw fieldError(
      context.functionName,
      this.name,
      "ID semantics are unresolved; choose uuidv7(), uuidv4(), ulid(), required(), optional(), or a default",
    );
  }
}

interface PasswordState {
  readonly name: string;
  readonly required: boolean | undefined;
  readonly validation: ValidationState;
  readonly algorithm: PasswordHashAlgorithm | undefined;
}

class PasswordFieldBuilder implements FieldDeclaration {
  readonly [FIELD_DECLARATION] = true as const;

  constructor(private readonly state: PasswordState) {}

  required(): PasswordFieldBuilder {
    return new PasswordFieldBuilder({ ...this.state, required: true });
  }

  optional(): PasswordFieldBuilder {
    return new PasswordFieldBuilder({ ...this.state, required: false });
  }

  minLength(value: IntegerInput): PasswordFieldBuilder {
    return new PasswordFieldBuilder({
      ...this.state,
      validation: {
        ...this.state.validation,
        minLength: normalizeIntegerInput(value, `field ${JSON.stringify(this.state.name)} minLength`),
      },
    });
  }

  maxLength(value: IntegerInput): PasswordFieldBuilder {
    return new PasswordFieldBuilder({
      ...this.state,
      validation: {
        ...this.state.validation,
        maxLength: normalizeIntegerInput(value, `field ${JSON.stringify(this.state.name)} maxLength`),
      },
    });
  }

  hash(choice: HashChoice): PasswordFieldBuilder {
    if (!isHashChoice(choice)) {
      throw new Error(`field ${JSON.stringify(this.state.name)}: unsupported password hash choice`);
    }
    return new PasswordFieldBuilder({ ...this.state, algorithm: choice.algorithm });
  }

  toCanonical(context: BuildContext): CanonicalField {
    if (this.state.required === undefined) {
      throw fieldError(context.functionName, this.state.name, "requiredness is unresolved; call required() or optional()");
    }
    if (this.state.algorithm === undefined) {
      throw fieldError(context.functionName, this.state.name, "hash strategy is required");
    }
    const validation = buildValidation(context, this.state.name, this.state.validation);
    return deepFreeze({
      name: this.state.name,
      type: "password",
      required: this.state.required,
      generated: false,
      unique: false,
      sensitive: true,
      ...(validation === undefined ? {} : { validation }),
      security: {
        hash: {
          algorithm: this.state.algorithm,
        },
      },
    });
  }
}

class EnumFieldBuilder<Value extends string> implements FieldDeclaration {
  readonly [FIELD_DECLARATION] = true as const;

  constructor(
    private readonly name: string,
    private readonly values: readonly Value[],
    private readonly requiredness: boolean | undefined = undefined,
    private readonly uniqueValue = false,
    private readonly sensitiveValue = false,
    private readonly defaultValue: Value | undefined = undefined,
  ) {}

  required(): EnumFieldBuilder<Value> {
    if (this.defaultValue !== undefined) {
      throw new Error(`field ${JSON.stringify(this.name)}: a field with a default cannot be required`);
    }
    return new EnumFieldBuilder(this.name, this.values, true, this.uniqueValue, this.sensitiveValue, this.defaultValue);
  }

  optional(): EnumFieldBuilder<Value> {
    return new EnumFieldBuilder(this.name, this.values, false, this.uniqueValue, this.sensitiveValue, this.defaultValue);
  }

  unique(): EnumFieldBuilder<Value> {
    return new EnumFieldBuilder(this.name, this.values, this.requiredness, true, this.sensitiveValue, this.defaultValue);
  }

  sensitive(): EnumFieldBuilder<Value> {
    return new EnumFieldBuilder(this.name, this.values, this.requiredness, this.uniqueValue, true, this.defaultValue);
  }

  default(value: Value): EnumFieldBuilder<Value> {
    if (this.requiredness === true) {
      throw new Error(`field ${JSON.stringify(this.name)}: a required field cannot have a default`);
    }
    if (!this.values.includes(value)) {
      throw new Error(`field ${JSON.stringify(this.name)}: enum default ${JSON.stringify(value)} is not in enum values`);
    }
    return new EnumFieldBuilder(this.name, this.values, false, this.uniqueValue, this.sensitiveValue, value);
  }

  toCanonical(context: BuildContext): CanonicalField {
    if (this.requiredness === undefined) {
      throw fieldError(
        context.functionName,
        this.name,
        "requiredness is unresolved; call required(), optional(), or declare a default",
      );
    }
    if (this.defaultValue !== undefined && !this.values.includes(this.defaultValue)) {
      throw fieldError(context.functionName, this.name, "enum default is not a member of enum values");
    }
    return deepFreeze({
      name: this.name,
      type: "enum",
      required: this.requiredness,
      generated: false,
      unique: this.uniqueValue,
      sensitive: this.sensitiveValue,
      ...(this.defaultValue === undefined ? {} : { default: this.defaultValue }),
      enum: { values: [...this.values] },
    });
  }
}

class EmailOTPDeclaration implements VerificationDeclaration {
  readonly [VERIFICATION_DECLARATION] = true as const;

  constructor(
    private readonly options: {
      readonly field: string;
      readonly ttl: string;
      readonly maxAttempts: IntegerInput;
    },
  ) {}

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

function parseDurationSeconds(value: string, functionName: string): bigint {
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
  return deepFreeze({ [FUNCTION_KIND]: true as const, kind }) as FunctionKindDeclaration<K>;
}

function makeHash(algorithm: PasswordHashAlgorithm): HashChoice {
  return deepFreeze({ [HASH_CHOICE]: true as const, algorithm }) as HashChoice;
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

function isHashChoice(value: unknown): value is HashChoice {
  return typeof value === "object" && value !== null && HASH_CHOICE in value;
}

function commonState(name: string, sensitive: boolean): CommonState {
  validateFieldName(name);
  return {
    name,
    required: undefined,
    unique: false,
    sensitive,
    hasDefault: false,
  };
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
    validateFieldName(options.field);
    return new EmailOTPDeclaration(options);
  },
});

export const field = Object.freeze({
  id(name: string): IDFieldBuilder {
    validateFieldName(name);
    return new IDFieldBuilder(name);
  },

  email(name: string): TextFieldBuilder {
    return new TextFieldBuilder("email", commonState(name, true), emptyValidation(), undefined);
  },

  phone(name: string): TextFieldBuilder {
    return new TextFieldBuilder("phone", commonState(name, true), emptyValidation(), undefined);
  },

  password(name: string): PasswordFieldBuilder {
    validateFieldName(name);
    return new PasswordFieldBuilder({
      name,
      required: undefined,
      validation: emptyValidation(),
      algorithm: undefined,
    });
  },

  string(name: string): TextFieldBuilder {
    return new TextFieldBuilder("string", commonState(name, false), emptyValidation(), undefined);
  },

  boolean(name: string): ScalarFieldBuilder<"boolean", boolean> {
    return new ScalarFieldBuilder("boolean", {
      ...commonState(name, false),
      defaultValue: undefined,
    });
  },

  integer(name: string): IntegerFieldBuilder {
    return new IntegerFieldBuilder({
      ...commonState(name, false),
      defaultValue: undefined,
    });
  },

  enum<const Values extends readonly [string, ...string[]]>(
    name: string,
    ...values: Values
  ): EnumFieldBuilder<Values[number]> {
    validateFieldName(name);
    if (values.some((value) => value.length === 0)) {
      throw new Error(`field ${JSON.stringify(name)}: enum values must be non-empty strings`);
    }
    if (new Set(values).size !== values.length) {
      throw new Error(`field ${JSON.stringify(name)}: enum values must be unique`);
    }
    return new EnumFieldBuilder(name, [...values]);
  },

  timestamp(name: string): ScalarFieldBuilder<"timestamp", string> {
    return new ScalarFieldBuilder("timestamp", {
      ...commonState(name, false),
      defaultValue: undefined,
    });
  },
});

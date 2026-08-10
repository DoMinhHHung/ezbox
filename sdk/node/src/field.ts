import {
  canonicalInteger,
  compareCanonicalIntegers,
  deepFreeze,
  normalizeIntegerInput,
  type CanonicalField,
  type CanonicalValidation,
  type IDGenerationStrategy,
  type PasswordHashAlgorithm,
} from "./canonical.js";
import {
  FIELD_DECLARATION,
  isHashChoice,
  registerFieldDeclaration,
  type BuildContext,
  type FieldDeclaration,
  type HashChoice,
} from "./internal.js";

export type IntegerInput = number | bigint;

function validateFieldName(name: string): void {
  if (typeof name !== "string") {
    throw new Error("field name: expected a string");
  }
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

  const minLength = validation.minLength === undefined ? undefined : canonicalInteger(validation.minLength);
  const maxLength = validation.maxLength === undefined ? undefined : canonicalInteger(validation.maxLength);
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

interface CommonState<Default> {
  readonly name: string;
  readonly required: boolean | undefined;
  readonly unique: boolean;
  readonly sensitive: boolean;
  readonly hasDefault: boolean;
  readonly defaultValue: Default | undefined;
}

function initialState<Default>(name: string, sensitive: boolean): CommonState<Default> {
  validateFieldName(name);
  return {
    name,
    required: undefined,
    unique: false,
    sensitive,
    hasDefault: false,
    defaultValue: undefined,
  };
}

function requireRequiredness(context: BuildContext, state: CommonState<unknown>): boolean {
  if (state.required === undefined) {
    throw fieldError(
      context.functionName,
      state.name,
      "requiredness is unresolved; call required(), optional(), or declare a default/generation strategy",
    );
  }
  return state.required;
}

interface TextState extends CommonState<string> {
  readonly validation: ValidationState;
}

class TextFieldBuilder implements FieldDeclaration {
  readonly [FIELD_DECLARATION] = registerFieldDeclaration(this);

  constructor(
    private readonly type: "email" | "phone" | "string",
    private readonly state: TextState,
  ) {
    deepFreeze(this);
  }

  required(): TextFieldBuilder {
    if (this.state.hasDefault) {
      throw new Error(`field ${JSON.stringify(this.state.name)}: a field with a default cannot be required`);
    }
    return new TextFieldBuilder(this.type, { ...this.state, required: true });
  }

  optional(): TextFieldBuilder {
    return new TextFieldBuilder(this.type, { ...this.state, required: false });
  }

  unique(): TextFieldBuilder {
    return new TextFieldBuilder(this.type, { ...this.state, unique: true });
  }

  sensitive(): TextFieldBuilder {
    return new TextFieldBuilder(this.type, { ...this.state, sensitive: true });
  }

  minLength(value: IntegerInput): TextFieldBuilder {
    return new TextFieldBuilder(this.type, {
      ...this.state,
      validation: {
        ...this.state.validation,
        minLength: normalizeIntegerInput(value, `field ${JSON.stringify(this.state.name)} minLength`),
      },
    });
  }

  maxLength(value: IntegerInput): TextFieldBuilder {
    return new TextFieldBuilder(this.type, {
      ...this.state,
      validation: {
        ...this.state.validation,
        maxLength: normalizeIntegerInput(value, `field ${JSON.stringify(this.state.name)} maxLength`),
      },
    });
  }

  default(value: string): TextFieldBuilder {
    if (this.state.required === true) {
      throw new Error(`field ${JSON.stringify(this.state.name)}: a required field cannot have a default`);
    }
    if (typeof value !== "string") {
      throw new Error(`field ${JSON.stringify(this.state.name)}: default must be a string`);
    }
    return new TextFieldBuilder(this.type, {
      ...this.state,
      required: false,
      hasDefault: true,
      defaultValue: value,
    });
  }

  toCanonical(context: BuildContext): CanonicalField {
    const required = requireRequiredness(context, this.state);
    const validation = buildValidation(context, this.state.name, this.state.validation);
    const sensitive = this.type === "email" || this.type === "phone" ? true : this.state.sensitive;
    return deepFreeze({
      name: this.state.name,
      type: this.type,
      required,
      generated: false,
      unique: this.state.unique,
      sensitive,
      ...(this.state.hasDefault ? { default: this.state.defaultValue as string } : {}),
      ...(validation === undefined ? {} : { validation }),
    });
  }
}

class ScalarFieldBuilder<Type extends "boolean" | "timestamp", Default extends boolean | string>
  implements FieldDeclaration
{
  readonly [FIELD_DECLARATION] = registerFieldDeclaration(this);

  constructor(
    private readonly type: Type,
    private readonly state: CommonState<Default>,
  ) {
    deepFreeze(this);
  }

  required(): ScalarFieldBuilder<Type, Default> {
    if (this.state.hasDefault) {
      throw new Error(`field ${JSON.stringify(this.state.name)}: a field with a default cannot be required`);
    }
    return new ScalarFieldBuilder<Type, Default>(this.type, { ...this.state, required: true });
  }

  optional(): ScalarFieldBuilder<Type, Default> {
    return new ScalarFieldBuilder<Type, Default>(this.type, { ...this.state, required: false });
  }

  unique(): ScalarFieldBuilder<Type, Default> {
    return new ScalarFieldBuilder<Type, Default>(this.type, { ...this.state, unique: true });
  }

  sensitive(): ScalarFieldBuilder<Type, Default> {
    return new ScalarFieldBuilder<Type, Default>(this.type, { ...this.state, sensitive: true });
  }

  default(value: Default): ScalarFieldBuilder<Type, Default> {
    if (this.state.required === true) {
      throw new Error(`field ${JSON.stringify(this.state.name)}: a required field cannot have a default`);
    }
    if (this.type === "boolean" && typeof value !== "boolean") {
      throw new Error(`field ${JSON.stringify(this.state.name)}: default must be a boolean`);
    }
    if (this.type === "timestamp" && typeof value !== "string") {
      throw new Error(`field ${JSON.stringify(this.state.name)}: default must be a string`);
    }
    return new ScalarFieldBuilder<Type, Default>(this.type, {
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
      ...(this.state.hasDefault ? { default: this.state.defaultValue as Default } : {}),
    });
  }
}

interface IntegerState extends CommonState<bigint> {}

class IntegerFieldBuilder implements FieldDeclaration {
  readonly [FIELD_DECLARATION] = registerFieldDeclaration(this);

  constructor(private readonly state: IntegerState) {
    deepFreeze(this);
  }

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

class CallerIDFieldBuilder implements FieldDeclaration {
  readonly [FIELD_DECLARATION] = registerFieldDeclaration(this);

  constructor(private readonly state: CommonState<string>) {
    deepFreeze(this);
  }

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
    if (typeof value !== "string") {
      throw new Error(`field ${JSON.stringify(this.state.name)}: default must be a string`);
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
  readonly [FIELD_DECLARATION] = registerFieldDeclaration(this);

  constructor(
    private readonly name: string,
    private readonly strategy: IDGenerationStrategy,
  ) {
    deepFreeze(this);
  }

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
  readonly [FIELD_DECLARATION] = registerFieldDeclaration(this);

  constructor(private readonly name: string) {
    deepFreeze(this);
  }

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
    return new CallerIDFieldBuilder({ ...initialState<string>(this.name, false), required: true });
  }

  optional(): CallerIDFieldBuilder {
    return new CallerIDFieldBuilder({ ...initialState<string>(this.name, false), required: false });
  }

  default(value: string): CallerIDFieldBuilder {
    if (typeof value !== "string") {
      throw new Error(`field ${JSON.stringify(this.name)}: default must be a string`);
    }
    return new CallerIDFieldBuilder({
      ...initialState<string>(this.name, false),
      required: false,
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
  readonly [FIELD_DECLARATION] = registerFieldDeclaration(this);

  constructor(private readonly state: PasswordState) {
    deepFreeze(this);
  }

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
      security: { hash: { algorithm: this.state.algorithm } },
    });
  }
}

class EnumFieldBuilder<Value extends string> implements FieldDeclaration {
  readonly [FIELD_DECLARATION] = registerFieldDeclaration(this);

  constructor(
    private readonly name: string,
    private readonly values: readonly Value[],
    private readonly requiredness: boolean | undefined = undefined,
    private readonly uniqueValue = false,
    private readonly sensitiveValue = false,
    private readonly defaultValue: Value | undefined = undefined,
  ) {
    deepFreeze(this);
  }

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
    if (typeof value !== "string") {
      throw new Error(`field ${JSON.stringify(this.name)}: enum default must be a string`);
    }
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

for (const prototype of [
  TextFieldBuilder.prototype,
  ScalarFieldBuilder.prototype,
  IntegerFieldBuilder.prototype,
  CallerIDFieldBuilder.prototype,
  GeneratedIDFieldBuilder.prototype,
  IDFieldBuilder.prototype,
  PasswordFieldBuilder.prototype,
  EnumFieldBuilder.prototype,
]) {
  Object.freeze(prototype);
}

export const field = Object.freeze({
  id(name: string): IDFieldBuilder {
    validateFieldName(name);
    return new IDFieldBuilder(name);
  },

  email(name: string): TextFieldBuilder {
    return new TextFieldBuilder("email", {
      ...initialState<string>(name, true),
      validation: emptyValidation(),
    });
  },

  phone(name: string): TextFieldBuilder {
    return new TextFieldBuilder("phone", {
      ...initialState<string>(name, true),
      validation: emptyValidation(),
    });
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
    return new TextFieldBuilder("string", {
      ...initialState<string>(name, false),
      validation: emptyValidation(),
    });
  },

  boolean(name: string): ScalarFieldBuilder<"boolean", boolean> {
    return new ScalarFieldBuilder<"boolean", boolean>("boolean", initialState<boolean>(name, false));
  },

  integer(name: string): IntegerFieldBuilder {
    return new IntegerFieldBuilder(initialState<bigint>(name, false));
  },

  enum<const Values extends readonly [string, ...string[]]>(
    name: string,
    ...values: Values
  ): EnumFieldBuilder<Values[number]> {
    validateFieldName(name);
    if (
      values.length === 0 ||
      values.some((value) => typeof value !== "string" || value.length === 0)
    ) {
      throw new Error(`field ${JSON.stringify(name)}: enum values must be non-empty strings`);
    }
    if (new Set(values).size !== values.length) {
      throw new Error(`field ${JSON.stringify(name)}: enum values must be unique`);
    }
    return new EnumFieldBuilder(name, [...values]);
  },

  timestamp(name: string): ScalarFieldBuilder<"timestamp", string> {
    return new ScalarFieldBuilder<"timestamp", string>("timestamp", initialState<string>(name, false));
  },
});

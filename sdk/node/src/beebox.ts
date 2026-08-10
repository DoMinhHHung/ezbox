import {
  CAPABILITY_SPEC_VERSION,
  FUNCTION_SPEC_VERSION,
  MANIFEST_VERSION,
  deepFreeze,
  serializeCanonical,
  type CanonicalFunctionDefinition,
  type CanonicalFunctionRequirements,
  type CanonicalManifest,
  type CapabilityID,
} from "./canonical.js";
import {
  isFieldDeclaration,
  isFunctionKindDeclaration,
  isVerificationDeclaration,
  type FieldDeclaration,
  type FunctionKindDeclaration,
  type VerificationDeclaration,
} from "./dsl.js";
import {
  createRuntimeClient,
  type RuntimeClient,
  type RuntimeConfig,
} from "./runtime.js";

const FUNCTION_DECLARATION = Symbol("beebox.function-declaration");
const functionDeclarations = new WeakSet<object>();
const manifests = new WeakSet<object>();

export interface FunctionDeclaration {
  readonly [FUNCTION_DECLARATION]: true;
  readonly name: string;
  readonly functionDefinition: CanonicalFunctionDefinition;
  readonly requiredCapabilities: readonly CapabilityID[];
}

export type FunctionItem = FieldDeclaration | VerificationDeclaration;

function validateFunctionName(name: string): void {
  if (typeof name !== "string") {
    throw new Error("function logical name: expected a string");
  }
  if (!/^[A-Za-z][A-Za-z0-9_.-]*$/.test(name)) {
    throw new Error(`function ${JSON.stringify(name)}: invalid canonical logical name`);
  }
}

function deriveRequirements(definition: CanonicalFunctionDefinition): readonly CapabilityID[] {
  // This deliberately mirrors only the maintained Capability Spec v1 planning
  // semantics that the current Go Runtime independently validates. Golden and
  // Runtime smoke tests protect this narrow producer mapping from semantic drift.
  switch (definition.kind) {
    case "beebox.auth.signup": {
      const requirements: CapabilityID[] = ["beebox.store.identity"];
      const hasPassword = definition.fields.some((field) => field.type === "password");
      if (hasPassword) {
        requirements.push("beebox.store.credential");
      }
      if (definition.verification !== undefined) {
        requirements.push("beebox.store.verification", "beebox.email.sender");
      }
      if (hasPassword || definition.verification !== undefined) {
        requirements.push("beebox.transaction");
      }
      return deepFreeze(requirements);
    }
    case "beebox.crud.entity":
      return deepFreeze(["beebox.store.entity"] as CapabilityID[]);
  }
}

function defineFunction(
  name: string,
  functionKind: FunctionKindDeclaration,
  ...items: readonly FunctionItem[]
): FunctionDeclaration {
  validateFunctionName(name);
  if (!isFunctionKindDeclaration(functionKind)) {
    throw new Error(`function ${JSON.stringify(name)}: explicit BeeBox function kind is required`);
  }
  if (items.length === 0) {
    throw new Error(`function ${JSON.stringify(name)}: at least one field declaration is required`);
  }

  const fields: FieldDeclaration[] = [];
  let verification: VerificationDeclaration | undefined;

  for (const item of items as readonly unknown[]) {
    if (isFieldDeclaration(item)) {
      fields.push(item);
      continue;
    }
    if (isVerificationDeclaration(item)) {
      if (verification !== undefined) {
        throw new Error(`function ${JSON.stringify(name)}: only one verification declaration is supported`);
      }
      verification = item;
      continue;
    }
    throw new Error(`function ${JSON.stringify(name)}: unsupported function option`);
  }

  if (fields.length === 0) {
    throw new Error(`function ${JSON.stringify(name)}: at least one field declaration is required`);
  }

  const context = { functionName: name } as const;
  const canonicalFields = fields.map((field) => field.toCanonical(context));
  const fieldNames = new Set<string>();
  for (const field of canonicalFields) {
    if (fieldNames.has(field.name)) {
      throw new Error(`function ${JSON.stringify(name)}: duplicate field name ${JSON.stringify(field.name)}`);
    }
    fieldNames.add(field.name);
  }

  const canonicalVerification = verification?.toCanonical(context);
  if (canonicalVerification !== undefined) {
    if (functionKind.kind !== "beebox.auth.signup") {
      throw new Error(
        `function ${JSON.stringify(name)} (${functionKind.kind}): verification is not supported for this function kind`,
      );
    }
    const target = canonicalFields.find((field) => field.name === canonicalVerification.field);
    if (target === undefined) {
      throw new Error(
        `function ${JSON.stringify(name)}: verification field ${JSON.stringify(canonicalVerification.field)} does not reference a declared field`,
      );
    }
    if (target.type !== "email") {
      throw new Error(
        `function ${JSON.stringify(name)}: verification field ${JSON.stringify(canonicalVerification.field)} must reference an email field for email_otp`,
      );
    }
  }

  const definition = deepFreeze({
    specVersion: FUNCTION_SPEC_VERSION,
    kind: functionKind.kind,
    name,
    fields: canonicalFields,
    ...(canonicalVerification === undefined ? {} : { verification: canonicalVerification }),
  }) as CanonicalFunctionDefinition;

  const requiredCapabilities = deriveRequirements(definition);
  const declaration = deepFreeze({
    [FUNCTION_DECLARATION]: true as const,
    name,
    functionDefinition: definition,
    requiredCapabilities,
  }) as FunctionDeclaration;
  functionDeclarations.add(declaration);
  return declaration;
}

function isFunctionDeclaration(value: unknown): value is FunctionDeclaration {
  return typeof value === "object" && value !== null && functionDeclarations.has(value);
}

function buildManifest(functions: readonly FunctionDeclaration[]): CanonicalManifest {
  if (functions.length === 0) {
    throw new Error("Manifest must contain at least one function");
  }

  const names = new Set<string>();
  const entries: CanonicalFunctionRequirements[] = [];
  for (const declaration of functions as readonly unknown[]) {
    if (!isFunctionDeclaration(declaration)) {
      throw new Error("Manifest contains an unsupported function declaration");
    }
    if (names.has(declaration.name)) {
      throw new Error(`Manifest contains duplicate logical function name ${JSON.stringify(declaration.name)}`);
    }
    names.add(declaration.name);
    entries.push(
      deepFreeze({
        specVersion: CAPABILITY_SPEC_VERSION,
        functionDefinition: declaration.functionDefinition,
        requires: [...declaration.requiredCapabilities],
      }),
    );
  }

  const manifest = deepFreeze({
    manifestVersion: MANIFEST_VERSION,
    functions: entries,
  }) as CanonicalManifest;
  manifests.add(manifest);
  return manifest;
}

function defineRuntime(config: RuntimeConfig): RuntimeClient {
  return createRuntimeClient(config, isFunctionDeclaration);
}

export const beebox = Object.freeze({
  function: defineFunction,
  manifest: buildManifest,
  runtime: defineRuntime,
  serialize(manifest: CanonicalManifest, space?: number): string {
    if (typeof manifest !== "object" || manifest === null || !manifests.has(manifest)) {
      throw new Error("serialize Manifest: expected a Manifest created by beebox.manifest()");
    }
    return serializeCanonical(manifest, space);
  },
});

import type { FunctionDeclaration } from "./beebox.js";
import {
  parseInvocationJSON,
  stringifyInvocationJSON,
  type InvocationInput,
  type InvocationValue,
} from "./invocation-json.js";

const INVOCATION_VERSION = "beebox.invocation/v1" as const;
const INVOCATION_ENDPOINT = "/invocations";

const INVOCATION_ERROR_CODES = [
  "invalid_request",
  "function_not_found",
  "unsupported_function",
  "unsupported_operation",
  "execution_unavailable",
  "identity_conflict",
  "verification_invalid",
  "verification_expired",
  "verification_exhausted",
  "verification_consumed",
  "verification_challenge_not_found",
  "verification_dispatch_failed",
  "internal_error",
] as const;

const VALIDATION_REASONS = ["required", "unknown_field", "invalid_type", "invalid_value"] as const;

export type InvocationErrorCode = (typeof INVOCATION_ERROR_CODES)[number];
export type InvocationValidationReason = (typeof VALIDATION_REASONS)[number];
export type RuntimeTransportErrorKind = "http" | "network" | "aborted" | "invalid_response";
export type PublicIdentityValue = string | boolean | number | bigint;

export interface RuntimeConfig {
  readonly url: string | URL;
}

export interface RuntimeCallOptions {
  readonly signal?: AbortSignal;
}

export interface EmailOtpVerificationInput {
  readonly challengeId: string;
  readonly candidate: string;
}

export interface InvocationValidationIssue {
  readonly field: string;
  readonly reason: InvocationValidationReason;
}

export interface VerificationCorrelation {
  readonly challengeId: string;
}

export interface SignupInvocationResult {
  readonly identity: Readonly<Record<string, PublicIdentityValue>>;
  readonly verification?: VerificationCorrelation;
}

export interface VerificationInvocationResult {
  readonly challengeId: string;
}

export class BeeBoxInvocationError extends Error {
  readonly code: InvocationErrorCode;
  readonly field: string | undefined;
  readonly issues: readonly InvocationValidationIssue[] | undefined;
  readonly result: SignupInvocationResult | undefined;

  constructor(details: {
    readonly code: InvocationErrorCode;
    readonly message?: string;
    readonly field?: string;
    readonly issues?: readonly InvocationValidationIssue[];
    readonly result?: SignupInvocationResult;
  }) {
    super(details.message ?? "BeeBox invocation failed");
    this.name = "BeeBoxInvocationError";
    this.code = details.code;
    this.field = details.field;
    this.issues = details.issues;
    this.result = details.result;
  }
}

export class BeeBoxTransportError extends Error {
  readonly kind: RuntimeTransportErrorKind;
  readonly status: number | undefined;
  readonly outcomeUncertain: boolean;
  readonly runtimeOrigin: string;

  constructor(details: {
    readonly kind: RuntimeTransportErrorKind;
    readonly runtimeOrigin: string;
    readonly message: string;
    readonly status?: number;
    readonly outcomeUncertain: boolean;
  }) {
    super(details.message);
    this.name = "BeeBoxTransportError";
    this.kind = details.kind;
    this.status = details.status;
    this.outcomeUncertain = details.outcomeUncertain;
    this.runtimeOrigin = details.runtimeOrigin;
  }
}

export interface RuntimeClient {
  invoke(
    declaration: FunctionDeclaration,
    input: InvocationInput,
    options?: RuntimeCallOptions,
  ): Promise<SignupInvocationResult>;

  verifyEmailOtp(
    declaration: FunctionDeclaration,
    verification: EmailOtpVerificationInput,
    options?: RuntimeCallOptions,
  ): Promise<VerificationInvocationResult>;
}

type FunctionDeclarationGuard = (value: unknown) => value is FunctionDeclaration;
type ExpectedResult = "signup" | "verification";

type ValidatedProtocolError = {
  readonly code: InvocationErrorCode;
  readonly message?: string;
  readonly field?: string;
  readonly issues?: readonly InvocationValidationIssue[];
};

type ValidatedResponse =
  | {
      readonly ok: true;
      readonly result: SignupInvocationResult | VerificationInvocationResult;
    }
  | {
      readonly ok: false;
      readonly error: ValidatedProtocolError;
      readonly result?: SignupInvocationResult;
    };

export function createRuntimeClient(
  config: RuntimeConfig,
  isFunctionDeclaration: FunctionDeclarationGuard,
): RuntimeClient {
  const runtimeURL = normalizeRuntimeURL(config);
  return new RuntimeClientImpl(runtimeURL, isFunctionDeclaration);
}

class RuntimeClientImpl implements RuntimeClient {
  readonly #endpoint: URL;
  readonly #runtimeOrigin: string;
  readonly #isFunctionDeclaration: FunctionDeclarationGuard;

  constructor(runtimeURL: URL, isFunctionDeclaration: FunctionDeclarationGuard) {
    this.#endpoint = new URL(INVOCATION_ENDPOINT, runtimeURL);
    this.#runtimeOrigin = runtimeURL.origin;
    this.#isFunctionDeclaration = isFunctionDeclaration;
  }

  async invoke(
    declaration: FunctionDeclaration,
    input: InvocationInput,
    options: RuntimeCallOptions = {},
  ): Promise<SignupInvocationResult> {
    this.#assertDeclaration(declaration);
    if (!isPlainRecord(input)) {
      throw new TypeError("BeeBox Runtime invoke input must be a plain object");
    }
    const body = stringifyInvocationJSON({
      protocolVersion: INVOCATION_VERSION,
      operation: "invoke",
      function: declaration.name,
      input,
    });
    const response = await this.#send(body, options, "signup");
    if (!response.ok) {
      throw invocationError(response);
    }
    if (!isSignupResult(response.result)) {
      throw this.#invalidResponse("BeeBox Runtime returned an unexpected invoke result shape");
    }
    return response.result;
  }

  async verifyEmailOtp(
    declaration: FunctionDeclaration,
    verification: EmailOtpVerificationInput,
    options: RuntimeCallOptions = {},
  ): Promise<VerificationInvocationResult> {
    this.#assertDeclaration(declaration);
    if (!isPlainRecord(verification)) {
      throw new TypeError("BeeBox email OTP verification input must be an object");
    }
    if (typeof verification.challengeId !== "string" || verification.challengeId.length === 0) {
      throw new TypeError("BeeBox email OTP challengeId must be a non-empty string");
    }
    if (typeof verification.candidate !== "string") {
      throw new TypeError("BeeBox email OTP candidate must be a string");
    }
    const body = stringifyInvocationJSON({
      protocolVersion: INVOCATION_VERSION,
      operation: "verify",
      function: declaration.name,
      verification: {
        method: "email_otp",
        challengeId: verification.challengeId,
        candidate: verification.candidate,
      },
    });
    const response = await this.#send(body, options, "verification");
    if (!response.ok) {
      throw invocationError(response);
    }
    if (!isVerificationResult(response.result)) {
      throw this.#invalidResponse("BeeBox Runtime returned an unexpected verification result shape");
    }
    return response.result;
  }

  #assertDeclaration(value: unknown): asserts value is FunctionDeclaration {
    if (!this.#isFunctionDeclaration(value)) {
      throw new TypeError(
        "BeeBox Runtime calls require a FunctionDeclaration created by beebox.function()",
      );
    }
  }

  async #send(
    body: string,
    options: RuntimeCallOptions,
    expectedResult: ExpectedResult,
  ): Promise<ValidatedResponse> {
    const signal = options.signal;
    if (isAborted(signal)) {
      throw new BeeBoxTransportError({
        kind: "aborted",
        runtimeOrigin: this.#runtimeOrigin,
        message: "BeeBox Runtime request was aborted before transmission",
        outcomeUncertain: false,
      });
    }

    let response: Response;
    try {
      response = await fetch(this.#endpoint, {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
        },
        body,
        redirect: "manual",
        ...(signal === undefined ? {} : { signal }),
      });
    } catch {
      const aborted = isAborted(signal);
      throw new BeeBoxTransportError({
        kind: aborted ? "aborted" : "network",
        runtimeOrigin: this.#runtimeOrigin,
        message: aborted
          ? "BeeBox Runtime request was aborted; execution outcome may be uncertain"
          : "BeeBox Runtime network request failed; execution outcome may be uncertain",
        outcomeUncertain: true,
      });
    }

    if (response.status !== 200) {
      throw new BeeBoxTransportError({
        kind: "http",
        runtimeOrigin: this.#runtimeOrigin,
        status: response.status,
        message: `BeeBox Runtime transport returned HTTP ${response.status}`,
        outcomeUncertain: response.status >= 500,
      });
    }

    let text: string;
    try {
      text = await response.text();
    } catch {
      throw new BeeBoxTransportError({
        kind: "network",
        runtimeOrigin: this.#runtimeOrigin,
        message: "BeeBox Runtime response could not be read; execution outcome may be uncertain",
        outcomeUncertain: true,
      });
    }

    let document: unknown;
    try {
      document = parseInvocationJSON(text);
      return validateInvocationResponse(document, expectedResult);
    } catch (error) {
      if (error instanceof BeeBoxTransportError) {
        throw error;
      }
      throw this.#invalidResponse("BeeBox Runtime returned an invalid beebox.invocation/v1 response");
    }
  }

  #invalidResponse(message: string): BeeBoxTransportError {
    return new BeeBoxTransportError({
      kind: "invalid_response",
      runtimeOrigin: this.#runtimeOrigin,
      message,
      outcomeUncertain: true,
    });
  }
}

function normalizeRuntimeURL(config: RuntimeConfig): URL {
  if (!isPlainRecord(config) || !(typeof config.url === "string" || config.url instanceof URL)) {
    throw new TypeError("BeeBox Runtime config requires an absolute url");
  }

  let parsed: URL;
  try {
    parsed = new URL(config.url.toString());
  } catch {
    throw new TypeError("BeeBox Runtime url must be an absolute URL");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new TypeError("BeeBox Runtime url must use http: or https:");
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new TypeError("BeeBox Runtime url must not contain credentials");
  }
  if (parsed.hash !== "") {
    throw new TypeError("BeeBox Runtime url must not contain a fragment");
  }
  if (parsed.search !== "") {
    throw new TypeError("BeeBox Runtime url must not contain a query string");
  }
  if (parsed.pathname !== "/" && parsed.pathname !== "") {
    throw new TypeError("BeeBox Runtime url must identify the Runtime origin without a path prefix");
  }
  return new URL(parsed.origin);
}

function validateInvocationResponse(document: unknown, expectedResult: ExpectedResult): ValidatedResponse {
  if (!isPlainRecord(document)) {
    throw new Error("response root is not an object");
  }
  assertOnlyKeys(document, ["protocolVersion", "ok", "result", "error"]);
  if (document.protocolVersion !== INVOCATION_VERSION || typeof document.ok !== "boolean") {
    throw new Error("response envelope is invalid");
  }

  if (document.ok) {
    if (!("result" in document) || "error" in document) {
      throw new Error("success response shape is invalid");
    }
    const result = validateSuccessResult(document.result, expectedResult);
    return { ok: true, result };
  }

  if (!("error" in document)) {
    throw new Error("failure response is missing error");
  }
  const protocolError = validateProtocolError(document.error);
  if (protocolError.code === "verification_dispatch_failed") {
    if (!("result" in document) || !isSignupResultWithVerification(document.result)) {
      throw new Error("verification dispatch failure is missing durable result");
    }
    return { ok: false, error: protocolError, result: document.result };
  }
  if ("result" in document) {
    throw new Error("unexpected partial result on Invocation failure");
  }
  return { ok: false, error: protocolError };
}

function validateSuccessResult(
  result: unknown,
  expectedResult: ExpectedResult,
): SignupInvocationResult | VerificationInvocationResult {
  if (expectedResult === "signup") {
    if (!isSignupResult(result)) {
      throw new Error("signup result is invalid");
    }
    return result;
  }
  if (!isVerificationResult(result)) {
    throw new Error("verification result is invalid");
  }
  return result;
}

function validateProtocolError(value: unknown): ValidatedProtocolError {
  if (!isPlainRecord(value) || typeof value.code !== "string" || !isInvocationErrorCode(value.code)) {
    throw new Error("Invocation error code is invalid");
  }
  if ("message" in value && typeof value.message !== "string") {
    throw new Error("Invocation error message is invalid");
  }

  if (value.code === "identity_conflict") {
    assertOnlyKeys(value, ["code", "message", "field"]);
    if (typeof value.field !== "string" || value.field.length === 0) {
      throw new Error("identity conflict field is invalid");
    }
    return {
      code: value.code,
      ...(typeof value.message === "string" ? { message: value.message } : {}),
      field: value.field,
    };
  }

  if (value.code === "invalid_request") {
    assertOnlyKeys(value, ["code", "message", "issues"]);
    const issues = "issues" in value ? validateIssues(value.issues) : undefined;
    return {
      code: value.code,
      ...(typeof value.message === "string" ? { message: value.message } : {}),
      ...(issues === undefined ? {} : { issues }),
    };
  }

  assertOnlyKeys(value, ["code", "message"]);
  return {
    code: value.code,
    ...(typeof value.message === "string" ? { message: value.message } : {}),
  };
}

function validateIssues(value: unknown): readonly InvocationValidationIssue[] {
  if (!Array.isArray(value) || value.length === 0) {
    throw new Error("Invocation validation issues are invalid");
  }
  return value.map((issue) => {
    if (!isPlainRecord(issue)) {
      throw new Error("Invocation validation issue is invalid");
    }
    assertOnlyKeys(issue, ["field", "reason"]);
    if (
      typeof issue.field !== "string" ||
      issue.field.length === 0 ||
      typeof issue.reason !== "string" ||
      !isValidationReason(issue.reason)
    ) {
      throw new Error("Invocation validation issue is invalid");
    }
    return { field: issue.field, reason: issue.reason };
  });
}

function isSignupResult(value: unknown): value is SignupInvocationResult {
  if (!isPlainRecord(value)) {
    return false;
  }
  try {
    assertOnlyKeys(value, ["identity", "verification"]);
  } catch {
    return false;
  }
  if (!isIdentity(value.identity)) {
    return false;
  }
  if ("verification" in value && !isVerificationCorrelation(value.verification)) {
    return false;
  }
  return true;
}

function isSignupResultWithVerification(value: unknown): value is SignupInvocationResult {
  return isSignupResult(value) && value.verification !== undefined;
}

function isVerificationResult(value: unknown): value is VerificationInvocationResult {
  if (!isPlainRecord(value)) {
    return false;
  }
  try {
    assertOnlyKeys(value, ["challengeId"]);
  } catch {
    return false;
  }
  return typeof value.challengeId === "string" && value.challengeId.length > 0;
}

function isVerificationCorrelation(value: unknown): value is VerificationCorrelation {
  return isVerificationResult(value);
}

function isIdentity(value: unknown): value is Readonly<Record<string, PublicIdentityValue>> {
  if (!isPlainRecord(value)) {
    return false;
  }
  return Object.values(value).every((field) => {
    if (typeof field === "string" || typeof field === "boolean" || typeof field === "bigint") {
      return true;
    }
    return typeof field === "number" && Number.isFinite(field) && Number.isInteger(field);
  });
}

function invocationError(response: Extract<ValidatedResponse, { readonly ok: false }>): BeeBoxInvocationError {
  return new BeeBoxInvocationError({
    code: response.error.code,
    ...(response.error.message === undefined ? {} : { message: response.error.message }),
    ...(response.error.field === undefined ? {} : { field: response.error.field }),
    ...(response.error.issues === undefined ? {} : { issues: response.error.issues }),
    ...(response.result === undefined ? {} : { result: response.result }),
  });
}

function isInvocationErrorCode(value: string): value is InvocationErrorCode {
  return (INVOCATION_ERROR_CODES as readonly string[]).includes(value);
}

function isValidationReason(value: string): value is InvocationValidationReason {
  return (VALIDATION_REASONS as readonly string[]).includes(value);
}

function isAborted(signal: AbortSignal | undefined): boolean {
  return signal?.aborted === true;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function assertOnlyKeys(value: Record<string, unknown>, allowed: readonly string[]): void {
  const allowedSet = new Set(allowed);
  for (const key of Object.keys(value)) {
    if (!allowedSet.has(key)) {
      throw new Error("Invocation response contains an unknown field");
    }
  }
}

export type { InvocationInput, InvocationValue };

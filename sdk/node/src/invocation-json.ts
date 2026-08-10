type JSONWithRawJSON = typeof JSON & {
  rawJSON?: (text: string) => unknown;
};

type JSONParseContext = {
  readonly source?: string;
};

type JSONParseWithSource = (
  text: string,
  reviver: (this: unknown, key: string, value: unknown, context: JSONParseContext) => unknown,
) => unknown;

const JSON_NUMBER_PATTERN = /^(-?)(0|[1-9][0-9]*)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]+))?$/;
const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);
const MIN_SAFE_BIGINT = BigInt(Number.MIN_SAFE_INTEGER);

export type InvocationPrimitive = null | string | boolean | number | bigint;
export type InvocationValue =
  | InvocationPrimitive
  | readonly InvocationValue[]
  | { readonly [key: string]: InvocationValue };
export type InvocationInput = Readonly<Record<string, InvocationValue>>;

export function stringifyInvocationJSON(value: InvocationValue): string {
  validateInvocationValue(value, new Set<object>());
  const rawJSON = (JSON as JSONWithRawJSON).rawJSON;
  if (rawJSON === undefined) {
    throw new Error(
      "BeeBox Runtime client requires JSON.rawJSON support to preserve exact bigint Invocation numbers",
    );
  }

  const encoded = JSON.stringify(value, (_key: string, current: unknown): unknown => {
    if (typeof current === "bigint") {
      return rawJSON(current.toString());
    }
    return current;
  });
  if (encoded === undefined) {
    throw new Error("BeeBox Invocation JSON could not be serialized");
  }
  return encoded;
}

export function parseInvocationJSON(text: string): unknown {
  const parseWithSource = JSON.parse as unknown as JSONParseWithSource;
  return parseWithSource(text, (_key, value, context) => {
    if (typeof value !== "number" || context.source === undefined) {
      return value;
    }
    return reviveExactNumber(value, context.source);
  });
}

function validateInvocationValue(value: unknown, ancestors: Set<object>): void {
  if (value === null || typeof value === "string" || typeof value === "boolean" || typeof value === "bigint") {
    return;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError("BeeBox Invocation numeric values must be finite");
    }
    if (Number.isInteger(value) && !Number.isSafeInteger(value)) {
      throw new TypeError(
        "BeeBox Invocation received an unsafe JavaScript integer number; use bigint for exact integer semantics",
      );
    }
    return;
  }
  if (typeof value !== "object") {
    throw new TypeError("BeeBox Invocation input contains a value that JSON cannot represent exactly");
  }
  if (ancestors.has(value)) {
    throw new TypeError("BeeBox Invocation input must not contain circular references");
  }

  ancestors.add(value);
  try {
    if (Array.isArray(value)) {
      for (const item of value) {
        validateInvocationValue(item, ancestors);
      }
      return;
    }

    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new TypeError("BeeBox Invocation input objects must be plain JSON objects");
    }
    for (const child of Object.values(value as Record<string, unknown>)) {
      validateInvocationValue(child, ancestors);
    }
  } finally {
    ancestors.delete(value);
  }
}

function reviveExactNumber(parsed: number, source: string): number | bigint {
  const integer = exactIntegerFromJSONNumber(source);
  if (integer === undefined) {
    if (!Number.isFinite(parsed)) {
      throw new SyntaxError("BeeBox Invocation response contains an unsupported non-finite JSON number");
    }
    return parsed;
  }
  if (integer <= MAX_SAFE_BIGINT && integer >= MIN_SAFE_BIGINT) {
    return Number(integer);
  }
  return integer;
}

function exactIntegerFromJSONNumber(source: string): bigint | undefined {
  const match = JSON_NUMBER_PATTERN.exec(source);
  if (match === null) {
    return undefined;
  }

  const negative = match[1] === "-";
  const integerPart = match[2] ?? "0";
  const fractionPart = match[3] ?? "";
  const exponentText = match[4] ?? "0";
  const exponent = BigInt(exponentText);
  const decimalShift = exponent - BigInt(fractionPart.length);
  let digits = integerPart + fractionPart;

  if (decimalShift < 0n) {
    const fractionalDigits = -decimalShift;
    if (fractionalDigits > BigInt(digits.length)) {
      return undefined;
    }
    const split = digits.length - Number(fractionalDigits);
    if (!/^0*$/.test(digits.slice(split))) {
      return undefined;
    }
    digits = digits.slice(0, split);
  } else if (decimalShift > 0n) {
    if (decimalShift > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new SyntaxError("BeeBox Invocation response integer exponent is too large to materialize");
    }
    digits += "0".repeat(Number(decimalShift));
  }

  digits = digits.replace(/^0+(?=[0-9])/, "");
  if (digits === "") {
    digits = "0";
  }
  const integer = BigInt(digits);
  return negative ? -integer : integer;
}

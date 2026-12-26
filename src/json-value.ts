import * as z from "zod/v4";

// oxlint-disable-next-line anti-slop/no-unsafe-dictionary-type -- JSON objects are an open string-keyed map by contract.
export type JsonObject = { [key: string]: JsonField | WireInput };

// oxlint-disable-next-line anti-slop/no-unsafe-dictionary-type -- JSON values include nested objects with string keys.
export type JsonValue = null | boolean | number | string | JsonValue[] | JsonObject;

export type JsonField = JsonValue | undefined;

/** Parsed-or-unparsed input that TypeScript can accept from object literals, Errors, and SDK handles. */
export type WireInput = {} | null | undefined;

export const jsonValueSchema: z.ZodType<JsonValue> = z.lazy(() =>
  z.union([
    z.null(),
    z.boolean(),
    z.number(),
    z.string(),
    z.array(jsonValueSchema),
    z.record(z.string(), jsonValueSchema),
  ]),
);

// SAFETY: Runtime JSON objects are a subset of the mutable host dictionary type.
export const jsonObjectSchema: z.ZodType<JsonObject> = z.record(z.string(), jsonValueSchema) as z.ZodType<JsonObject>;

export function isErrorValue<T>(value: T): value is T & Error {
  return value instanceof Error;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function isJsonValue<T>(value: T): value is T & JsonValue {
  if (value === null) return true;
  const kind = typeof value;
  if (kind === "string" || kind === "boolean") return true;
  if (kind === "number") return Number.isFinite(value);
  if (Array.isArray(value)) return value.every((item) => isJsonValue(item));
  if (isPlainObject(value)) {
    for (const v of Object.values(value)) {
      if (!isJsonValue(v)) return false;
    }
    return true;
  }
  return false;
}

export function isJsonObject<T>(value: T): value is T & JsonObject {
  if (!isPlainObject(value)) return false;
  for (const v of Object.values(value)) {
    if (!isJsonValue(v)) return false;
  }
  return true;
}

export function isJsonString<T>(value: T): value is T & string {
  return typeof value === "string";
}

export function isJsonNumber<T>(value: T): value is T & number {
  return typeof value === "number" && Number.isFinite(value);
}

/** Any JavaScript number, including the NaN and ±Infinity values that `isJsonNumber` rejects. */
export function isNumberValue<T>(value: T): value is T & number {
  return typeof value === "number";
}

export function isJsonBoolean<T>(value: T): value is T & boolean {
  return typeof value === "boolean";
}

export function isBigintValue<T>(value: T): value is T & bigint {
  return typeof value === "bigint";
}

export function isSymbolValue<T>(value: T): value is T & symbol {
  return typeof value === "symbol";
}

export function isFunctionValue(value: WireInput): value is (...args: never[]) => void {
  return typeof value === "function";
}

/** Same labels as `typeof`, for log and error text after a value has been classified. */
export function jsonKind(value: WireInput): string {
  return typeof value;
}

export function isObjectValue<T>(value: T): value is T & object {
  return value !== null && typeof value === "object";
}

export function parseJsonValue(value: string): JsonValue {
  return jsonValueSchema.parse(JSON.parse(value));
}

export function optionalFields<T extends object>(value: T | undefined): T | { readonly [key: string]: never } {
  if (value === undefined) return {};

  return value;
}

export function optionalField<K extends string, V>(
  key: K,
  value: V | undefined,
) {
  const result: { [P in K]?: V } = {};

  if (value !== undefined) result[key] = value;

  return result;
}

export function jsonObject(value: {} | null | undefined, label: string): JsonObject {
  if (!isJsonObject(value)) throw new TypeError(`${label} must be a JSON object.`);

  return value;
}

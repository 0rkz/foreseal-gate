/**
 * Lightweight, dependency-free JSON Schema validation of upstream responses.
 *
 * The spec's `schema?: object` lets a provider declare the shape their endpoint
 * must return; the middleware fails closed (502, no receipt) if the upstream
 * drifts — so a paid buyer never gets a signed payload that violates the
 * advertised contract.
 *
 * This is a deliberate SUBSET of JSON Schema (type / required / properties /
 * items / enum / nullable). It is enough to catch "the upstream changed shape
 * or returned an error blob" without pulling in ajv. A provider needing full
 * Draft-2020 can supply a custom validation upstream and leave `schema` unset.
 */

export interface SchemaResult {
  valid: boolean;
  errors: string[];
}

type JsonSchema = {
  type?: string | string[];
  required?: string[];
  properties?: Record<string, JsonSchema>;
  items?: JsonSchema;
  enum?: unknown[];
  nullable?: boolean;
};

export function validateAgainstSchema(
  body: string,
  schema: object,
): SchemaResult {
  let value: unknown;
  try {
    value = JSON.parse(body);
  } catch {
    return { valid: false, errors: ["response is not valid JSON"] };
  }
  const errors: string[] = [];
  walk(value, schema as JsonSchema, "$", errors);
  return { valid: errors.length === 0, errors };
}

function jsonType(v: unknown): string {
  if (v === null) return "null";
  if (Array.isArray(v)) return "array";
  return typeof v; // string | number | boolean | object | undefined
}

function typeMatches(v: unknown, t: string): boolean {
  if (t === "integer") return typeof v === "number" && Number.isInteger(v);
  if (t === "number") return typeof v === "number";
  return jsonType(v) === t;
}

function walk(
  v: unknown,
  schema: JsonSchema,
  path: string,
  errors: string[],
): void {
  if (v === null && schema.nullable) return;

  if (schema.type) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!types.some((t) => typeMatches(v, t))) {
      errors.push(`${path}: expected type ${types.join("|")}, got ${jsonType(v)}`);
      return; // type wrong → don't cascade child errors
    }
  }

  if (schema.enum && !schema.enum.some((e) => deepEqual(e, v))) {
    errors.push(`${path}: value not in enum ${JSON.stringify(schema.enum)}`);
  }

  if (jsonType(v) === "object" && v && typeof v === "object") {
    const obj = v as Record<string, unknown>;
    for (const req of schema.required ?? []) {
      if (!(req in obj)) errors.push(`${path}: missing required property "${req}"`);
    }
    if (schema.properties) {
      for (const [key, sub] of Object.entries(schema.properties)) {
        if (key in obj) walk(obj[key], sub, `${path}.${key}`, errors);
      }
    }
  }

  if (Array.isArray(v) && schema.items) {
    v.forEach((item, i) => walk(item, schema.items!, `${path}[${i}]`, errors));
  }
}

function deepEqual(a: unknown, b: unknown): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

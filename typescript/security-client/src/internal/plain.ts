/** Small type checks and helpers that more than one folder of the package uses. */

export type Plain = Record<string, unknown>;

/** True for a JSON object. It is false for `null` and for an array. */
export const isPlain = (value: unknown): value is Plain =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/** The Node.js error code of an error, for example `ENOENT`. */
export const codeOf = (error: unknown): string | undefined =>
  (error as NodeJS.ErrnoException | undefined)?.code;

const SAFE_WORD = /^[A-Za-z0-9_.-]{1,64}$/;

/**
 * A cause that is safe to keep in an error of a request that carries a secret. An error from a
 * host `fetch` or from a response stream can hold the request data in its message or its
 * properties. This keeps only the error name and the system code, and only when they are short
 * plain words.
 */
export function safeCause(cause: unknown): Error {
  const name = (cause as { name?: unknown } | undefined)?.name;
  const code = codeOf(cause);
  const parts = [name, code].filter(
    (part): part is string => typeof part === "string" && SAFE_WORD.test(part),
  );
  return new Error(parts.length > 0 ? parts.join(" ") : "Error");
}

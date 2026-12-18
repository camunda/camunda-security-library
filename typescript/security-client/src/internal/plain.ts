/** Small type checks and helpers that more than one folder of the package uses. */

export type Plain = Record<string, unknown>;

/** True for a JSON object. It is false for `null` and for an array. */
export const isPlain = (value: unknown): value is Plain =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/** The Node.js error code of an error, for example `ENOENT`. */
export const codeOf = (error: unknown): string | undefined =>
  (error as NodeJS.ErrnoException | undefined)?.code;

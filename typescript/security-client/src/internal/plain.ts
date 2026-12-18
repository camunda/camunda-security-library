/** Small type checks and helpers that more than one folder of the package uses. */

export type Plain = Record<string, unknown>;

/** True for a JSON object. It is false for `null` and for an array. */
export const isPlain = (value: unknown): value is Plain =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const MAX_DISPLAY_TEXT = 200;

/**
 * The text of the IdP or of a token for display: no control characters, no format characters (such
 * as the bidi override U+202E), and not too long. Compare the original text first. Use this only
 * for the text that goes into an error.
 */
export const plainText = (text: string): string =>
  text.replace(/[\p{Cc}\p{Cf}]/gu, "").slice(0, MAX_DISPLAY_TEXT);

/** The Node.js error code of an error, for example `ENOENT`. */
export const codeOf = (error: unknown): string | undefined =>
  (error as NodeJS.ErrnoException | undefined)?.code;

/**
 * The error names and codes that the package copies into a cause. Each one is a fixed label. A
 * value that an error holds is never copied, because the host `fetch` can put the request data
 * (the refresh token) into any text of its error. A pattern would let a secret through when it has
 * the shape of a code, so the lists are exact.
 */
const SAFE_NAMES: ReadonlySet<string> = new Set([
  "Error",
  "TypeError",
  "RangeError",
  "SyntaxError",
  "AbortError",
  "TimeoutError",
]);

const SAFE_CODES: ReadonlySet<string> = new Set([
  // Node.js system errors.
  "ECONNREFUSED",
  "ECONNRESET",
  "ECONNABORTED",
  "ENOTFOUND",
  "ETIMEDOUT",
  "EAI_AGAIN",
  "EPIPE",
  "EHOSTUNREACH",
  "ENETUNREACH",
  // TLS.
  "CERT_HAS_EXPIRED",
  "DEPTH_ZERO_SELF_SIGNED_CERT",
  "SELF_SIGNED_CERT_IN_CHAIN",
  "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
  "ERR_TLS_CERT_ALTNAME_INVALID",
  // undici, the client of the Node.js `fetch`.
  "UND_ERR_ABORTED",
  "UND_ERR_BODY_TIMEOUT",
  "UND_ERR_CLOSED",
  "UND_ERR_CONNECT_TIMEOUT",
  "UND_ERR_HEADERS_TIMEOUT",
  "UND_ERR_SOCKET",
]);

const allowed = (
  value: unknown,
  list: ReadonlySet<string>,
): string | undefined =>
  typeof value === "string" && list.has(value) ? value : undefined;

/**
 * A cause that is safe to keep in an error of a request that carries a secret. An error from a
 * host `fetch` or from a response stream can hold the request data in its message or in any
 * property. The result is a new error whose message has the error name and the system code, each
 * only when it is in a fixed list. The code of the nested `cause` counts too, because undici puts
 * the system code there.
 */
export function safeCause(cause: unknown): Error {
  const inner = (cause as { cause?: unknown } | undefined)?.cause;
  const name = allowed(
    (cause as { name?: unknown } | undefined)?.name,
    SAFE_NAMES,
  );
  const code =
    allowed(codeOf(cause), SAFE_CODES) ?? allowed(codeOf(inner), SAFE_CODES);
  return new Error([name ?? "Error", code].filter(Boolean).join(" "));
}

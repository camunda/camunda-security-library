/** The key of a login and the name of its file. See ADR-0060, decisions D2 and D3. */
import { createHash } from "node:crypto";
import type { RequestParameters } from "../types.ts";

/** A string with no unpaired surrogate. It is `String.prototype.isWellFormed`, which the lib target lacks. */
const UNPAIRED_SURROGATE =
  /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const isWellFormed = (text: string): boolean => !UNPAIRED_SURROGATE.test(text);

/**
 * The name of the token file of a key, without the extension: the SHA-256 of the key, in hex.
 *
 * The input is the UTF-8 bytes of the key. UTF-8 cannot encode an unpaired surrogate: it writes
 * U+FFFD instead, so two different keys could give the same bytes. A key that is not well-formed
 * (it has an unpaired surrogate) gets another input: the byte 0xFF, then the UTF-16LE bytes of the
 * key. UTF-8 never gives the byte 0xFF, so no well-formed key can give this input. The result is
 * that two different keys never share a file name.
 */
export function fileHashOf(key: string): string {
  const input = isWellFormed(key)
    ? Buffer.from(key, "utf8")
    : Buffer.concat([Buffer.from([0xff]), Buffer.from(key, "utf16le")]);
  return createHash("sha256").update(input).digest("hex");
}

export const FILE_NAME_PATTERN = /^[0-9a-f]{64}\.json$/;

/** A temporary file of a write that did not finish: `.<hash>.json.<id>.tmp`. Group 1 is the hash. */
export const TEMP_FILE_PATTERN = /^\.([0-9a-f]{64})\.json\..+\.tmp$/;

export const tokenFileName = (hash: string): string => `${hash}.json`;

/**
 * The key when the host gives none: the issuer, the client ID and all request parameters. The
 * order of the parameters, and the order of the values of one parameter, do not change the key.
 * The key is a JSON text, so no choice of values can make two inputs give the same text.
 */
export function defaultKey(input: {
  issuer: string;
  clientId: string;
  requestParameters: RequestParameters;
}): string {
  const parameters = Object.entries(input.requestParameters)
    .map(([name, value]): [string, string[]] => [
      name,
      (Array.isArray(value) ? [...value] : [value]).sort(),
    ])
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return JSON.stringify([input.issuer, input.clientId, parameters]);
}

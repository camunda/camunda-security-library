/** The key of a login and the name of its file. See ADR-0060, decisions D2 and D3. */
import { createHash } from "node:crypto";
import type { RequestParameters } from "../types.ts";

/** The name of the token file of a key, without the extension: the SHA-256 of the key, in hex. */
export function fileHashOf(key: string): string {
  return createHash("sha256").update(key, "utf8").digest("hex");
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

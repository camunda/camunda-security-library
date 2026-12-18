/**
 * The token file of a key (ADR-0060, decision D3) and its check. The package has no runtime
 * dependency, so the check is by hand.
 */
import { isPlain, type Plain } from "../internal/plain.ts";
import { isPlainHttpUrl } from "../internal/url.ts";
import type { Identity, RequestParameters } from "../types.ts";

/** The version of the token file that this package writes and reads. */
export const FILE_VERSION = 1;

export interface StoredTokens {
  accessToken: string;
  /** Epoch milliseconds. */
  expiresAt: number;
  /**
   * When the package sent the token request that got these tokens, in epoch milliseconds. It is
   * not the time of the answer, so a slow answer never makes a token look valid for too long. `expiresAt - obtainedAt` is the lifetime of the access token. Files of older versions
   * of the package have no such field. The version of the file does not change for it.
   */
  obtainedAt?: number;
  refreshToken?: string;
  idToken?: string;
}

/** The content of one token file. */
export interface TokenFile {
  version: typeof FILE_VERSION;
  key: string;
  url: string;
  issuer: string;
  clientId: string;
  requestParameters: RequestParameters;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  /** The IdP may have none. Then a logout cannot revoke the token. */
  revocationEndpoint?: string;
  /**
   * The IdP said that it sends `iss` in each callback (RFC 9207). Then a callback with no `iss`
   * is refused. A file with no value means that the IdP did not say so.
   */
  issParameterSupported?: boolean;
  acceptedAudiences: string[];
  allowHttp: boolean;
  port?: number;
  identity: Identity;
  tokens: StoredTokens;
}

export type ParsedTokenFile =
  | { kind: "ok"; file: TokenFile }
  /** `key` is the stored key, when the file is a JSON object with a text `key`. */
  | { kind: "newer"; found: number; key?: string }
  /** `key` is the stored key, when the file is a JSON object with a text `key`. */
  | { kind: "invalid"; key?: string };

const isText = (v: unknown): v is string => typeof v === "string" && v !== "";
const isOptionalText = (v: unknown): boolean => v === undefined || isText(v);
const isTextArray = (v: unknown): v is string[] =>
  Array.isArray(v) && v.every((x) => typeof x === "string");

function isParameters(v: unknown): v is RequestParameters {
  return (
    isPlain(v) &&
    Object.values(v).every((x) => typeof x === "string" || isTextArray(x))
  );
}

function isIdentity(v: unknown): v is Identity {
  return (
    isPlain(v) &&
    isText(v.issuer) &&
    isText(v.subject) &&
    (v.username === undefined || typeof v.username === "string")
  );
}

function isTokens(v: unknown): v is StoredTokens {
  return (
    isPlain(v) &&
    isText(v.accessToken) &&
    typeof v.expiresAt === "number" &&
    Number.isFinite(v.expiresAt) &&
    (v.obtainedAt === undefined ||
      (typeof v.obtainedAt === "number" && Number.isFinite(v.obtainedAt))) &&
    isOptionalText(v.refreshToken) &&
    isOptionalText(v.idToken)
  );
}

function isTokenFile(v: Plain): boolean {
  return (
    v.version === FILE_VERSION &&
    typeof v.key === "string" &&
    isText(v.url) &&
    isPlainHttpUrl(v.issuer) &&
    isText(v.clientId) &&
    isParameters(v.requestParameters) &&
    isText(v.authorizationEndpoint) &&
    isText(v.tokenEndpoint) &&
    isOptionalText(v.revocationEndpoint) &&
    (v.issParameterSupported === undefined ||
      typeof v.issParameterSupported === "boolean") &&
    isTextArray(v.acceptedAudiences) &&
    typeof v.allowHttp === "boolean" &&
    // The range check belongs to the login (`port-unavailable`). Other calls ignore the port.
    (v.port === undefined ||
      (typeof v.port === "number" && Number.isFinite(v.port))) &&
    isIdentity(v.identity) &&
    isTokens(v.tokens)
  );
}

/**
 * Copy the known fields only, so that an extra property of a file never reaches a reader, and a
 * rewrite of the file never writes it back.
 */
function knownFields(file: TokenFile): TokenFile {
  const { issuer, subject, username } = file.identity;
  const { accessToken, expiresAt, obtainedAt, refreshToken, idToken } =
    file.tokens;
  return {
    version: FILE_VERSION,
    key: file.key,
    url: file.url,
    issuer: file.issuer,
    clientId: file.clientId,
    requestParameters: file.requestParameters,
    authorizationEndpoint: file.authorizationEndpoint,
    tokenEndpoint: file.tokenEndpoint,
    ...(file.revocationEndpoint === undefined
      ? {}
      : { revocationEndpoint: file.revocationEndpoint }),
    ...(file.issParameterSupported === undefined
      ? {}
      : { issParameterSupported: file.issParameterSupported }),
    acceptedAudiences: file.acceptedAudiences,
    allowHttp: file.allowHttp,
    ...(file.port === undefined ? {} : { port: file.port }),
    identity: {
      issuer,
      subject,
      ...(username === undefined ? {} : { username }),
    },
    tokens: {
      accessToken,
      expiresAt,
      ...(obtainedAt === undefined ? {} : { obtainedAt }),
      ...(refreshToken === undefined ? {} : { refreshToken }),
      ...(idToken === undefined ? {} : { idToken }),
    },
  };
}

/**
 * Check the text of a token file. A `version` above {@link FILE_VERSION} is reported before the
 * rest is read, because a newer file can have another shape. Any other problem is `invalid`. A
 * newer file and an invalid file keep their `key`, if they have a text one.
 */
export function parseTokenFile(text: string): ParsedTokenFile {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return { kind: "invalid" };
  }
  if (!isPlain(value)) {
    return { kind: "invalid" };
  }
  const { version } = value;
  if (Number.isInteger(version) && (version as number) > FILE_VERSION) {
    return typeof value.key === "string"
      ? { kind: "newer", found: version as number, key: value.key }
      : { kind: "newer", found: version as number };
  }
  if (!isTokenFile(value)) {
    // Keep the key that the file names, so that the store never takes the file of another key.
    return typeof value.key === "string"
      ? { kind: "invalid", key: value.key }
      : { kind: "invalid" };
  }
  // Copy the known fields only, so that an extra property of a file never reaches a reader, and a
  // rewrite of the file never writes it back.
  return { kind: "ok", file: knownFields(value as unknown as TokenFile) };
}

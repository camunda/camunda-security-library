/**
 * Read the discovery document of `/.well-known/camunda-auth` by hand. The package has no runtime
 * dependency, so there is no schema validator here. The rules follow ADR 0003 of the PDP
 * repository, item 7, and the JSON Schema in `schemas/camunda-auth/v1/`.
 */

/** The version of the document that this package knows. */
export const SUPPORTED_VERSION = 1;

/** A request parameter with a constant value: a string, or an array of strings. */
export type RequestParameters = Record<string, string | string[]>;

/** One advertised client, in the normalized shape. */
export interface DiscoveredClient {
  /** The ID of the registration in CSL. */
  id: string;
  name?: string;
  issuer: string;
  /** The ID of the public client at the IdP. */
  clientId: string;
  authorizationRequest: RequestParameters;
  acceptedAudiences: string[];
}

export type ParsedDocument =
  | { kind: "ok"; version: number; clients: DiscoveredClient[] }
  | { kind: "unsupported-version"; version: number }
  | { kind: "invalid" };

type PlainObject = Record<string, unknown>;

function isPlainObject(value: unknown): value is PlainObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((v) => typeof v === "string");
}

/**
 * The parameters that the login sets itself. The document cannot set them. ADR 0003, item 7.5.
 * The login sets `prompt` after all other parameters.
 */
const CLIENT_OWNED_PARAMETERS: ReadonlySet<string> = new Set([
  "response_type",
  "client_id",
  "redirect_uri",
  "state",
  "nonce",
  "code_challenge",
  "code_challenge_method",
  "response_mode",
  "request",
  "request_uri",
  "prompt",
]);

/**
 * Keep the keys with a string or an array of strings. Drop any other key and the keys that the
 * client owns. `scope` is always a
 * string. `Object.fromEntries` makes own data properties, so a key `__proto__` stays plain data.
 */
function readAuthorizationRequest(value: unknown): RequestParameters {
  if (!isPlainObject(value)) {
    return {};
  }
  const entries = Object.entries(value).filter(
    ([key, v]) =>
      !CLIENT_OWNED_PARAMETERS.has(key) &&
      (typeof v === "string" || (key !== "scope" && isStringArray(v))),
  ) as [string, string | string[]][];
  return Object.fromEntries(entries);
}

/**
 * Characters that `new URL` strips or percent-encodes, but that stay in the original string: the
 * ASCII control characters and space, DEL, the C1 controls, the zero width characters, the line and
 * paragraph separators, the bidirectional marks, embeddings, overrides and isolates, and the byte
 * order mark.
 */
const UNSAFE_URL_CHARACTERS =
  // biome-ignore lint/suspicious/noControlCharactersInRegex: the control characters are the point.
  /[\u0000-\u0020\u007f-\u009f\u061c\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]/;

/**
 * An issuer is safe when it is an http(s) URL with no user name, no password, no query, no
 * fragment, and no space, control character or invisible direction character. The check only
 * decides if the entry is usable. The issuer string itself stays as it is.
 */
function isSafeIssuer(issuer: string): boolean {
  // Such a character could reach a log or an error detail, so the entry is skipped.
  if (UNSAFE_URL_CHARACTERS.test(issuer)) {
    return false;
  }
  let url: URL;
  try {
    url = new URL(issuer);
  } catch {
    return false;
  }
  return (
    (url.protocol === "http:" || url.protocol === "https:") &&
    url.username === "" &&
    url.password === "" &&
    url.search === "" &&
    url.hash === "" &&
    !/[?#]/.test(issuer)
  );
}

/** Read one entry. Returns `undefined` for an entry that the client skips. */
function readClient(entry: unknown): DiscoveredClient | undefined {
  if (!isPlainObject(entry)) {
    return undefined;
  }
  const { id, name, issuer, client_id: clientId } = entry;
  if (
    !isNonEmptyString(id) ||
    !isNonEmptyString(issuer) ||
    !isSafeIssuer(issuer) ||
    !isNonEmptyString(clientId)
  ) {
    return undefined;
  }
  const accepted = entry.accepted_audiences;
  return {
    id,
    ...(typeof name === "string" ? { name } : {}),
    issuer,
    clientId,
    authorizationRequest: readAuthorizationRequest(entry.authorization_request),
    acceptedAudiences: Array.isArray(accepted)
      ? accepted.filter((a): a is string => typeof a === "string")
      : [],
  };
}

/**
 * Check the top level of the document and read the usable clients. A version above
 * {@link SUPPORTED_VERSION} is reported before the shape of `clients` is read, because a newer
 * document can change that shape. Of two entries with the same `id`, the first one stays.
 */
export function parseDocument(body: unknown): ParsedDocument {
  if (!isPlainObject(body)) {
    return { kind: "invalid" };
  }
  const { version, clients } = body;
  if (!Number.isInteger(version) || (version as number) < 1) {
    return { kind: "invalid" };
  }
  if ((version as number) > SUPPORTED_VERSION) {
    return { kind: "unsupported-version", version: version as number };
  }
  if (!Array.isArray(clients)) {
    return { kind: "invalid" };
  }
  const seen = new Set<string>();
  const usable: DiscoveredClient[] = [];
  for (const entry of clients) {
    const parsed = readClient(entry);
    if (parsed && !seen.has(parsed.id)) {
      seen.add(parsed.id);
      usable.push(parsed);
    }
  }
  return { kind: "ok", version: version as number, clients: usable };
}

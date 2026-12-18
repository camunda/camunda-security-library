/**
 * Read and check `/.well-known/camunda-auth` of a component. Internal: the package exports this
 * function when the login (#927) uses it.
 */
import type { AuthContext } from "../context.ts";
import { AuthError } from "../errors.ts";
import { getJson, type JsonFailure, MAX_BODY_BYTES } from "../internal/http.ts";
import { REQUEST_TIMEOUT_MS } from "../store/internals.ts";
import {
  type DiscoveredClient,
  parseDocument,
  SUPPORTED_VERSION,
} from "./document.ts";

export type { DiscoveredClient, RequestParameters } from "./document.ts";

/** The largest answer that the package reads. A real document is a few KiB. */
export { MAX_BODY_BYTES };

export interface DiscoveryInput {
  /** The URL of the component. */
  url: string;
  /** The ID of the CSL registration. It selects one advertised client. */
  id?: string;
}

export interface DiscoveryResult {
  /** The URL of the component, without a trailing slash. The API base. */
  componentUrl: string;
  discoveryUrl: string;
  client: DiscoveredClient;
}

type DiscoveryContext = Pick<AuthContext, "fetch" | "signal"> & {
  /** The time limit of the request and of the read of the body. */
  timeoutMs?: number;
};

const WELL_KNOWN_PATH = "/.well-known/camunda-auth";

/** The text for `details.url` when the input is not a usable URL. It never echoes the input. */
const UNUSABLE_URL = "(invalid URL)";

const rejectUrl = (message: string): AuthError<"discovery-failed"> =>
  new AuthError("discovery-failed", message, { url: UNUSABLE_URL });

/**
 * Turn the URL of the host into the URL of the component, with no trailing slash. The result has
 * no user name, no password, no query and no fragment, so it is safe in a message and in
 * `details`. The function rejects, before any request, a URL that:
 *
 * - is not a URL, or does not use http or https. The rule that http is only for loopback hosts
 *   belongs to the login.
 * - has a user name or a password. A secret in a URL must not go in a log or in an error.
 * - has a query. A query is not part of a component URL, and it can hold a secret.
 *
 * The function drops a fragment and a `/.well-known/camunda-auth` suffix.
 */
function componentUrlOf(input: string): string {
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    throw rejectUrl("The component URL is not a valid URL.");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw rejectUrl(
      `The component URL must use http or https, not ${url.protocol}`,
    );
  }
  if (url.username !== "" || url.password !== "") {
    throw rejectUrl(
      "The component URL must not contain a user name or a password.",
    );
  }
  if (url.search !== "") {
    throw rejectUrl("The component URL must not contain a query.");
  }
  let path = url.pathname.replace(/\/+$/, "");
  if (path.endsWith(WELL_KNOWN_PATH)) {
    path = path.slice(0, -WELL_KNOWN_PATH.length).replace(/\/+$/, "");
  }
  return `${url.origin}${path}`;
}

const failed = (
  message: string,
  details: { url: string; status?: number },
  cause?: Error,
): AuthError<"discovery-failed"> =>
  new AuthError(
    "discovery-failed",
    message,
    details,
    cause === undefined ? undefined : { cause },
  );

/** The error of the discovery for a failure of the read. The cause is a safe summary. */
function failureOf(discoveryUrl: string, f: JsonFailure): AuthError {
  const url = { url: discoveryUrl };
  switch (f.kind) {
    case "request":
      return failed(`The request for ${discoveryUrl} failed.`, url, f.cause);
    case "status":
      return f.status === 404
        ? new AuthError(
            "discovery-not-found",
            `${discoveryUrl} does not exist. The component is old, the URL is wrong or the tenant is unknown.`,
            url,
          )
        : failed(`${discoveryUrl} answered with the status ${f.status}.`, {
            ...url,
            status: f.status,
          });
    case "unreadable":
      return failed(
        `The answer of ${discoveryUrl} cannot be read.`,
        { ...url, status: f.status },
        f.cause,
      );
    case "too-large":
      return failed(
        `The answer of ${discoveryUrl} is larger than ${MAX_BODY_BYTES} bytes.`,
        { ...url, status: f.status },
      );
    case "not-json":
      return failed(`The answer of ${discoveryUrl} is not valid JSON.`, {
        ...url,
        status: f.status,
      });
  }
}

function selectClient(
  clients: DiscoveredClient[],
  id: string | undefined,
  discoveryUrl: string,
): DiscoveredClient {
  const [first, ...rest] = clients;
  if (!first) {
    throw new AuthError("no-clients", `${discoveryUrl} advertises no client.`, {
      url: discoveryUrl,
    });
  }
  if (id === undefined && rest.length === 0) {
    return first;
  }
  if (id === undefined) {
    throw new AuthError(
      "multiple-clients",
      `${discoveryUrl} advertises more than one client. Select one by its id.`,
      {
        clients: clients.map((c) => ({
          id: c.id,
          ...(c.name === undefined ? {} : { name: c.name }),
          issuer: c.issuer,
          clientId: c.clientId,
        })),
      },
    );
  }
  const match = clients.find((c) => c.id === id);
  if (!match) {
    throw new AuthError(
      "client-not-found",
      `${discoveryUrl} advertises no client with the id "${id}".`,
      { id, available: clients.map((c) => c.id) },
    );
  }
  return match;
}

/**
 * Read the discovery document of a component and select one client.
 *
 * @throws AuthError `discovery-not-found`, `discovery-failed`, `aborted`, `unsupported-version`,
 *   `no-clients`, `multiple-clients` or `client-not-found`.
 */
export async function discoverClient(
  input: DiscoveryInput,
  ctx: DiscoveryContext,
): Promise<DiscoveryResult> {
  const componentUrl = componentUrlOf(input.url);
  const discoveryUrl = `${componentUrl}${WELL_KNOWN_PATH}`;

  // No Authorization header: the document is public. A redirect is an error.
  const { body, status } = await getJson(
    discoveryUrl,
    ctx,
    ctx.timeoutMs ?? REQUEST_TIMEOUT_MS,
    (failure) => failureOf(discoveryUrl, failure),
  );

  const parsed = parseDocument(body);
  if (parsed.kind === "unsupported-version") {
    throw new AuthError(
      "unsupported-version",
      `The discovery document has the version ${parsed.version}. This client knows the version ${SUPPORTED_VERSION}. Update the client.`,
      {
        source: "discovery",
        found: parsed.version,
        supported: SUPPORTED_VERSION,
      },
    );
  }
  if (parsed.kind === "invalid") {
    throw new AuthError(
      "discovery-failed",
      `The answer of ${discoveryUrl} is not a discovery document.`,
      { url: discoveryUrl, status },
    );
  }
  return {
    componentUrl,
    discoveryUrl,
    client: selectClient(parsed.clients, input.id, discoveryUrl),
  };
}

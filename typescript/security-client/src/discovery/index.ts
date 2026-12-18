/**
 * Read and check `/.well-known/camunda-auth` of a component. Internal: the package exports this
 * function when the login (#927) uses it.
 */
import type { AuthContext } from "../context.ts";
import { AuthError } from "../errors.ts";
import {
  type DiscoveredClient,
  parseDocument,
  SUPPORTED_VERSION,
} from "./document.ts";

export type { DiscoveredClient, RequestParameters } from "./document.ts";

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

type DiscoveryContext = Pick<AuthContext, "fetch" | "signal">;

const WELL_KNOWN_PATH = "/.well-known/camunda-auth";

/** The largest answer that the package reads. A real document is a few KiB. */
export const MAX_BODY_BYTES = 1024 * 1024;

const aborted = (cause?: unknown): AuthError<"aborted"> =>
  new AuthError("aborted", "The call was cancelled.", {}, { cause });

function throwIfAborted(signal: AbortSignal | undefined): void {
  if (signal?.aborted) {
    throw aborted(signal.reason);
  }
}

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

/**
 * Free the connection of an answer that the package does not read. The cancel starts but is not
 * awaited: the cancel of one branch of a tee waits for the other branch, so it can never settle.
 */
function discard(response: Response): void {
  // The answer is dropped. A failed cancel changes nothing for the caller.
  response.body?.cancel().catch(() => undefined);
}

/** Send the request. A failure gives `aborted` or `discovery-failed`. */
async function request(
  discoveryUrl: string,
  ctx: DiscoveryContext,
): Promise<Response> {
  throwIfAborted(ctx.signal);
  const doFetch = ctx.fetch ?? globalThis.fetch;
  try {
    // No Authorization header: the document is public. A redirect is an error, because it could
    // send the request to another host.
    return await doFetch(discoveryUrl, {
      headers: { accept: "application/json" },
      redirect: "error",
      signal: ctx.signal,
    });
  } catch (cause) {
    throwIfAborted(ctx.signal);
    throw new AuthError(
      "discovery-failed",
      `The request for ${discoveryUrl} failed.`,
      { url: discoveryUrl },
      { cause },
    );
  }
}

/** Read chunks up to {@link MAX_BODY_BYTES}. Cancels the stream when the body is larger. */
async function readChunks(
  reader: ReadableStreamDefaultReader<Uint8Array>,
): Promise<string | undefined> {
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    size += value.byteLength;
    if (size > MAX_BODY_BYTES) {
      reader.cancel().catch(() => undefined);
      return undefined;
    }
    chunks.push(value);
  }
  // TextDecoder strips a leading byte-order mark, like Response.json().
  return new TextDecoder("utf-8").decode(Buffer.concat(chunks));
}

/**
 * Read the body up to {@link MAX_BODY_BYTES}. An abort cancels the reader, so a stream that
 * ignores the signal cannot hang the call. The caller checks the signal after the read.
 */
async function readText(
  response: Response,
  signal: AbortSignal | undefined,
): Promise<string | undefined> {
  const declared = Number(response.headers.get("content-length"));
  if (declared > MAX_BODY_BYTES) {
    discard(response);
    return undefined;
  }
  const reader = response.body?.getReader();
  if (!reader) {
    return "";
  }
  const onAbort = () => {
    reader.cancel().catch(() => undefined);
  };
  signal?.addEventListener("abort", onAbort, { once: true });
  try {
    if (signal?.aborted) {
      onAbort();
    }
    return await readChunks(reader);
  } finally {
    signal?.removeEventListener("abort", onAbort);
  }
}

async function readBody(
  response: Response,
  discoveryUrl: string,
  signal: AbortSignal | undefined,
): Promise<unknown> {
  const details = { url: discoveryUrl, status: response.status };
  let text: string | undefined;
  try {
    text = await readText(response, signal);
  } catch (cause) {
    throwIfAborted(signal);
    throw new AuthError(
      "discovery-failed",
      `The answer of ${discoveryUrl} cannot be read.`,
      details,
      { cause },
    );
  }
  throwIfAborted(signal);
  if (text === undefined) {
    throw new AuthError(
      "discovery-failed",
      `The answer of ${discoveryUrl} is larger than ${MAX_BODY_BYTES} bytes.`,
      details,
    );
  }
  try {
    return JSON.parse(text);
  } catch {
    // No cause: the message of a JSON error holds a part of the response text.
    throw new AuthError(
      "discovery-failed",
      `The answer of ${discoveryUrl} is not valid JSON.`,
      details,
    );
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

/** Check the status. An answer that is not usable gives an error, and its body is dropped. */
async function rejectBadStatus(
  response: Response,
  discoveryUrl: string,
  signal: AbortSignal | undefined,
): Promise<void> {
  if (response.status !== 404 && response.ok && !signal?.aborted) {
    return;
  }
  discard(response);
  throwIfAborted(signal);
  if (response.status === 404) {
    throw new AuthError(
      "discovery-not-found",
      `${discoveryUrl} does not exist. The component is old, the URL is wrong or the tenant is unknown.`,
      { url: discoveryUrl },
    );
  }
  throw new AuthError(
    "discovery-failed",
    `${discoveryUrl} answered with the status ${response.status}.`,
    { url: discoveryUrl, status: response.status },
  );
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

  const response = await request(discoveryUrl, ctx);
  await rejectBadStatus(response, discoveryUrl, ctx.signal);
  const body = await readBody(response, discoveryUrl, ctx.signal);
  throwIfAborted(ctx.signal);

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
      { url: discoveryUrl, status: response.status },
    );
  }
  return {
    componentUrl,
    discoveryUrl,
    client: selectClient(parsed.clients, input.id, discoveryUrl),
  };
}

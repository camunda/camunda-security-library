import { createHash } from "node:crypto";
import type { AuthContext, AuthEvent } from "../../src/context.ts";
import { fakeFetch, jsonResponse, type RecordedCall } from "./fake-fetch.ts";

export const COMPONENT = "https://oc.example.com";
export const ISSUER = "https://idp.example.com/realms/csl";
export const CLIENT_ID = "c8ctl";
export const AUDIENCE = "camunda-api";

export const makeJwt = (claims: Record<string, unknown>): string =>
  [{ alg: "RS256", typ: "JWT" }, claims, "signature"]
    .map((part) =>
      // The signature is a placeholder, but its text must be valid base64url.
      Buffer.from(
        typeof part === "string" ? part : JSON.stringify(part),
      ).toString("base64url"),
    )
    .join(".");

export const goodAccessToken = (extra: Record<string, unknown> = {}): string =>
  makeJwt({
    iss: ISSUER,
    aud: [AUDIENCE],
    sub: "user-1",
    preferred_username: "alice",
    exp: Math.floor(Date.now() / 1000) + 300,
    ...extra,
  });

export const discoveryDocument = (
  client: Record<string, unknown> = {},
): unknown => ({
  version: 1,
  clients: [
    {
      id: "oc",
      issuer: ISSUER,
      client_id: CLIENT_ID,
      authorization_request: {
        scope: "openid offline_access camunda-api",
        clusterid: "cluster-7",
      },
      accepted_audiences: [AUDIENCE],
      ...client,
    },
  ],
});

export const openIdConfiguration = (extra: object = {}): unknown => ({
  issuer: ISSUER,
  authorization_endpoint: `${ISSUER}/protocol/openid-connect/auth`,
  token_endpoint: `${ISSUER}/protocol/openid-connect/token`,
  revocation_endpoint: `${ISSUER}/protocol/openid-connect/revoke`,
  ...extra,
});

export interface Fake {
  /** Answers for each URL. A test replaces an entry to change what the IdP says. */
  answers: {
    discovery: (call: RecordedCall) => Response;
    config: (call: RecordedCall) => Response;
    token: (call: RecordedCall) => Response;
  };
  calls: RecordedCall[];
  fetch: typeof fetch;
  tokenForm: () => URLSearchParams;
}

/** A component, an issuer and a token endpoint behind one fake `fetch`. */
export function fakeIdp(): Fake {
  const answers: Fake["answers"] = {
    discovery: () => jsonResponse(discoveryDocument()),
    config: () => jsonResponse(openIdConfiguration()),
    token: () =>
      jsonResponse({
        access_token: goodAccessToken(),
        token_type: "Bearer",
        expires_in: 300,
        refresh_token: "refresh-1",
      }),
  };
  const { fetch, calls } = fakeFetch((call) => {
    const { pathname } = new URL(call.url);
    if (pathname.endsWith("/.well-known/camunda-auth")) {
      return answers.discovery(call);
    }
    if (pathname.endsWith("/.well-known/openid-configuration")) {
      return answers.config(call);
    }
    if (pathname.endsWith("/token")) {
      return answers.token(call);
    }
    return new Response("unexpected", { status: 599 });
  });
  const tokenForm = (): URLSearchParams => {
    const call = calls.find((c) => c.url.endsWith("/token"));
    return new URLSearchParams(String(call?.init?.body ?? ""));
  };
  return { answers, calls, fetch, tokenForm };
}

/** Do what the browser does at the end of a login: call the redirect URI. */
export async function callback(
  authorizationUrl: string,
  params: Record<string, string> = { code: "code-1" },
  mutate: (query: URLSearchParams) => void = () => undefined,
): Promise<Response> {
  const url = new URL(authorizationUrl);
  const target = new URL(url.searchParams.get("redirect_uri") ?? "");
  target.searchParams.set("state", url.searchParams.get("state") ?? "");
  for (const [name, value] of Object.entries(params)) {
    target.searchParams.set(name, value);
  }
  mutate(target.searchParams);
  return globalThis.fetch(target);
}

export const challengeOf = (verifier: string): string =>
  createHash("sha256").update(verifier).digest("base64url");

/** The hosts that the login tests use as a component. Tests that check the list pass their own. */
export const TEST_ALLOWED_HOSTS: Record<string, string[]> = {
  [ISSUER]: [new URL(COMPONENT).hostname, "localhost", "127.0.0.1", "[::1]"],
};

export interface Session {
  ctx: AuthContext;
  events: AuthEvent[];
  /** The authorization URLs that the login opened. */
  opened: URL[];
}

export function session(
  tokenDir: string,
  fake: Fake,
  extra: Partial<AuthContext> = {},
  browser: (url: string) => Promise<unknown> = (url) => callback(url),
): Session {
  const events: AuthEvent[] = [];
  const opened: URL[] = [];
  const ctx: AuthContext = {
    tokenDir,
    fetch: fake.fetch,
    onEvent: (event) => events.push(event),
    openUrl: async (url) => {
      opened.push(new URL(url));
      await browser(url);
    },
    // The host check fails closed without a host list, so the default context allows the test
    // hosts.
    allowedHosts: TEST_ALLOWED_HOSTS,
    ...extra,
  };
  return { ctx, events, opened };
}

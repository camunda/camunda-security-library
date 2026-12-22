/** The authorization request of the login. See ADR-0060 and the discovery document rules. */
import { CLIENT_OWNED_PARAMETERS } from "../discovery/document.ts";
import type { RequestParameters } from "../types.ts";

export interface AuthorizationRequest {
  endpoint: string;
  clientId: string;
  redirectUri: string;
  state: string;
  codeChallenge: string;
  /** The advertised parameters, for example `scope` and `clusterid`. */
  parameters: RequestParameters;
  /** Only when the host asks for it. The document never sets it. */
  prompt?: "login";
}

/**
 * Build the authorization URL. The client sets `response_type`, `client_id`, `redirect_uri`,
 * `state`, `code_challenge` and `code_challenge_method` itself. A parameter that the client owns
 * never comes from `parameters`, also not when a changed token file holds it. A list value gives
 * one query parameter for each element.
 */
export function buildAuthorizationUrl(request: AuthorizationRequest): string {
  const url = new URL(request.endpoint);
  const query = url.searchParams;
  // The endpoint can carry a parameter that the client owns. The client sets its own value.
  for (const name of CLIENT_OWNED_PARAMETERS) {
    query.delete(name);
  }
  query.set("response_type", "code");
  query.set("client_id", request.clientId);
  query.set("redirect_uri", request.redirectUri);
  query.set("state", request.state);
  query.set("code_challenge", request.codeChallenge);
  query.set("code_challenge_method", "S256");
  for (const [name, value] of Object.entries(request.parameters)) {
    if (CLIENT_OWNED_PARAMETERS.has(name)) {
      continue;
    }
    // The endpoint can carry the same key. The advertised value replaces it.
    query.delete(name);
    for (const v of Array.isArray(value) ? value : [value]) {
      query.append(name, v);
    }
  }
  if (request.prompt === "login") {
    query.set("prompt", "login");
  }
  return url.toString();
}

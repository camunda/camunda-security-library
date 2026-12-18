/** Read the OpenID configuration of an issuer. See ADR-0060, error `idp-request-failed`. */
import type { AuthContext } from "../context.ts";
import { AuthError } from "../errors.ts";
import { throwIfAborted } from "../internal/abort.ts";
import { getJson } from "../internal/http.ts";
import { isPlain } from "../internal/plain.ts";
import {
  assertPlainIssuer,
  assertSecureUrl,
  isHttpUrl,
} from "../internal/url.ts";

export interface OpenIdConfiguration {
  authorizationEndpoint: string;
  tokenEndpoint: string;
  /** The IdP may have none, or the package drops one that it must not use. */
  revocationEndpoint?: string;
  /**
   * `authorization_response_iss_parameter_supported` is the boolean `true` (RFC 9207, section 3).
   * Then the callback of the IdP always has an `iss`.
   */
  issParameterSupported: boolean;
}

type ConfigContext = Pick<AuthContext, "fetch" | "signal">;

const failed = (
  message: string,
  status?: number,
  cause?: unknown,
): AuthError<"idp-request-failed"> =>
  new AuthError(
    "idp-request-failed",
    message,
    {
      step: "openid-configuration",
      ...(status === undefined ? {} : { status }),
    },
    // The helper gives a safe summary, never the raw error of a host `fetch` or of a stream.
    cause === undefined ? undefined : { cause },
  );

const fetchDocument = (
  url: string,
  ctx: ConfigContext,
  timeoutMs: number,
): Promise<{ body: unknown; status: number }> =>
  getJson(url, ctx, timeoutMs, (failure) => {
    switch (failure.kind) {
      case "request":
        return failed(
          `The request for ${url} failed.`,
          undefined,
          failure.cause,
        );
      case "status":
        return failed(
          `${url} answered with the status ${failure.status}.`,
          failure.status,
        );
      case "unreadable":
        return failed(
          `The answer of ${url} cannot be read.`,
          failure.status,
          failure.cause,
        );
      case "too-large":
        return failed(`The answer of ${url} is too large.`, failure.status);
      case "not-json":
        return failed(
          `The answer of ${url} is not valid JSON.`,
          failure.status,
        );
    }
  });

/**
 * The client always sends `code_challenge_method=S256` (RFC 9700, section 2.1.1). When the IdP
 * lists its methods, the list must hold `S256`. A list that is not an array does not hold it. A
 * missing list is allowed, because many IdPs do not publish it.
 */
function assertPkceS256(methods: unknown, url: string): void {
  if (methods === undefined) {
    return;
  }
  if (!Array.isArray(methods) || !methods.includes("S256")) {
    throw failed(
      `The answer of ${url} does not list the PKCE method S256 in code_challenge_methods_supported.`,
      200,
    );
  }
}

/**
 * Read `<issuer>/.well-known/openid-configuration`. The `issuer` of the answer must equal the
 * issuer that the client asked for (OpenID Connect Discovery 1.0, section 4.3). The endpoints
 * follow the rule for http URLs: `insecure-url` with the role `issuer`. A revocation endpoint
 * that is not usable, or that uses http where that is not allowed, is dropped, because the
 * revocation sends the refresh token. When `code_challenge_methods_supported` is present, it must
 * be an array with `S256`.
 *
 * @throws AuthError `idp-request-failed`, `insecure-url`, `discovery-failed` (a bad issuer URL) or
 * `aborted`.
 */
export async function readOpenIdConfiguration(
  issuer: string,
  allowHttp: boolean,
  ctx: ConfigContext,
  timeoutMs: number,
): Promise<OpenIdConfiguration> {
  assertPlainIssuer(issuer);
  const url = `${issuer.replace(/\/+$/, "")}/.well-known/openid-configuration`;
  const { body, status } = await fetchDocument(url, ctx, timeoutMs);
  // A cancel that came after the read wins over the check of the document.
  throwIfAborted(ctx.signal);
  if (!isPlain(body) || body.issuer !== issuer) {
    throw failed(
      `The answer of ${url} is not the OpenID configuration of the issuer.`,
      status,
    );
  }
  const { authorization_endpoint: authorization, token_endpoint: token } = body;
  if (!isHttpUrl(authorization) || !isHttpUrl(token)) {
    throw failed(
      `The answer of ${url} has no usable authorization or token endpoint.`,
      status,
    );
  }
  assertSecureUrl(authorization, "issuer", allowHttp);
  assertSecureUrl(token, "issuer", allowHttp);
  assertPkceS256(body.code_challenge_methods_supported, url);
  const revocation = isHttpUrl(body.revocation_endpoint)
    ? body.revocation_endpoint
    : undefined;
  return {
    authorizationEndpoint: authorization,
    tokenEndpoint: token,
    issParameterSupported:
      body.authorization_response_iss_parameter_supported === true,
    ...(revocation !== undefined && secure(revocation, allowHttp)
      ? { revocationEndpoint: revocation }
      : {}),
  };
}

function secure(url: string, allowHttp: boolean): boolean {
  try {
    assertSecureUrl(url, "issuer", allowHttp);
    return true;
  } catch {
    return false;
  }
}

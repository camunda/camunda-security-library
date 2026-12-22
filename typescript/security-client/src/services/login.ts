/**
 * `login`: the browser login with the authorization code flow, PKCE and a loopback redirect. See
 * ADR-0060, decision D4. The stored login of a key changes only after the new token passes the
 * check.
 */
import type { RequestListener, Server } from "node:http";
import type { AuthContext } from "../context.ts";
import { discoverClient } from "../discovery/index.ts";
import { AuthError, type AuthErrorCode } from "../errors.ts";
import { aborted, throwIfAborted } from "../internal/abort.ts";
import { assertHostAllowed } from "../internal/allowed-hosts.ts";
import { emit } from "../internal/events.ts";
import { plainText } from "../internal/plain.ts";
import {
  assertPlainIssuer,
  assertSecureUrl,
  isHttpUrl,
} from "../internal/url.ts";
import {
  type CallbackResult,
  DEFAULT_PORTS,
  type LoopbackListener,
  startListener,
} from "../loopback/listener.ts";
import { buildAuthorizationUrl } from "../oidc/authorization-url.ts";
import { readOpenIdConfiguration } from "../oidc/openid-configuration.ts";
import { createPkce, randomToken } from "../oidc/pkce.ts";
import { checkAccessToken, identityOf } from "../oidc/token-check.ts";
import { exchangeCode } from "../oidc/token-exchange.ts";
import {
  defaultKey,
  ownerOf,
  readLogin,
  refuseFileItCannotReplace,
  type StoreInternals,
  saveLogin,
  type TokenFile,
} from "../store/index.ts";
import { resolveInternals } from "../store/internals.ts";
import type { LoginInput, LoginResult, RequestParameters } from "../types.ts";
import { requireLogin } from "./get-access-token.ts";

/** How long the user has to finish the login at the IdP. */
export const LOGIN_TIMEOUT_MS = 5 * 60_000;

/** Settings that tests change. The public function does not take them. */
export interface LoginInternals extends StoreInternals {
  loginTimeoutMs?: number;
  /** The ports that the listener tries. The default is the built-in range. */
  ports?: readonly number[];
  /** Makes the HTTP server of the listener. A test uses it to make the server fail. */
  createServer?: (handler: RequestListener) => Server;
}

type LoginContext = AuthContext;

/** Everything that the browser step needs. It comes from discovery or from the stored login. */
interface Target {
  key: string;
  url: string;
  issuer: string;
  clientId: string;
  requestParameters: RequestParameters;
  acceptedAudiences: string[];
  authorizationEndpoint: string;
  tokenEndpoint: string;
  revocationEndpoint?: string;
  issParameterSupported: boolean;
  allowHttp: boolean;
  port?: number;
}

/** A fixed port must be an integer from 1 to 65535. Else no port is free for the login. */
function assertValidPort(port: number | undefined): void {
  if (
    port !== undefined &&
    !(Number.isInteger(port) && port >= 1 && port <= 65535)
  ) {
    throw new AuthError(
      "port-unavailable",
      "The fixed port for the login callback is not a port number from 1 to 65535.",
      { ports: [port] },
    );
  }
}

function assertSecureComponentUrl(url: string, allowHttp: boolean): void {
  assertSecureUrl(url, "component", allowHttp);
}

async function targetFromDiscovery(
  input: Extract<LoginInput, { url: string }>,
  ctx: LoginContext,
  internals: LoginInternals | undefined,
): Promise<Target> {
  const allowHttp = input.allowHttp === true;
  const env = resolveInternals(internals);
  assertValidPort(input.port);
  assertSecureComponentUrl(input.url, allowHttp);
  emit(ctx, { type: "progress", phase: "discovery" });
  const { componentUrl, client } = await discoverClient(
    { url: input.url, ...(input.id === undefined ? {} : { id: input.id }) },
    { ...ctx, timeoutMs: env.requestTimeoutMs },
  );
  assertPlainIssuer(client.issuer);
  assertSecureUrl(client.issuer, "issuer", allowHttp);
  assertHostAllowed(componentUrl, client.issuer, ctx.allowedHosts);
  emit(ctx, { type: "progress", phase: "openid-configuration" });
  const config = await readOpenIdConfiguration(
    client.issuer,
    allowHttp,
    ctx,
    env.requestTimeoutMs,
  );
  const requestParameters = client.authorizationRequest;
  return {
    key:
      input.key ??
      defaultKey({
        issuer: client.issuer,
        clientId: client.clientId,
        requestParameters,
      }),
    url: componentUrl,
    issuer: client.issuer,
    clientId: client.clientId,
    requestParameters,
    acceptedAudiences: client.acceptedAudiences,
    authorizationEndpoint: config.authorizationEndpoint,
    tokenEndpoint: config.tokenEndpoint,
    ...(config.revocationEndpoint === undefined
      ? {}
      : { revocationEndpoint: config.revocationEndpoint }),
    issParameterSupported: config.issParameterSupported,
    allowHttp,
    ...(input.port === undefined ? {} : { port: input.port }),
  };
}

function targetFromStore(
  key: string,
  ctx: LoginContext,
  internals: LoginInternals | undefined,
): Target {
  const file = requireLogin(
    readLogin(ctx, ownerOf(key).hash, internals, undefined, key),
    key,
  );
  // A changed file can hold any text. The stored URLs must be http or https URLs, as the ones
  // that the package reads from the network. Else the stored data is not usable.
  const urls = [
    file.url,
    file.issuer,
    file.authorizationEndpoint,
    file.tokenEndpoint,
    // The revocation endpoint is optional. If it is stored, it must be an http or https URL too.
    ...(file.revocationEndpoint === undefined ? [] : [file.revocationEndpoint]),
  ];
  if (!urls.every(isHttpUrl)) {
    throw new AuthError(
      "login-required",
      "The stored login has a URL that is not an http or https URL. Log in again with the URL.",
      { key, reason: "no-stored-data" },
    );
  }
  assertValidPort(file.port);
  assertSecureComponentUrl(file.url, file.allowHttp);
  assertPlainIssuer(file.issuer);
  assertSecureUrl(file.issuer, "issuer", file.allowHttp);
  assertSecureUrl(file.authorizationEndpoint, "issuer", file.allowHttp);
  assertSecureUrl(file.tokenEndpoint, "issuer", file.allowHttp);
  assertHostAllowed(file.url, file.issuer, ctx.allowedHosts);
  return {
    key,
    url: file.url,
    issuer: file.issuer,
    clientId: file.clientId,
    requestParameters: file.requestParameters,
    acceptedAudiences: file.acceptedAudiences,
    authorizationEndpoint: file.authorizationEndpoint,
    tokenEndpoint: file.tokenEndpoint,
    ...(file.revocationEndpoint === undefined
      ? {}
      : { revocationEndpoint: file.revocationEndpoint }),
    issParameterSupported: file.issParameterSupported === true,
    allowHttp: file.allowHttp,
    ...(file.port === undefined ? {} : { port: file.port }),
  };
}

async function openBrowser(
  url: string,
  ctx: LoginContext,
  isActive: () => boolean,
): Promise<void> {
  emit(ctx, { type: "progress", phase: "browser" });
  // The host can cancel in the event above. The login ends with aborted, so the URL is of no use.
  if (ctx.signal?.aborted) {
    return;
  }
  if (ctx.openUrl === undefined) {
    emit(ctx, { type: "login-url", url });
    return;
  }
  try {
    await ctx.openUrl(url);
  } catch {
    // The host cannot open the browser. The user can open the URL by hand, but only while the
    // callback can still complete.
    if (isActive() && !ctx.signal?.aborted) {
      emit(ctx, { type: "login-url", url });
    }
  }
}

/**
 * Mix-up defence (RFC 9207). Run it before any request to the token endpoint. A callback with an
 * `iss` must name the issuer of the target. A callback with no `iss` is refused when the IdP
 * advertises the `iss` parameter (RFC 9207, section 2.4). It is also refused when the
 * authorization endpoint is not on the origin of the issuer. Without this rule, an issuer that
 * the user trusts could name the authorization endpoint of another IdP, and then get the code and
 * the PKCE verifier (RFC 9700, section 4.4). The token endpoint is not compared: some IdPs put it
 * on another host.
 *
 * @throws AuthError `token-mismatch`.
 */
function assertCallbackIssuer(target: Target, iss: string | undefined): void {
  if (iss !== undefined) {
    if (iss !== target.issuer) {
      throw new AuthError(
        "token-mismatch",
        "The callback names an issuer that is not the issuer of the login.",
        {
          reason: "issuer-mismatch",
          expected: target.issuer,
          actual: plainText(iss),
        },
      );
    }
    return;
  }
  if (target.issParameterSupported) {
    throw new AuthError(
      "token-mismatch",
      "The callback has no issuer, but the IdP says that it sends one.",
      { reason: "issuer-unverified" },
    );
  }
  if (
    new URL(target.authorizationEndpoint).origin !==
    new URL(target.issuer).origin
  ) {
    throw new AuthError(
      "token-mismatch",
      "The callback has no issuer, and the authorization endpoint is not on the origin of the issuer.",
      { reason: "issuer-unverified" },
    );
  }
}

/** Wait for the callback, for the cancel by the host or for the time limit. */
function waitForCallback(
  listener: LoopbackListener,
  signal: AbortSignal | undefined,
  timeoutMs: number,
): Promise<CallbackResult> {
  let timer: NodeJS.Timeout | undefined;
  let onAbort: (() => void) | undefined;
  const stop = new Promise<never>((_, reject) => {
    timer = setTimeout(
      () =>
        reject(
          new AuthError("login-timeout", "The login did not finish in time.", {
            timeoutMs,
          }),
        ),
      timeoutMs,
    );
    onAbort = () => reject(aborted(signal?.reason));
    if (signal?.aborted) {
      onAbort();
    } else {
      signal?.addEventListener("abort", onAbort, { once: true });
    }
  });
  return Promise.race([listener.result, listener.failure, stop]).finally(() => {
    clearTimeout(timer);
    if (onAbort) {
      signal?.removeEventListener("abort", onAbort);
    }
  });
}

async function startOrFail(
  target: Target,
  state: string,
  internals: LoginInternals | undefined,
): Promise<LoopbackListener> {
  const ports =
    target.port === undefined
      ? (internals?.ports ?? DEFAULT_PORTS)
      : [target.port];
  const listener = await startListener(ports, state, internals?.createServer);
  if (listener === undefined) {
    throw new AuthError(
      "port-unavailable",
      "No loopback port is free for the login callback.",
      { ports: [...ports] },
    );
  }
  return listener;
}

/** One plain sentence for the failure page, by error code. It holds no detail of the error. */
const FAILURE_REASONS: Partial<Record<AuthErrorCode, string>> = {
  "idp-request-failed":
    "The application could not get the tokens from the identity provider.",
  // The callback issuer check and the token check both give this code.
  "token-mismatch":
    "The answer of the identity provider did not pass the security check.",
  aborted: "The application stopped the login.",
  "unsupported-version":
    "The stored login data is from a newer version of the application.",
  "storage-unsafe": "The application could not store the login safely.",
  "storage-failed": "The application could not store the login.",
  "lock-timeout": "The application could not store the login in time.",
};

function failureReason(error: unknown): string | undefined {
  if (!(error instanceof AuthError)) {
    return undefined;
  }
  const code: AuthErrorCode = error.code;
  return FAILURE_REASONS[code];
}

/** The name to show: the user name of the identity. The subject is an ID, so it is not shown. */
const userOfResult = (result: LoginResult): string | undefined =>
  result.identity.username;

/**
 * Run the login at the loopback listener. `complete` gets the code and the redirect URI while the
 * listener is still open, because the browser waits for its answer until the login ends. The
 * browser then gets the success page, or the error page when `complete` fails.
 */
async function withCallback<T>(
  target: Target,
  prompt: "login" | undefined,
  ctx: LoginContext,
  internals: LoginInternals | undefined,
  pkce: ReturnType<typeof createPkce>,
  complete: (code: string, redirectUri: string) => Promise<T>,
  userOf: (done: T) => string | undefined,
): Promise<T> {
  const state = randomToken();
  const listener = await startOrFail(target, state, internals);
  let active = true;
  try {
    const url = buildAuthorizationUrl({
      endpoint: target.authorizationEndpoint,
      clientId: target.clientId,
      redirectUri: listener.redirectUri,
      state,
      codeChallenge: pkce.challenge,
      parameters: target.requestParameters,
      ...(prompt === undefined ? {} : { prompt }),
    });
    // The host callback can take long. The wait must not depend on it.
    void openBrowser(url, ctx, () => active);
    const callback = await waitForCallback(
      listener,
      ctx.signal,
      internals?.loginTimeoutMs ?? LOGIN_TIMEOUT_MS,
    );
    if (callback.kind === "error") {
      throw new AuthError(
        "login-cancelled",
        "The login was cancelled, or the IdP returned an error.",
        {
          error: callback.error,
          ...(callback.errorDescription === undefined
            ? {}
            : { errorDescription: callback.errorDescription }),
        },
      );
    }
    let done: T;
    try {
      assertCallbackIssuer(target, callback.iss);
      done = await complete(callback.code, listener.redirectUri);
    } catch (error) {
      await listener.respond({ ok: false, reason: failureReason(error) });
      throw error;
    }
    const user = userOf(done);
    await listener.respond({
      ok: true,
      component: new URL(target.url).origin,
      ...(user === undefined ? {} : { user }),
    });
    return done;
  } finally {
    active = false;
    // A login that failed leaves the browser with the failure page. It has the reason of the code,
    // if there is one, and never a raw error message.
    await listener.close();
  }
}

function toTokenFile(
  target: Target,
  tokens: TokenFile["tokens"],
  identity: TokenFile["identity"],
): TokenFile {
  return {
    version: 1,
    key: target.key,
    url: target.url,
    issuer: target.issuer,
    clientId: target.clientId,
    requestParameters: target.requestParameters,
    authorizationEndpoint: target.authorizationEndpoint,
    tokenEndpoint: target.tokenEndpoint,
    ...(target.revocationEndpoint === undefined
      ? {}
      : { revocationEndpoint: target.revocationEndpoint }),
    ...(target.issParameterSupported ? { issParameterSupported: true } : {}),
    acceptedAudiences: target.acceptedAudiences,
    allowHttp: target.allowHttp,
    ...(target.port === undefined ? {} : { port: target.port }),
    identity,
    tokens,
  };
}

/**
 * Log in a user in the browser and store the tokens under the key.
 *
 * `login({ url })` reads the discovery document and the OpenID configuration. `login({ key })`
 * uses only the stored data of the key and sends no discovery request. The stored login of an
 * existing key stays as it is until the new token passes the check.
 *
 * @throws AuthError any code of the login: `insecure-url`, `host-not-allowed`,
 *   `discovery-not-found`, `discovery-failed`, `no-clients`, `multiple-clients`,
 *   `client-not-found`, `unsupported-version`, `idp-request-failed`, `port-unavailable`,
 *   `login-timeout`, `login-cancelled`, `aborted`, `token-mismatch`, `login-required`,
 *   `lock-timeout`, `storage-unsafe` or `storage-failed`.
 */
export async function loginWith(
  input: LoginInput,
  ctx: AuthContext,
  internals?: LoginInternals,
): Promise<LoginResult> {
  throwIfAborted(ctx.signal);
  const target =
    "url" in input
      ? await targetFromDiscovery(input, ctx, internals)
      : targetFromStore(input.key, ctx, internals);
  // A file with a newer version blocks the save, so fail before the user has logged in.
  refuseFileItCannotReplace(ctx, target.key, internals);
  const pkce = createPkce();
  return withCallback(
    target,
    input.prompt,
    ctx,
    internals,
    pkce,
    async (code, redirectUri) => {
      emit(ctx, { type: "progress", phase: "code-exchange" });
      const tokens = await exchangeCode(
        {
          tokenEndpoint: target.tokenEndpoint,
          clientId: target.clientId,
          code,
          verifier: pkce.verifier,
          redirectUri,
          ...(target.requestParameters.resource === undefined
            ? {}
            : { resource: target.requestParameters.resource }),
        },
        ctx,
        resolveInternals(internals).requestTimeoutMs,
      );
      const claims = checkAccessToken(
        tokens.accessToken,
        target.issuer,
        target.acceptedAudiences,
      );
      const identity = identityOf(claims, tokens.idToken, target.issuer);
      throwIfAborted(ctx.signal);
      if (tokens.expiresAt <= (ctx.now ?? Date.now)()) {
        // The answer had no `expires_in`, and the `exp` of the access token is already past. The
        // login must not replace a stored login with a token that cannot be used.
        throw new AuthError(
          "idp-request-failed",
          "The token endpoint answered with an access token that has already expired.",
          { step: "code-exchange" },
        );
      }
      await saveLogin(ctx, toTokenFile(target, tokens, identity), internals);
      // The save does not see the signal. A cancel that came during it must not give a success.
      // The login is stored by now, so the error names its key.
      throwIfAborted(ctx.signal, { key: target.key, stored: true });
      return { key: target.key, identity, expiresAt: tokens.expiresAt };
    },
    userOfResult,
  );
}

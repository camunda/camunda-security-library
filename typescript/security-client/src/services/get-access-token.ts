/**
 * `getAccessToken`: the stored token or a refresh, for a request target that the issuer allows.
 * See ADR-0060, decision D4.
 */
import type { AuthContext } from "../context.ts";
import { AuthError, isAuthError } from "../errors.ts";
import { throwIfAborted } from "../internal/abort.ts";
import { assertHostAllowed } from "../internal/allowed-hosts.ts";
import { emit } from "../internal/events.ts";
import { assertSecureUrl, isHttpUrl } from "../internal/url.ts";
import { type RefreshedTokens, refreshTokens } from "../oidc/refresh.ts";
import { checkAccessToken } from "../oidc/token-check.ts";
import {
  type HeldLock,
  ownerOf,
  type ReadResult,
  readLogin,
  type StoreInternals,
  type TokenFile,
  unsupportedVersion,
  withLoginLock,
  writeLogin,
} from "../store/index.ts";
import { resolveInternals } from "../store/internals.ts";
import type { StoredTokens } from "../store/schema.ts";
import type { AccessTokenResult, GetAccessTokenInput } from "../types.ts";

/**
 * The longest margin. A stored access token is valid while more than the margin is left. The
 * margin covers the time that a request needs to reach the server and the difference between
 * clocks. It is also the margin of a token file that has no time of issue.
 */
export const EXPIRY_MARGIN_MS = 30_000;

/**
 * The margin of a token is the smaller of {@link EXPIRY_MARGIN_MS} and half of its lifetime. A
 * token with a life of 20 s is then refreshed when 10 s is left, and not at each call. The
 * lifetime is the expiry minus the time of issue. Without a usable time of issue, the margin is
 * {@link EXPIRY_MARGIN_MS}.
 */
export function marginOf(tokens: StoredTokens): number {
  const { obtainedAt, expiresAt } = tokens;
  if (obtainedAt === undefined || obtainedAt >= expiresAt) {
    return EXPIRY_MARGIN_MS;
  }
  return Math.min(EXPIRY_MARGIN_MS, (expiresAt - obtainedAt) / 2);
}

type TokenContext = Pick<
  AuthContext,
  "tokenDir" | "signal" | "fetch" | "onEvent" | "now" | "allowedHosts"
>;

/**
 * The target of the request that uses the token. It must be an http or https URL. An http URL
 * must have a loopback host, unless the login stored `allowHttp`. The host must be on the list of
 * `ctx.allowedHosts` for the issuer of the stored login. With no list, no host is allowed. The
 * checks run on each stored login that the call uses, before the call returns its token or sends
 * a refresh request. `allowHttp` does not change the host check.
 */
function assertTargetAllowed(
  file: TokenFile,
  targetUrl: string,
  ctx: TokenContext,
): void {
  if (!isHttpUrl(targetUrl)) {
    // The URL can hold a password or a token in its query, so the error never shows it.
    throw new AuthError(
      "host-not-allowed",
      "The target URL is not an http or https URL.",
      { host: "(invalid URL)", issuer: file.issuer },
    );
  }
  assertSecureUrl(targetUrl, "target", file.allowHttp);
  assertHostAllowed(targetUrl, file.issuer, ctx.allowedHosts);
}

const loginRequired = (
  key: string,
  reason: "no-stored-data" | "no-refresh-token",
): AuthError<"login-required"> =>
  new AuthError(
    "login-required",
    reason === "no-stored-data"
      ? "There is no stored login for this key. Log in first."
      : "The stored login has no refresh token, so the access token cannot be refreshed. Log in again.",
    { key, reason },
  );

/** The stored login, or the error for a file that is missing, unreadable or too new. */
export function requireLogin(result: ReadResult, key: string): TokenFile {
  if (result.kind === "ok") {
    return result.file;
  }
  if (result.kind === "newer") {
    throw unsupportedVersion(result.found);
  }
  throw loginRequired(key, "no-stored-data");
}

const result = (file: TokenFile): AccessTokenResult => ({
  accessToken: file.tokens.accessToken,
  expiresAt: file.tokens.expiresAt,
});

const isValid = (file: TokenFile, now: number): boolean =>
  file.tokens.expiresAt - now > marginOf(file.tokens);

/**
 * The IdP rejected the refresh. Another process can have used the same refresh token and stored
 * a rotated one, for example when it took this lock as stale. Then the stored token is the
 * answer. In any other case the function throws the error again.
 */
function recoverFromRejection(
  error: unknown,
  used: TokenFile,
  ctx: TokenContext,
  internals: StoreInternals | undefined,
  lock: HeldLock,
  targetUrl: string,
): AccessTokenResult {
  const rejected =
    isAuthError(error) &&
    error.code === "login-required" &&
    error.details.reason === "refresh-rejected";
  if (!rejected) {
    throw error;
  }
  const again = readLogin(
    ctx,
    ownerOf(used.key).hash,
    internals,
    lock,
    used.key,
  );
  if (
    again.kind === "ok" &&
    again.file.tokens.refreshToken !== used.tokens.refreshToken &&
    isValid(again.file, (ctx.now ?? Date.now)())
  ) {
    assertTargetAllowed(again.file, targetUrl, ctx);
    return result(again.file);
  }
  throw error;
}

function withFreshTokens(
  current: TokenFile,
  fresh: RefreshedTokens,
): TokenFile {
  const idToken = fresh.idToken ?? current.tokens.idToken;
  return {
    ...current,
    tokens: {
      accessToken: fresh.accessToken,
      expiresAt: fresh.expiresAt,
      obtainedAt: fresh.obtainedAt,
      refreshToken: fresh.refreshToken ?? current.tokens.refreshToken,
      ...(idToken === undefined ? {} : { idToken }),
    },
  };
}

/**
 * The file after an answer whose access token failed the check. The IdP may have rotated the
 * refresh token, so the file keeps the new one. It never keeps the rejected access token: the old
 * access token stays, with an expiry in the past, so that no call serves it as valid. The next
 * call refreshes again.
 */
function withRejectedAnswer(
  current: TokenFile,
  fresh: RefreshedTokens,
): TokenFile {
  const { accessToken, idToken } = current.tokens;
  return {
    ...current,
    tokens: {
      accessToken,
      expiresAt: 0,
      refreshToken: fresh.refreshToken ?? current.tokens.refreshToken,
      ...(idToken === undefined ? {} : { idToken }),
    },
  };
}

async function refreshUnderLock(
  key: string,
  targetUrl: string,
  ctx: TokenContext,
  internals: StoreInternals | undefined,
  lock: HeldLock,
  forced: { seenAccessToken: string } | undefined,
): Promise<AccessTokenResult> {
  const env = resolveInternals(internals);
  // Another process can have refreshed, or logged out, while this call waited for the lock.
  const current = requireLogin(
    readLogin(ctx, ownerOf(key).hash, internals, lock, key),
    key,
  );
  // A forced refresh skips only when the stored access token is not the one that this call saw
  // before the lock: another process already replaced it. Then the new token is the answer. An
  // access token that did not change is the one that the caller wants to replace.
  const replaced =
    forced === undefined ||
    current.tokens.accessToken !== forced.seenAccessToken;
  assertTargetAllowed(current, targetUrl, ctx);
  if (replaced && isValid(current, (ctx.now ?? Date.now)())) {
    return result(current);
  }
  const refreshToken = current.tokens.refreshToken;
  if (refreshToken === undefined) {
    throw loginRequired(key, "no-refresh-token");
  }
  emit(ctx, { type: "progress", phase: "refresh" });
  // A request spends the rotating refresh token. Send it only while this process holds the lock.
  // The host signal is checked before the send and after the write. In between, only the time
  // limit applies, so a cancel cannot lose the rotated refresh token.
  lock.assertHeld();
  let fresh: RefreshedTokens;
  try {
    fresh = await refreshTokens(
      current,
      refreshToken,
      ctx,
      env.requestTimeoutMs,
    );
  } catch (error) {
    return recoverFromRejection(
      error,
      current,
      ctx,
      internals,
      lock,
      targetUrl,
    );
  }
  try {
    // The same check as the login, so that a change of the IdP cannot give a token that the login
    // refuses. The check comes before the check of the expiry, as in the login.
    checkAccessToken(
      fresh.accessToken,
      current.issuer,
      current.acceptedAudiences,
    );
  } catch (error) {
    await writeLogin(lock, withRejectedAnswer(current, fresh), internals);
    throwIfAborted(ctx.signal);
    throw error;
  }
  const next = withFreshTokens(current, fresh);
  await writeLogin(lock, next, internals);
  // The write is done. Only now does a cancel by the host count.
  throwIfAborted(ctx.signal);
  if (fresh.lateFailure) {
    // The answer was complete but did not end in time. The tokens are stored. The call still fails.
    throw fresh.lateFailure;
  }
  if (fresh.expiresAt <= (ctx.now ?? Date.now)()) {
    // The answer had no `expires_in`, and the `exp` of the access token is already past. The
    // tokens are stored above, because the answer can hold a rotated refresh token. The call must
    // not return an expired token as a success.
    throw new AuthError(
      "refresh-failed",
      "The token endpoint answered with an access token that has already expired.",
      { key },
    );
  }
  return result(next);
}

/**
 * Return the stored access token if it is valid. If it expired, or if `forceRefresh` is true,
 * refresh it at the stored token endpoint, under the lock of the key. The call reads no
 * discovery document.
 *
 * @throws AuthError `host-not-allowed`, `insecure-url`, `login-required`, `refresh-failed`,
 *   `token-mismatch`, `unsupported-version`, `aborted`, `lock-timeout`, `storage-unsafe` or
 *   `storage-failed`.
 */
export async function getAccessTokenCore(
  input: GetAccessTokenInput,
  ctx: TokenContext,
  internals?: StoreInternals,
): Promise<AccessTokenResult> {
  throwIfAborted(ctx.signal);
  const { key, targetUrl, forceRefresh = false } = input;
  const stored = requireLogin(
    readLogin(ctx, ownerOf(key).hash, internals, undefined, key),
    key,
  );
  assertTargetAllowed(stored, targetUrl, ctx);
  if (!forceRefresh && isValid(stored, (ctx.now ?? Date.now)())) {
    return result(stored);
  }
  if (stored.tokens.refreshToken === undefined) {
    throw loginRequired(key, "no-refresh-token");
  }
  return withLoginLock(
    ctx,
    ownerOf(key),
    (lock) =>
      refreshUnderLock(
        key,
        targetUrl,
        ctx,
        internals,
        lock,
        forceRefresh
          ? { seenAccessToken: stored.tokens.accessToken }
          : undefined,
      ),
    internals,
  );
}

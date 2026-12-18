/**
 * The core of `getAccessToken`: the stored token or a refresh. Internal. #954 adds the check of
 * `targetUrl` and the allowed hosts and exports the public function.
 */
import type { AuthContext } from "../context.ts";
import { AuthError, isAuthError } from "../errors.ts";
import { throwIfAborted } from "../internal/abort.ts";
import { emit } from "../internal/events.ts";
import { type RefreshedTokens, refreshTokens } from "../oidc/refresh.ts";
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
import type { AccessTokenResult } from "../types.ts";

/**
 * A stored access token is valid when it expires more than this many milliseconds from now. The
 * margin covers the time that a request needs to reach the server and the difference between
 * clocks. A token with a shorter life than the margin is refreshed at each call.
 */
export const EXPIRY_MARGIN_MS = 30_000;

type TokenContext = Pick<
  AuthContext,
  "tokenDir" | "signal" | "fetch" | "onEvent" | "now"
>;

const loginRequired = (
  key: string,
  reason: "no-stored-data" | "no-refresh-token",
): AuthError<"login-required"> =>
  new AuthError(
    "login-required",
    reason === "no-stored-data"
      ? "There is no stored login for this key. Log in first."
      : "The stored login has no refresh token and its access token expired. Log in again.",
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
  file.tokens.expiresAt - now > EXPIRY_MARGIN_MS;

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
      refreshToken: fresh.refreshToken ?? current.tokens.refreshToken,
      ...(idToken === undefined ? {} : { idToken }),
    },
  };
}

async function refreshUnderLock(
  key: string,
  ctx: TokenContext,
  internals: StoreInternals | undefined,
  lock: HeldLock,
): Promise<AccessTokenResult> {
  const env = resolveInternals(internals);
  // Another process can have refreshed, or logged out, while this call waited for the lock.
  const current = requireLogin(
    readLogin(ctx, ownerOf(key).hash, internals, lock, key),
    key,
  );
  if (isValid(current, (ctx.now ?? Date.now)())) {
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
    return recoverFromRejection(error, current, ctx, internals, lock);
  }
  const next = withFreshTokens(current, fresh);
  await writeLogin(lock, next, internals);
  // The write is done. Only now does a cancel by the host count.
  throwIfAborted(ctx.signal);
  if (fresh.lateFailure) {
    // The answer was complete but did not end in time. The tokens are stored. The call still fails.
    throw fresh.lateFailure;
  }
  return result(next);
}

/**
 * Return the stored access token if it is valid. If it expired, refresh it at the stored token
 * endpoint, under the lock of the key. The call reads no discovery document.
 *
 * @throws AuthError `login-required`, `refresh-failed`, `unsupported-version`, `aborted`,
 *   `lock-timeout`, `storage-unsafe` or `storage-failed`.
 */
export async function getAccessTokenCore(
  input: { key: string },
  ctx: TokenContext,
  internals?: StoreInternals,
): Promise<AccessTokenResult> {
  throwIfAborted(ctx.signal);
  const { key } = input;
  const stored = requireLogin(
    readLogin(ctx, ownerOf(key).hash, internals, undefined, key),
    key,
  );
  if (isValid(stored, (ctx.now ?? Date.now)())) {
    return result(stored);
  }
  if (stored.tokens.refreshToken === undefined) {
    throw loginRequired(key, "no-refresh-token");
  }
  return withLoginLock(
    ctx,
    ownerOf(key),
    (lock) => refreshUnderLock(key, ctx, internals, lock),
    internals,
  );
}

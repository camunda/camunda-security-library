/**
 * The public functions of the token store. Each takes `(input, ctx)` as ADR-0060 says. The
 * versions with a third argument, in the other files, are for the tests.
 */
import type { AuthContext } from "../context.ts";
import type {
  AccessTokenResult,
  GetAccessTokenInput,
  ListLoginsResult,
  LoginInput,
  LoginResult,
  LogoutAllResult,
  LogoutResult,
} from "../types.ts";
import { getAccessTokenCore } from "./get-access-token.ts";
import { loginWith } from "./login.ts";
import { listLoginsWith, logoutAllWith, logoutWith } from "./logout.ts";

/**
 * Revoke the refresh token of a key and remove its file. The call removes the stored login. It
 * does not end the session at the IdP. If the revocation fails, the call still removes the file
 * and reports a `revocation-failed` warning in the result and as an event.
 *
 * @throws AuthError `unsupported-version`, `aborted`, `lock-timeout`, `storage-unsafe` or
 *   `storage-failed`.
 */
export function logout(
  input: { key: string },
  ctx: AuthContext,
): Promise<LogoutResult> {
  return logoutWith(input, ctx);
}

/**
 * Do `logout` for each token file. A failure of one file does not stop the others. If the host
 * cancels during the call, the logins that the call already processed stay logged out and their
 * files stay removed. The call then fails with `aborted`.
 */
export function logoutAll(
  input: Record<string, never>,
  ctx: AuthContext,
): Promise<LogoutAllResult> {
  return logoutAllWith(input, ctx);
}

/** List the stored logins. The result holds no tokens and no endpoints. */
export function listLogins(
  input: Record<string, never>,
  ctx: AuthContext,
): Promise<ListLoginsResult> {
  return listLoginsWith(input, ctx);
}

/**
 * Log in a user in the browser (authorization code flow, PKCE `S256`, loopback redirect) and store
 * the tokens under the key. The stored login of an existing key changes only after the new token
 * passes the check of `iss` and `aud`. The package does not check the signature.
 *
 * If the host cancels while the login saves the tokens, the save is not stopped. The new login is
 * already stored and has replaced the previous login of the key. The call still fails with
 * `aborted`, and the browser gets the error page.
 *
 * @throws AuthError see `loginWith` in `login.ts` for the list of codes.
 */
export function login(
  input: LoginInput,
  ctx: AuthContext,
): Promise<LoginResult> {
  return loginWith(input, ctx);
}

/**
 * Return an access token for a request to `targetUrl`, the base URL of the request. The call
 * returns the stored token while more than a margin is left: the smaller of 30 seconds and half
 * of the lifetime of the token. Else, or if `forceRefresh` is true, the call refreshes it at the
 * stored token endpoint, under the lock of the key, and reads no discovery document.
 *
 * The call checks `targetUrl` before it returns a token and before it sends a refresh request:
 *
 * - It must be an http or https URL string. A missing value or any other value gives
 *   `host-not-allowed` with the host `(invalid URL)`, also when `allowedHosts` has no list for
 *   the issuer.
 * - An http URL needs a loopback host, unless the login stored `allowHttp`. Else the error is
 *   `insecure-url`.
 * - The host of `targetUrl` must match an entry in the list of `ctx.allowedHosts` for the issuer
 *   of the stored login. Else the error is `host-not-allowed`. With no `allowedHosts`, or with no
 *   list for the issuer, no host is allowed. `allowHttp` does not change this check.
 *
 * An entry is a host, or `*.` and a domain for one or more leading labels, with an optional
 * `:port`. See `AuthContext.allowedHosts`.
 *
 * @throws AuthError `host-not-allowed`, `insecure-url`, `login-required`, `refresh-failed`,
 *   `token-mismatch`, `unsupported-version`, `aborted`, `lock-timeout`, `storage-unsafe` or
 *   `storage-failed`.
 */
export function getAccessToken(
  input: GetAccessTokenInput,
  ctx: AuthContext,
): Promise<AccessTokenResult> {
  return getAccessTokenCore(input, ctx);
}

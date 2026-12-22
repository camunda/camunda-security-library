/**
 * The public functions of the token store. Each takes `(input, ctx)` as ADR-0060 says. The
 * versions with a third argument, in the other files, are for the tests.
 */
import type { AuthContext } from "../context.ts";
import type {
  ListLoginsResult,
  LoginInput,
  LoginResult,
  LogoutAllResult,
  LogoutResult,
} from "../types.ts";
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

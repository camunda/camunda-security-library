/** The revocation of a refresh token at the logout. See ADR-0060, decision D4. */
import type { AuthContext } from "../context.ts";
import { throwIfAborted } from "../internal/abort.ts";
import { discard, postForm } from "../internal/http.ts";
import type { TokenFile } from "../store/schema.ts";

type RevokeContext = Pick<AuthContext, "fetch" | "signal">;

/**
 * Revoke the refresh token of a login.
 *
 * @returns `undefined` when the IdP revoked the token, or when the login has no refresh token.
 *   Else the reason for a warning. The text holds no response text and no token.
 * @throws AuthError `aborted`.
 */
export async function revokeRefreshToken(
  login: TokenFile,
  ctx: RevokeContext,
  timeoutMs: number,
): Promise<string | undefined> {
  // A cancel by the host counts on every path, also when the call sends no request.
  throwIfAborted(ctx.signal);
  const token = login.tokens.refreshToken;
  if (token === undefined) {
    return undefined;
  }
  if (login.revocationEndpoint === undefined) {
    return "The IdP has no revocation endpoint. The refresh token stays valid at the IdP.";
  }
  try {
    const { response } = await postForm(
      login.revocationEndpoint,
      { token, token_type_hint: "refresh_token", client_id: login.clientId },
      ctx,
      timeoutMs,
    );
    discard(response);
    if (response.ok) {
      return undefined;
    }
    return `The revocation endpoint answered with the status ${response.status}. The refresh token can stay valid at the IdP.`;
  } catch {
    throwIfAborted(ctx.signal);
    return "The request to the revocation endpoint failed. The refresh token can stay valid at the IdP.";
  }
}

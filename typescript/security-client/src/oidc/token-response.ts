/** The check of a token response of the token endpoint (RFC 6749, section 5.1). */
import { isPlain } from "../internal/plain.ts";
import type { StoredTokens } from "../store/schema.ts";
import { expiryOf } from "./expiry.ts";

const isOptionalText = (value: unknown): value is string | undefined =>
  value === undefined || typeof value === "string";

/** The tokens of a token response, with the time of the token request as `obtainedAt`. */
export type ParsedTokens = StoredTokens & { obtainedAt: number };

/**
 * The tokens of a 2xx answer, or `undefined` when the body is not a token response. The access
 * token must be a non-empty text with a usable expiry. A `token_type`, if present, must be
 * `Bearer` in any letter case. An empty refresh token or ID token counts as absent. `obtainedAt`
 * is `now`, the time when the caller sent the token request (not the time of the answer).
 */
export function parseTokenResponse(
  body: unknown,
  now: number,
): ParsedTokens | undefined {
  if (!isPlain(body)) {
    return undefined;
  }
  const {
    access_token: access,
    token_type: type,
    refresh_token: refresh,
    id_token: id,
  } = body;
  if (typeof access !== "string" || access === "") {
    return undefined;
  }
  const expiresAt = expiryOf(body.expires_in, access, now);
  if (
    expiresAt === undefined ||
    (type !== undefined &&
      (typeof type !== "string" || type.toLowerCase() !== "bearer")) ||
    !isOptionalText(refresh) ||
    !isOptionalText(id)
  ) {
    return undefined;
  }
  return {
    accessToken: access,
    expiresAt,
    obtainedAt: now,
    ...(refresh ? { refreshToken: refresh } : {}),
    ...(id ? { idToken: id } : {}),
  };
}

/** The expiry of the access token in a token response. */
import { isPlain } from "../internal/plain.ts";

/**
 * The lifetime that the package assumes when the answer has no `expires_in` and the access token
 * is not a JWT with an `exp` claim. It is short on purpose: the stored token counts as valid for
 * 30 seconds only (see `EXPIRY_MARGIN_MS`), so the next call refreshes it.
 */
export const DEFAULT_LIFETIME_MS = 60_000;

/**
 * The longest lifetime that the package stores: 10 years. A larger `expires_in` is clamped. The
 * limit keeps `expiresAt` a finite number, so the stored file stays valid JSON data. A value such
 * as 1e308 would overflow to `Infinity` when it is multiplied by 1000, and JSON writes `null`.
 */
export const MAX_LIFETIME_MS = 10 * 365 * 24 * 60 * 60 * 1000;

/** The `exp` claim of a JWT in epoch milliseconds, or `undefined`. It never throws. */
export function jwtExpiry(token: string): number | undefined {
  const payload = token.split(".")[1];
  if (payload === undefined) {
    return undefined;
  }
  try {
    const claims: unknown = JSON.parse(
      Buffer.from(payload, "base64url").toString("utf8"),
    );
    const exp = isPlain(claims) ? claims.exp : undefined;
    const ms = typeof exp === "number" ? exp * 1000 : undefined;
    // An `exp` that overflows when it becomes milliseconds is not a usable expiry.
    return ms !== undefined && Number.isSafeInteger(Math.trunc(ms)) && ms > 0
      ? ms
      : undefined;
  } catch {
    // Not a JWT. The error text could hold a part of the token, so the function drops it.
    return undefined;
  }
}

/** A number, or a text that is a plain decimal number. Some IdPs send `expires_in` as a text. */
function lifetimeSeconds(value: unknown): number | undefined {
  if (typeof value === "number") {
    return value;
  }
  return typeof value === "string" && /^\d+(\.\d+)?$/.test(value)
    ? Number(value)
    : undefined;
}

/**
 * The expiry in epoch milliseconds, or `undefined` when `expires_in` is present and not usable.
 * With no `expires_in`, the `exp` claim of the access token decides, else
 * {@link DEFAULT_LIFETIME_MS}.
 */
export function expiryOf(
  expiresIn: unknown,
  accessToken: string,
  now: number,
): number | undefined {
  if (expiresIn === undefined || expiresIn === null) {
    return jwtExpiry(accessToken) ?? now + DEFAULT_LIFETIME_MS;
  }
  const seconds = lifetimeSeconds(expiresIn);
  if (seconds === undefined || Number.isNaN(seconds) || seconds <= 0) {
    return undefined;
  }
  // `seconds * 1000` can overflow to `Infinity`, so the lifetime is clamped before the sum.
  return now + Math.min(seconds * 1000, MAX_LIFETIME_MS);
}

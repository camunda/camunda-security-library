/**
 * The check of the access token after the login. The client reads `iss` and `aud` from the
 * payload and does not check the signature: the component does. See ADR-0060, error
 * `token-mismatch`. The identity is for display only.
 */
import { AuthError } from "../errors.ts";
import { isPlain, type Plain, plainText } from "../internal/plain.ts";
import type { Identity } from "../types.ts";

/** A segment of a compact JWT: base64url characters, with no padding. */
const SEGMENT = /^[A-Za-z0-9_-]+$/;

/** A length of 1 mod 4 cannot be base64url: one character holds only six bits. */
const isSegment = (part: string): boolean =>
  SEGMENT.test(part) && part.length % 4 !== 1;

/** The payload of a JWT, or `undefined` when the text is not a JWT. It never throws. */
export function jwtPayload(token: string): Plain | undefined {
  const parts = token.split(".");
  // The signature is not verified, but a token whose signature is not base64url is not a JWT.
  if (parts.length !== 3 || !parts.every(isSegment)) {
    return undefined;
  }
  try {
    const [header, payload] = parts
      .slice(0, 2)
      .map((part) =>
        JSON.parse(Buffer.from(part, "base64url").toString("utf8")),
      );
    // The JOSE header must hold `alg` as a text. Its value is not restricted here.
    return isPlain(header) &&
      typeof header.alg === "string" &&
      header.alg !== "" &&
      isPlain(payload)
      ? payload
      : undefined;
  } catch {
    // Not a JWT. The error text could hold a part of the token, so the function drops it.
    return undefined;
  }
}

const audiencesOf = (aud: unknown): string[] => {
  if (typeof aud === "string") {
    return [aud];
  }
  return Array.isArray(aud)
    ? aud.filter((a): a is string => typeof a === "string")
    : [];
};

/**
 * Check that the access token is a JWT, that `iss` equals the issuer, and that `aud` holds at
 * least one accepted audience. A document with no accepted audience sets no audience rule.
 *
 * @returns the payload of the access token.
 * @throws AuthError `token-mismatch`.
 */
export function checkAccessToken(
  accessToken: string,
  issuer: string,
  acceptedAudiences: string[],
): Plain {
  const claims = jwtPayload(accessToken);
  if (claims === undefined) {
    throw new AuthError(
      "token-mismatch",
      "The access token is not a JWT. The component accepts only JWT access tokens.",
      { reason: "not-a-jwt" },
    );
  }
  const actualIssuer = typeof claims.iss === "string" ? claims.iss : "";
  if (actualIssuer !== issuer) {
    throw new AuthError(
      "token-mismatch",
      "The issuer of the access token is not the issuer of the client.",
      {
        reason: "issuer-mismatch",
        expected: issuer,
        actual: plainText(actualIssuer),
      },
    );
  }
  const actual = audiencesOf(claims.aud);
  if (
    acceptedAudiences.length > 0 &&
    !actual.some((a) => acceptedAudiences.includes(a))
  ) {
    throw new AuthError(
      "token-mismatch",
      "The audience of the access token holds no audience that the component accepts.",
      {
        reason: "audience-mismatch",
        accepted: acceptedAudiences.map(plainText),
        actual: actual.map(plainText),
      },
    );
  }
  return claims;
}

const text = (value: unknown): string | undefined =>
  typeof value === "string" && value !== "" ? value : undefined;

/**
 * The identity for display. It comes from the ID token if that has the issuer of the client and
 * a subject. Else it comes from the access token. The package does not verify either token.
 */
export function identityOf(
  accessClaims: Plain,
  idToken: string | undefined,
  issuer: string,
): Identity {
  const idClaims = idToken === undefined ? undefined : jwtPayload(idToken);
  const claims =
    idClaims !== undefined &&
    idClaims.iss === issuer &&
    text(idClaims.sub) !== undefined
      ? idClaims
      : accessClaims;
  const username = text(claims.preferred_username) ?? text(claims.email);
  return {
    issuer,
    subject: text(claims.sub) ?? "unknown",
    ...(username === undefined ? {} : { username }),
  };
}

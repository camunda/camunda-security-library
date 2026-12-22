/** The errors for a login that the store cannot give. See ADR-0060, error `login-required`. */
import { AuthError } from "../errors.ts";
import {
  type ReadResult,
  type TokenFile,
  unsupportedVersion,
} from "./index.ts";

export const loginRequired = (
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

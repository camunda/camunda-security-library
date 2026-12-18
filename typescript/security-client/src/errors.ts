/**
 * The errors of the package. See ADR-0060, decision D6.
 *
 * An error never holds a token in `details`, `message` or `cause`.
 */

export const AUTH_ERROR_CODES = [
  "discovery-not-found",
  "discovery-failed",
  "no-clients",
  "multiple-clients",
  "client-not-found",
  "unsupported-version",
  "idp-request-failed",
  "port-unavailable",
  "login-timeout",
  "login-cancelled",
  "aborted",
  "token-mismatch",
  "login-required",
  "refresh-failed",
  "storage-unsafe",
  "storage-failed",
  "lock-timeout",
  "insecure-url",
  "host-not-allowed",
] as const;

export type AuthErrorCode = (typeof AUTH_ERROR_CODES)[number];

/** The type of `details` for each code. */
export interface AuthErrorDetails {
  "discovery-not-found": { url: string };
  "discovery-failed": { url: string; status?: number };
  "no-clients": { url: string };
  "multiple-clients": {
    clients: {
      discoveryClientId: string;
      name?: string;
      issuer: string;
      clientId: string;
    }[];
  };
  "client-not-found": { discoveryClientId: string; available: string[] };
  "unsupported-version": {
    source: "discovery" | "token-file";
    found: number;
    supported: number;
  };
  "idp-request-failed": {
    step: "openid-configuration" | "code-exchange";
    status?: number;
    error?: string;
  };
  "port-unavailable": { ports: number[] };
  "login-timeout": { timeoutMs: number };
  "login-cancelled": { error: string; errorDescription?: string };
  /** `stored: true` when `login` saved the tokens before the cancel took effect. */
  aborted: Record<string, never> | { key: string; stored: true };
  "token-mismatch":
    | { reason: "not-a-jwt" }
    | { reason: "issuer-mismatch"; expected: string; actual: string }
    | { reason: "issuer-unverified" }
    | { reason: "audience-mismatch"; accepted: string[]; actual: string[] };
  "login-required": {
    key: string;
    reason: "no-stored-data" | "no-refresh-token" | "refresh-rejected";
    error?: string;
  };
  "refresh-failed": { key: string; status?: number };
  "storage-unsafe": {
    path: string;
    reason: "symlink" | "owner" | "mode" | "writable-by-others";
  };
  "storage-failed": {
    path: string;
    operation: "read" | "write" | "remove";
    systemCode?: string;
  };
  /** `key` is missing when the lock belongs to files whose key is unknown. */
  "lock-timeout": { key?: string; timeoutMs: number };
  "insecure-url": { url: string; role: "component" | "issuer" | "target" };
  "host-not-allowed": { host: string; issuer: string };
}

/**
 * The global symbol registry gives the same symbol to the ES module build and the CommonJS build
 * of the package, so the brand works where `instanceof` does not.
 */
const AUTH_ERROR_BRAND = Symbol.for("@camunda8/security-client/AuthError");

export class AuthError<C extends AuthErrorCode = AuthErrorCode> extends Error {
  readonly code: C;
  readonly details: AuthErrorDetails[C];
  /**
   * The brand. The constructor defines it as a property that is not enumerable, so that a copy
   * such as `{ ...error }` is not an `AuthError`. Each `.d.ts` file declares its own unique
   * symbol, so the `AuthError` type of the CommonJS build and the one of the ES module build are
   * not assignable to each other. Use `isAuthError` to cross that line.
   */
  declare readonly [AUTH_ERROR_BRAND]: true;

  constructor(
    code: C,
    message: string,
    details: AuthErrorDetails[C],
    options?: { cause?: unknown },
  ) {
    super(message, options);
    Object.defineProperty(this, AUTH_ERROR_BRAND, { value: true });
    this.name = "AuthError";
    this.code = code;
    this.details = details;
  }
}

/** One member for each code, so that a check of `code` narrows `details`. */
export type AnyAuthError = {
  [C in AuthErrorCode]: AuthError<C>;
}[AuthErrorCode];

/** The plain form of an error, for results and for a process boundary. */
export type AuthErrorData = {
  [C in AuthErrorCode]: {
    code: C;
    message: string;
    details: AuthErrorDetails[C];
  };
}[AuthErrorCode];

export function isAuthError(value: unknown): value is AnyAuthError {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const candidate = value as Record<PropertyKey, unknown>;
  return (
    candidate[AUTH_ERROR_BRAND] === true &&
    typeof candidate.code === "string" &&
    (AUTH_ERROR_CODES as readonly string[]).includes(candidate.code)
  );
}

/** Make the plain form of an error. It has no stack and no `cause`. */
export function toAuthErrorData(error: AnyAuthError): AuthErrorData {
  return {
    code: error.code,
    message: error.message,
    details: error.details,
  } as AuthErrorData;
}

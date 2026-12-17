/**
 * Public entry point of `@camunda8/security-client`.
 *
 * The package has no public functions yet. Later changes add them here. See
 * docs/adr/0060-typescript-security-client-interface.md for the planned interface.
 */
export type {
  AuthContext,
  AuthEvent,
  AuthPhase,
  AuthWarning,
} from "./context.ts";
export {
  type AnyAuthError,
  AUTH_ERROR_CODES,
  AuthError,
  type AuthErrorCode,
  type AuthErrorData,
  type AuthErrorDetails,
  isAuthError,
  toAuthErrorData,
} from "./errors.ts";

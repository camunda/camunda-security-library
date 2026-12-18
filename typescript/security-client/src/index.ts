/**
 * Public entry point of `@camunda8/security-client`.
 *
 * The package has these public functions: `login`, `getAccessToken`, `logout`, `logoutAll`,
 * `listLogins` and `defaultTokenDir`. Later changes add the others. See
 * docs/adr/0060-typescript-security-client-interface.md for the planned interface.
 */
export type {
  AuthContext,
  AuthEvent,
  AuthPhase,
  AuthWarning,
} from "./context.ts";
export { defaultTokenDir } from "./defaults.ts";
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
export {
  getAccessToken,
  listLogins,
  login,
  logout,
  logoutAll,
} from "./services/public.ts";
export type {
  AccessTokenResult,
  GetAccessTokenInput,
  Identity,
  ListLoginsResult,
  LoginInput,
  LoginResult,
  LogoutAllResult,
  LogoutEntry,
  LogoutResult,
  StoredLogin,
} from "./types.ts";

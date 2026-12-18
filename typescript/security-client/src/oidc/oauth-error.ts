/**
 * The OAuth error labels that the package copies from the answer of an IdP into an error. An IdP
 * can put any text in `error`, also the request data (the refresh token). So the package copies a
 * value only when it is in this fixed list, and drops any other value.
 *
 * The list holds the codes of RFC 6749 (sections 4.1.2.1, 4.2.2.1 and 5.2), RFC 7009
 * (`unsupported_token_type`), RFC 8628 (device grant), RFC 8707 (`invalid_target`) and the common
 * codes of OpenID Connect Core (section 3.1.2.6).
 */
export const OAUTH_ERROR_CODES: ReadonlySet<string> = new Set([
  "invalid_request",
  "invalid_client",
  "invalid_grant",
  "unauthorized_client",
  "unsupported_grant_type",
  "invalid_scope",
  "access_denied",
  "unsupported_response_type",
  "server_error",
  "temporarily_unavailable",
  "unsupported_token_type",
  "invalid_target",
  "authorization_pending",
  "slow_down",
  "expired_token",
  "interaction_required",
  "login_required",
  "account_selection_required",
  "consent_required",
  "invalid_request_uri",
  "invalid_request_object",
  "request_not_supported",
  "request_uri_not_supported",
  "registration_not_supported",
]);

/** The error label, or `undefined` when the value is not one of the fixed labels. */
export const oauthErrorOf = (value: unknown): string | undefined =>
  typeof value === "string" && OAUTH_ERROR_CODES.has(value) ? value : undefined;

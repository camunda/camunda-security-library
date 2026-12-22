# Contract of `@camunda8/security-client`

This document is the contract of the TypeScript package `@camunda8/security-client`: the functions, the token file, the checks, the errors and the versioning rules. [ADR-0060](../../../docs/adr/0060-typescript-security-client-interface.md) records the decisions and their reasons. If a pull request changes a rule here, the same pull request changes the code.

## Functions and inputs

The package exports six functions from `src/index.ts`. All times are epoch milliseconds.

```ts
export function login(
  input: LoginInput,
  ctx: AuthContext,
): Promise<LoginResult>;
export function getAccessToken(
  input: GetAccessTokenInput,
  ctx: AuthContext,
): Promise<AccessTokenResult>;
export function logout(
  input: { key: string },
  ctx: AuthContext,
): Promise<LogoutResult>;
export function logoutAll(
  input: Record<string, never>,
  ctx: AuthContext,
): Promise<LogoutAllResult>;
export function listLogins(
  input: Record<string, never>,
  ctx: AuthContext,
): Promise<ListLoginsResult>;
export function defaultTokenDir(
  env: Record<string, string | undefined>,
  platform: string,
): string;

export type LoginInput =
  | {
      url: string; // component URL; the package reads its discovery document
      key?: string; // key of the host; see "Keys and the token file"
      discoveryClientId?: string; // selects one advertised client; not the OAuth client ID
      allowHttp?: boolean; // allows http for hosts that are not loopback hosts
      port?: number; // one fixed loopback port, for an IdP that needs it
      prompt?: "login"; // asks the IdP for credentials; sent for this login only
    }
  | { key: string; prompt?: "login" }; // uses the stored data, no discovery request

// Display only. The package does not verify these values.
export interface Identity {
  issuer: string;
  subject: string;
  username?: string;
}

export interface LoginResult {
  key: string;
  identity: Identity;
  expiresAt: number;
}

export interface GetAccessTokenInput {
  key: string;
  targetUrl: string; // base URL of the request that uses the token
  forceRefresh?: boolean; // refresh also when the stored token is valid, for example after a 401
}
export interface AccessTokenResult {
  accessToken: string;
  expiresAt: number;
}

export interface LogoutResult {
  key: string;
  status: "logged-out" | "not-found"; // an unknown key is not an error
  warnings: AuthWarning[];
}

// One entry for each token file. `fileHash` is the file name without the extension.
export type LogoutEntry = { fileHash: string; key?: string } & (
  | { status: "logged-out"; warnings: AuthWarning[] }
  | { status: "failed"; error: AuthErrorData } // for example lock-timeout
  | { status: "unreadable" } // the package keeps the file
);
export interface LogoutAllResult {
  entries: LogoutEntry[];
}

export interface ListLoginsResult {
  logins: StoredLogin[];
  unreadable: { fileHash: string }[]; // reported, never skipped silently
}
// A subset of the token file with no tokens and no endpoints.
export interface StoredLogin {
  key: string;
  url: string;
  issuer: string;
  clientId: string;
  requestParameters: Record<string, string | string[]>;
  allowHttp: boolean;
  port?: number;
  identity: Identity;
}
```

`discoveryClientId` is the `id` member of a client entry in the discovery document ([ADR-0056](../../../docs/adr/0056-public-client-discovery-endpoint.md)). The JSON field in the document stays `id`. It is not the OAuth client ID. The OAuth client ID is `clientId`.

`identity` comes from the claims of the ID token if the IdP returns one. Otherwise it comes from the access token (`sub`, `iss`). The package does not verify the signature. Thus a host uses the values for display only.

### The context

```ts
export interface AuthContext {
  tokenDir: string; // directory of the token files
  signal?: AbortSignal; // the host cancels the call
  fetch?: typeof fetch; // all HTTP requests, for proxy and CA settings
  onEvent?: (event: AuthEvent) => void; // progress, the login URL and warnings
  openUrl?: (url: string) => void | Promise<void>; // opens the browser
  allowedHosts?: Record<string, string[]>; // allowed hosts for each issuer
  now?: () => number; // clock in epoch milliseconds, for tests
}

export type AuthPhase =
  | "discovery"
  | "openid-configuration"
  | "browser"
  | "code-exchange"
  | "refresh"
  | "revocation";

export type AuthEvent =
  | { type: "login-url"; url: string } // sent when the host gives no openUrl, or openUrl fails
  | { type: "progress"; phase: AuthPhase }
  | { type: "warning"; warning: AuthWarning };

export interface AuthWarning {
  code: "revocation-failed";
  key: string;
  message: string;
}
```

If `openUrl` rejects or throws, the package sends the `login-url` event and continues to wait for the callback. The `login-url` event holds the full authorization URL. The host shows it to the user and never logs it.

The package does not call `defaultTokenDir`. The host calls it and gives the result as `ctx.tokenDir`. On Windows it returns a path in `%LOCALAPPDATA%`. `%APPDATA%` roams between machines, and two machines can then invalidate the rotated refresh tokens of each other. On Windows the package checks neither the mode nor the owner of a file or directory. It checks only for links. A new directory takes the access rules (ACL) of its parent directory. Thus `tokenDir` should be inside the user profile. The package does not check this. The default under `%LOCALAPPDATA%` is safe.

### Where the host options go

- `allowedHosts` goes in `ctx`. It applies to each call. See "Host checks".
- `allowHttp` and `port` go in the input of `login({ url })`. The token file keeps them, so the later calls need no new input.
- `prompt` goes in the input of `login`. It applies to one login, and the file does not keep it.

## Keys and the token file

### The key

The key is the only handle of the host. It is opaque to the package. Any string is a valid key, also the empty text. Without a key from the host, the key is the issuer, the client ID and all request parameters. The text form of this default key is the JSON text (`JSON.stringify`) of the list `[issuer, clientId, parameters]`:

- `issuer` and `clientId` are strings. The package does not change them.
- `parameters` is a list of pairs `[name, values]`. The pairs are sorted by name. A name has only one pair.
- `values` is a list of strings, sorted. A parameter with one value, not in a list, becomes a list with one value.

Example: the issuer `https://idp.example.com`, the client ID `cli` and the parameters `scope=openid` and `audience=[b, a]` give the key `["https://idp.example.com","cli",[["audience",["a","b"]],["scope",["openid"]]]]`. The order of the parameters and the order of the values of one parameter do not change the key. The JSON text makes sure that no two different inputs give the same key.

This text form is stable. A change to it needs a new file `version` and a migration, because the change would orphan the stored logins.

### The file name

The name of the token file is the SHA-256 hash of the UTF-8 bytes of the key. A key can have an unpaired surrogate. Such a key is not well-formed UTF-16. For such a key, the package hashes the byte 0xFF, then the UTF-16LE bytes of the key. This form loses no data. UTF-8 never contains the byte 0xFF, so this form never equals the UTF-8 bytes of another key. Thus two keys never share a file. The name of the file is the hash in lowercase hex, then `.json`. The file name rule is stable too.

### The fields

The file holds all data for later calls:

- The key itself.
- The component URL, the issuer and the client ID.
- The request parameters.
- The authorization endpoint, the token endpoint and the revocation endpoint.
- The accepted audiences.
- `issParameterSupported`: whether the issuer announces that it sends `iss` in the redirect (`authorization_response_iss_parameter_supported`).
- The `allowHttp` option and the fixed port, if the host set them.
- The identity of the user, for display.
- The tokens: the access token, its expiry (`expiresAt`), the refresh token and the ID token.
- `tokens.obtainedAt`: the time when the package sent the token request that got the tokens, in epoch milliseconds. It is not the time of the answer, so a slow answer never makes a token look valid for too long. The lifetime of the access token is `expiresAt - obtainedAt`. A file of an older version of the package can have no `obtainedAt`. Then the margin is 30 seconds.
- A schema `version`.

The package owns these authorization request parameters. It never takes them from the discovery document. It drops them from the request parameters of the document, and the list is stable: `response_type`, `client_id`, `redirect_uri`, `state`, `nonce`, `code_challenge`, `code_challenge_method`, `response_mode`, `request`, `request_uri` and `prompt`. The default key holds the request parameters after this filter. Thus the list also affects the default key. A change to the list changes default keys, so it is a breaking change.

A key keeps the settings of its last `login({ url })`. A new `login({ url, key })` replaces all stored settings. An omitted `allowHttp` or `port` goes back to the default.

### Versioning of the file

- Any change to the shape of the file raises `version`.
- A newer client reads an older file.
- An older client fails with `unsupported-version` for a file with a newer `version`. It does not change the file.
- A refresh writes back the `version` that it read. It never raises it.
- Only `login` writes the newest `version` that the client knows.
- The default token directory is a contract between hosts. c8ctl and Desktop Modeler can share it and pin different versions of the package. The paths are stable:
  - Windows: `%LOCALAPPDATA%\camunda\security-client`, or `%USERPROFILE%\AppData\Local\camunda\security-client` if `LOCALAPPDATA` is not an absolute path.
  - macOS: `~/Library/Application Support/camunda/security-client`.
  - Other systems: `$XDG_DATA_HOME/camunda/security-client`, or `~/.local/share/camunda/security-client` if `XDG_DATA_HOME` is not an absolute path.
- The lock rule is stable too, because hosts that share the directory must use the same lock. A process locks a key with the file `<hash>.lock` next to the token file. It creates the file exclusively (flag `wx`). The holder sets the modification time of the file every 20 s / 3 (the heartbeat). A lock file is stale when its modification time is older than 20 s. A waiter then removes it. The lock file holds a random owner ID. Only the holder of the break file `<hash>.lock.break` removes a lock file. A process creates the break file exclusively (flag `wx`) for a short time. A break file that is older than 20 s is from a process that stopped. The next process checks it again and then removes it. A holder that releases its lock takes the break file too. It removes the lock file only if the file still holds the owner ID of this holder.

### Trust

The package trusts the token file. The owner, mode and symbolic-link checks of the token store are the defence. They stop other local users. They do not stop another process that runs as the same user, for example a coding agent that can read the home directory. This risk is accepted. A refresh token is a long-lived credential of the user. Storage in the OS keychain, or with an external helper, can come later as an opt-in ([#994](https://github.com/camunda/camunda-security-library/issues/994) tracks it as a stretch item). It would be an optional field of `ctx`, which is a minor change. A directory or a file with an unsafe owner, mode or type gives `storage-unsafe`. `logout({ key })` is an exception (see "File states").

### File states

- A file whose data the package read but cannot use is corrupt. It counts as "logged out". `logout({ key })` removes it and gives `logged-out` with a revocation warning, because the package cannot revoke a token that it cannot read. A later `login` for the same key replaces it. `logoutAll` keeps it and reports it as `unreadable`. `listLogins` also reports it as `unreadable`.
- A file with an unsafe owner, mode or type, for example a symbolic link, is a special case of `logout({ key })`. The call removes the file and gives `logged-out` with a `revocation-failed` warning, because the package never reads a token from such a file. If the file is a link, the call removes the link and never its target. Two cases stay errors. The package cannot read the file, so its version is unknown, and the call fails with `storage-unsafe`. Or the file has a newer `version`, and the call fails with `unsupported-version`. A file of another key is kept (see below). `logoutAll` keeps an unsafe file and reports it as `failed` with `storage-unsafe`. `listLogins` reports it under `unreadable`. `login` and `getAccessToken` fail with `storage-unsafe`.
- A file that the process cannot open or read (for example `EACCES`), or that is larger than the read limit, has an unknown version. The package keeps it. `logout({ key })` and `login` fail with `storage-failed` (operation `read`). `logoutAll` reports it as `failed`. `listLogins` reports it as `unreadable`.
- A file with a newer `version` is never changed.
- A file whose stored key does not hash to its file name (for example a copied or renamed file) is never read for its tokens, revoked, removed or replaced.
  - `getAccessToken` fails with `login-required` (reason `no-stored-data`).
  - `logout({ key })` never touches it and gives `not-found`.
  - `login` fails with `storage-failed` (operation `write`, system code `EEXIST`).
  - `listLogins` reports it under `unreadable` by its file hash, never with the stored key.
  - `logoutAll` reports it as `unreadable` and keeps it.

## Host checks

### `allowedHosts`

The check fails closed. `ctx.allowedHosts` maps an issuer to a list of allowed component hosts. If `ctx.allowedHosts` is absent, or has no entry for the issuer, `login` and `getAccessToken` fail with `host-not-allowed`. The details name the host and the issuer. The host owns the list. For example, c8ctl ships the list for the SaaS issuer. For another issuer, c8ctl asks the user if the pair of component host and issuer is trusted, stores the answer, and calls again.

The match rules:

- The issuer match is an exact string comparison, as OIDC compares `iss`.
- An entry of a list is an exact host or a wildcard `*.`. The wildcard stands for one or more leading labels. It matches on a label boundary and never matches an IP address. A wildcard needs a base host with at least two labels. An entry such as `*.com` or `*.local` does not parse, so it matches nothing.
- An entry can have a port. Then only that port matches. 443 is the default port of https, and 80 is the default port of http.
- An entry with no port matches any port.

`login({ url })` checks the host of `url` against the list of the issuer of the selected client. `login({ key })` does the same check for the stored `url`. `getAccessToken` checks the host of `targetUrl` ([#954](https://github.com/camunda/camunda-security-library/issues/954)).

### http

The component URL, the issuer and the `targetUrl` must use https, or http with a loopback host. Otherwise the call fails with `insecure-url`. The stored `allowHttp` allows http for other hosts.

The authorization endpoint and the token endpoint of the OpenID configuration follow the same rule. If one of them uses http and has no loopback host, the call fails with `insecure-url` and the role `issuer`. The revocation endpoint follows the rule too, but it is optional. The package drops an insecure revocation endpoint, and a revocation endpoint that is not an http(s) URL. Then the logout does not revoke the token. It does not fail.

## Login

`login({ url, key?, discoveryClientId? })` does these steps:

1. It reads the discovery document of `url`.
2. It skips a client entry that has no `id`, no `issuer` or no `client_id`. It also skips an entry whose issuer is not an http or https URL, or has a user name, a password, a query or a fragment.
3. It selects a client by `discoveryClientId`. If the input has no `discoveryClientId` and the document has more than one client, it fails with `multiple-clients`. If no client has that ID, it fails with `client-not-found`.
4. It does the host checks for `url` and the issuer.
5. It reads the OpenID configuration. If the configuration has `code_challenge_methods_supported` and the list has no `S256`, it fails with `idp-request-failed` (step `openid-configuration`) before it opens the browser. The login also fails when the field is present but is not an array (this includes `null`), or when it is an empty array. If the field is missing, the login goes on. Then it starts the browser login with PKCE.
6. It does the issuer check of the callback, then the code exchange.
7. It does the token check of [#927](https://github.com/camunda/camunda-security-library/issues/927) and stores the tokens.

The login returns the key, the identity and the expiry. A login for an existing key replaces the stored data only after the new token passes the check of #927.

The only login flow is the authorization code flow with PKCE and a loopback redirect. It does not work when the browser runs on another machine, for example over SSH, in a container, in CI or for an agent on a remote host. These hosts keep using client credentials. The device authorization grant (RFC 8628) is out of scope for the first iteration. [#993](https://github.com/camunda/camunda-security-library/issues/993) tracks it as a stretch item that needs an analysis first. If it comes, it is a new `login` input, which is a minor change.

`login({ key })` starts a browser login from the stored data and reads no discovery document. If the key has no stored data, it fails with `login-required`. Then the host calls `login({ url, key })`.

### Issuer check of the callback

This check prevents a mix-up attack (RFC 9207). The package does it before the code exchange. If the check fails, the package sends nothing to the token endpoint.

- If the callback has `iss`, it must be equal to the issuer. Otherwise the login fails with `token-mismatch` (reason `issuer-mismatch`).
- If the callback has no `iss` and the issuer announces `authorization_response_iss_parameter_supported: true`, the login fails with `token-mismatch` (reason `issuer-unverified`).
- If the callback has no `iss` and the issuer does not announce it, the authorization endpoint must be on the origin of the issuer. The origin is the scheme, the host and the port. Otherwise the login fails with `token-mismatch` (reason `issuer-unverified`). A trusted issuer could else name the authorization endpoint of another IdP as its own, and get the code and the PKCE verifier (RFC 9700, section 4.4). The package does not compare the token endpoint, because some IdPs put it on another host.
- If the callback has a correct `iss`, the package does not compare the origin of the authorization endpoint.

The rule also applies to `login({ key })` with the stored endpoints.

Limitation: an IdP that does not send `iss` and has its login page on another host than its issuer cannot log in. AWS Cognito is an example. Its issuer is `https://cognito-idp.<region>.amazonaws.com/<pool>`, and its login page is on `https://<domain>.auth.<region>.amazoncognito.com`. There is no option to allow it.

## Access tokens and refresh

`getAccessToken` does these steps:

1. It checks the `targetUrl` before it sends any refresh request. Thus a refused call does not use the refresh token. A `targetUrl` that is missing, is not text or is not an http(s) URL gives `host-not-allowed` with the host `(invalid URL)`.
2. It makes sure that the host of `targetUrl` is allowed for the issuer (see "Host checks").
3. It refuses an http `targetUrl` that is not a loopback URL, unless the stored `allowHttp` is set.
4. If the stored access token is valid and `forceRefresh` is not set, it returns the stored token.
5. Otherwise it refreshes the token at the token endpoint. It reads no discovery document.

A token is valid while more than `min(30 s, lifetime / 2)` of its lifetime is left. The lifetime is the expiry minus the time when the package got the token.

The refresh request does not send the request parameters of the login. The IdP keeps the grant of the login, as for the refresh in the Java part of CSL.

### Result of a refresh

The HTTP status decides first:

- A 2xx answer with a valid token response: the package runs the check of the access token (see "Check of the access token after a refresh"). If the check passes, the package stores the tokens and returns the access token.
- A 2xx answer that is not a valid token response (invalid JSON, or no `access_token`): `refresh-failed` with its status.
- A 4xx answer other than 429 with a non-empty OAuth `error`, for example `invalid_grant`, `invalid_client`, `unauthorized_client`, `invalid_scope` or `invalid_request`: `login-required` with the reason `refresh-rejected`. The `error` detail is set only when the label is in the fixed list of OAuth error labels. For any other non-empty `error`, the result is `login-required` without an `error` detail.
- Every other answer, and a network error: `refresh-failed`. This covers a 3xx, 5xx or 429 answer and a 4xx answer with no OAuth error.

If no refresh is possible (no refresh token), the call fails with `login-required` (reason `no-refresh-token`). After `refresh-failed`, the stored tokens stay, with two exceptions. In both, the IdP sent a complete and valid token answer, and the package stores it before it reports `refresh-failed`: the body did not end before the time limit, or the new access token has already expired. The refresh token can then be a new one.

### Check of the access token after a refresh

A refresh runs the same check of the access token as the login. The token must be a JWT. Its `iss` must equal the issuer of the stored login. Its `aud` must hold at least one of the stored accepted audiences. If the list is empty, the package does not check `aud`. CSL leaves out `accepted_audiences` when the component makes no audience check. The login uses the same rule. An IdP that changes its configuration can give a token that the login refuses. The refresh must refuse it too. The check comes before the check of the expiry.

If the check fails, `getAccessToken` fails with `token-mismatch`. The reason and the details are the same as for the login. `forceRefresh` uses the same check. The IdP may already have rotated the refresh token. So the package follows these rules:

- It stores the new refresh token, if the answer has one.
- It never stores or returns the rejected access token. The stored access token stays, but its expiry is set to a time in the past. No later call can return it as valid.
- The stored identity and the other tokens stay.
- The next `getAccessToken` call refreshes again. It fails again with `token-mismatch` while the IdP gives such a token. The user must log in again.

## Logout and listing

`logout({ key })` revokes the refresh token and removes the file of the key. `logoutAll` does this for each file. Both remove the stored login. They do not end the session at the IdP.

- If the revocation fails, the package still removes the file. It reports a `revocation-failed` warning in the result and as an event. A warning is not an error.
- One failure in `logoutAll`, for example `lock-timeout`, does not stop the other files.

`listLogins` gives each stored login (the key and its stored data) of each readable file, with no tokens. Thus a host can show the stored logins with no risk of a leak.

For files that the package cannot read or use, see "File states".

## Errors

Each failure of a public function is an `AuthError`, a subclass of `Error`. An async function rejects with it. The package wraps other errors, for example a network error of `fetch` or an abort. It does not keep the original error in `cause`, because a `fetch` of the host can put request data (for example the refresh token) in any text or property of its error. The `cause` is a new `Error` with a safe summary. Its message has only the error name and the system code, joined by a space. The name is `Error`, `TypeError`, `RangeError`, `SyntaxError`, `AbortError` or `TimeoutError`, and else `Error`. The code is one of a fixed list (for example `ECONNREFUSED`, `ENOTFOUND`, `ETIMEDOUT`, a TLS code or an undici code), and else it is left out. The package reads the code also from the nested `cause` of the error. A host cancel gives `aborted`, and its `cause` holds only the name of the reason in the same way.

```ts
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

export class AuthError<C extends AuthErrorCode = AuthErrorCode> extends Error {
  constructor(
    code: C,
    message: string,
    details: AuthErrorDetails[C],
    options?: { cause?: unknown },
  );
  readonly code: C;
  readonly details: AuthErrorDetails[C];
}
// One member for each code, so that a check of `code` narrows `details`.
export type AnyAuthError = {
  [C in AuthErrorCode]: AuthError<C>;
}[AuthErrorCode];
export function isAuthError(value: unknown): value is AnyAuthError;
// Maps each code to the type of its details. The table below lists the types.
export interface AuthErrorDetails {
  /* one member for each code */
}
// Plain form of an error, for results and for a process boundary. Narrows like AnyAuthError.
export type AuthErrorData = {
  [C in AuthErrorCode]: {
    code: C;
    message: string;
    details: AuthErrorDetails[C];
  };
}[AuthErrorCode];
```

`details` is plain, serializable data. The package puts the brand `Symbol.for("@camunda8/security-client/AuthError")` on each error, and `isAuthError` checks the brand. The global symbol registry gives the same symbol to the ES module build and the CommonJS build. The brand and the class do not cross a process boundary, for example Electron IPC. Before such a boundary, the host maps the error to plain data (`AuthErrorData`) with `toAuthErrorData(error)`. The function takes an `AuthError` and returns its `code`, `message` and `details`. It drops the stack and the `cause`. The package exports `toAuthErrorData` and `isAuthError` next to the six functions.

```ts
export function toAuthErrorData(error: AnyAuthError): AuthErrorData;
```

### Codes and details

| Code                  | Meaning                                                                                                                                                                                                                                                                                                                        | `details`                                                                                                                                                                                                |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `discovery-not-found` | The component answers 404 for the discovery document.                                                                                                                                                                                                                                                                          | `{ url }`                                                                                                                                                                                                |
| `discovery-failed`    | The discovery request failed: a network error, invalid JSON, or an answer that is not 2xx and not 404 (for example 3xx, 401, 403 or 5xx).                                                                                                                                                                                      | `{ url; status?: number }`                                                                                                                                                                               |
| `no-clients`          | The document has no client.                                                                                                                                                                                                                                                                                                    | `{ url }`                                                                                                                                                                                                |
| `multiple-clients`    | The document has more than one client and the input has no `discoveryClientId`.                                                                                                                                                                                                                                                | `{ clients: { discoveryClientId: string; name?: string; issuer: string; clientId: string }[] }`                                                                                                          |
| `client-not-found`    | The input `discoveryClientId` matches no advertised client.                                                                                                                                                                                                                                                                    | `{ discoveryClientId: string; available: string[] }`                                                                                                                                                     |
| `unsupported-version` | A `version` is higher than the known version, in the document or in the token file. The package does not change the file.                                                                                                                                                                                                      | `{ source: "discovery" \| "token-file"; found: number; supported: number }`                                                                                                                              |
| `idp-request-failed`  | The package cannot read the OpenID configuration, or the code exchange fails: a network error, a 5xx answer or an OAuth error answer.                                                                                                                                                                                          | `{ step: "openid-configuration" \| "code-exchange"; status?: number; error?: string }`                                                                                                                   |
| `port-unavailable`    | No port of the range, or the fixed port, is free. It also covers a failure of the loopback server after the bind, for example no free file descriptor.                                                                                                                                                                         | `{ ports: number[] }`                                                                                                                                                                                    |
| `login-timeout`       | The user did not finish the login in time.                                                                                                                                                                                                                                                                                     | `{ timeoutMs: number }`                                                                                                                                                                                  |
| `login-cancelled`     | The user cancelled at the IdP, or the IdP returned an error to the redirect.                                                                                                                                                                                                                                                   | `{ error: string; errorDescription?: string }`                                                                                                                                                           |
| `aborted`             | The host cancelled the call through `ctx.signal`. See "Cancel and time limits".                                                                                                                                                                                                                                                | `{}`, or `{ key: string; stored: true }` when `login` stored the tokens before the cancel took effect                                                                                                    |
| `token-mismatch`      | The access token fails the check after the login or after a refresh (a refresh keeps the new refresh token and never stores or returns the rejected access token, see "Check of the access token after a refresh"), or the callback fails the issuer check (see "Issuer check of the callback").                               | `{ reason: "not-a-jwt" } \| { reason: "issuer-mismatch"; expected: string; actual: string } \| { reason: "issuer-unverified" } \| { reason: "audience-mismatch"; accepted: string[]; actual: string[] }` |
| `login-required`      | No valid token and no refresh is possible, the IdP rejected the refresh, or the key has no stored data (also when the file holds another key).                                                                                                                                                                                 | `{ key: string; reason: "no-stored-data" \| "no-refresh-token" \| "refresh-rejected"; error?: string }`                                                                                                  |
| `refresh-failed`      | The refresh failed. Except in two cases, the stored tokens stay (see "Result of a refresh").                                                                                                                                                                                                                                   | `{ key: string; status?: number }`                                                                                                                                                                       |
| `storage-unsafe`      | A directory or a file of the token store has an unsafe owner, mode or type.                                                                                                                                                                                                                                                    | `{ path: string; reason: "symlink" \| "owner" \| "mode" \| "writable-by-others" }`                                                                                                                       |
| `storage-failed`      | A read, a write or a removal in the token store failed for a reason other than an unsafe path or a lock timeout. A file that the process cannot read (for example `EACCES`) or that is too large gives this error (operation `read`), and the package keeps the file. A corrupt file is not this error. It means "logged out". | `{ path: string; operation: "read" \| "write" \| "remove"; systemCode?: string }` (`systemCode` is the Node error code, for example `ENOSPC`)                                                            |
| `lock-timeout`        | The package could not get the lock of the file in time. `logoutAll` can have no key for the file.                                                                                                                                                                                                                              | `{ key?: string; timeoutMs: number }`                                                                                                                                                                    |
| `insecure-url`        | The component URL, the issuer, the `targetUrl`, the authorization endpoint or the token endpoint uses http and the host is not a loopback host. An endpoint has the role `issuer`. `allowHttp` allows it. An insecure revocation endpoint is dropped, with no error.                                                           | `{ url: string; role: "component" \| "issuer" \| "target" }`                                                                                                                                             |
| `host-not-allowed`    | `ctx.allowedHosts` has no list for the issuer, the host is not on the list, or the `targetUrl` is missing or invalid (the host is then `(invalid URL)`).                                                                                                                                                                       | `{ host: string; issuer: string }`                                                                                                                                                                       |

At the code exchange, `idp-request-failed` covers every failure, with the `status` and the OAuth `error` in the details. Thus the list has no extra code. A cancel by the host (`aborted`) and a cancel by the user at the IdP (`login-cancelled`) have different codes, because the host reacts in a different way.

### What errors never contain

An error never contains a token, the authorization code, the code verifier or a raw response body. This applies to `message`, `details` and `cause`.

## Cancel and time limits

The package checks the host signal before the refresh request and after it writes the tokens. After the package sends the request, a cancel by the host does not stop it. Only the time limit of the request applies.

- A cancel during a refresh takes effect when the request ends, after at most the time limit. The package then stores the tokens of a 2xx answer and fails with `aborted`.
- One risk stays. If the time limit fires at the same moment as a complete answer, the package can lose the rotated refresh token. The worst case is one extra login.
- If the host cancels while `login` saves the tokens, the new login is already stored. The call still fails with `aborted`, with the details `{ key, stored: true }`.
- If the host cancels before `logout` or `logoutAll` removes a file, the file stays and the call fails with `aborted`. This also applies when the host cancels in a warning callback. The logins that `logoutAll` already removed stay removed.

## Package layout

`src/index.ts` is the only public entry point. It exports only the public functions and types. The other modules are internal.

## Versioning of the package

The package uses a `0.x` version, and hosts pin an exact version. The npm release finds the version from the pull request titles.

- A minor change: a new error code, a new `AuthEvent` variant or a new optional input field. Hosts keep a default branch for unknown codes and events.
- A breaking change: the removal or the rename of a code, an event variant or a field, or a change to the shape of `details`. Also breaking: a raise of the token file `version`, a change of the text form of the default key, of the file name rule, of the default token directory, of the lock rule or of the list of owned request parameters. c8ctl and Desktop Modeler share the token directory and can pin different versions. An older client fails with `unsupported-version` on a newer file. The pull request title has `!`.

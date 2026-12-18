# ADR-0060: The TypeScript security client has a key-based, plain-data interface

**DRI**: [Bojan Mudric](https://github.com/bmudric)

**Deciders**: [Bojan Mudric](https://github.com/bmudric). c8ctl owners: review pending in the pull request.

**Status**: Accepted (3.1.0)

**Purpose**: Defines the public interface of the TypeScript package `@camunda8/security-client`: the functions, the context, the key, the stored data, the errors and the package layout.

**Audience**: CSL maintainers, c8ctl owners, and engineers of other host apps that embed the package.

## Context

c8ctl and Desktop Modeler log in a user with the authorization code flow and PKCE. The public clients come from the discovery document of each component ([ADR-0056](0056-public-client-discovery-endpoint.md)). A TypeScript package in this repository does the discovery, the login, the token storage, the refresh and the logout. The package is `@camunda8/security-client`, in `typescript/security-client`. Epic [#912](https://github.com/camunda/camunda-security-library/issues/912) tracks the work. This ADR is the first sub-issue, [#924](https://github.com/camunda/camunda-security-library/issues/924). The other sub-issues write the code and follow this interface.

The package has no knowledge of c8ctl. c8ctl wraps each function in a c8ctl service and exports it through `@camunda8/cli/internal` ([`context.ts`](https://github.com/camunda/c8ctl/blob/main/src/core/context.ts), [`index.ts`](https://github.com/camunda/c8ctl/blob/main/src/internal/index.ts)). The contract of c8ctl has these rules:

- A service is `fn(input, ctx)`. Inputs and results are plain, serializable objects.
- `ctx` holds all host data: cancellation, events, directories and `fetch`.
- A service does not read the environment, the arguments or the working directory. It does not print, prompt or exit.
- A failure is an error with a stable `code`.

The package follows these rules, so that c8ctl needs no adapter logic. Other facts shape the interface:

- The package has an ES module build and a CommonJS build. The tests of c8ctl load the CommonJS build.
- The token file stores a refresh token. The rules for the file are in [ADR 0002](https://github.com/camunda/pdp-initiative-ea-identity--access-at-scale/blob/main/user-based-auth-for-camunda-envs/adr/0002-file-based-token-storage.md) of the PDP repository and in [#929](https://github.com/camunda/camunda-security-library/issues/929).
- One URL can need more than one token. In the Orchestration Cluster, a physical tenant uses the same issuer and client ID as the root, but it needs another audience. Thus the issuer and the client ID are not a good handle for a token.

Which functions, which data and which errors does the package expose?

## Decision

**D1. Each function is `fn(input, ctx)`.** Inputs and results are plain, serializable objects. The package reads no environment variable and no argument. It does not read the working directory. It does not print, prompt or exit. The host gives all host data in `ctx`.

**D2. The key is the only handle of the host, and the key is opaque to the client.** `login` returns the key. The host stores only the key, for example with its profile. The package has no object that the host keeps. A stored login is the stored data of one key. Any string is a valid key, also the empty text. The host can give its own key. Without a key from the host, the key is the issuer, the client ID and all request parameters. c8ctl uses the ID of the profile as the key, and its own key for Hub.

**D3. The token file of a key holds all data for later calls.** The name of the file is the SHA-256 hash of the UTF-8 bytes of the key. A key can have an unpaired surrogate, so it is not well-formed UTF-16. For such a key, the package hashes the byte 0xFF, then the UTF-16LE bytes of the key. This form loses no data. UTF-8 never contains the byte 0xFF, so this form never equals the UTF-8 bytes of another key. Thus two keys never share a file. The file also holds the key itself. The file holds:

- The component URL, the issuer and the client ID.
- The request parameters.
- The authorization endpoint, the token endpoint and the revocation endpoint.
- The accepted audiences.
- Whether the issuer announces that it sends `iss` in the redirect (`authorization_response_iss_parameter_supported`).
- The `allowHttp` option and the fixed port, if the host set them.
- The identity of the user, for display.
- The tokens.
- A schema `version`.

A newer client reads an older file. An older client fails with `unsupported-version` for a file with a newer `version`, and it does not change the file. A key keeps the settings of its last `login({ url })`. A new `login({ url, key })` replaces all stored settings. An omitted `allowHttp` or `port` goes back to the default.

**D4. The package exports six functions.** All times are epoch milliseconds.

```ts
export function login(input: LoginInput, ctx: AuthContext): Promise<LoginResult>;
export function getAccessToken(input: GetAccessTokenInput, ctx: AuthContext): Promise<AccessTokenResult>;
export function logout(input: { key: string }, ctx: AuthContext): Promise<LogoutResult>;
export function logoutAll(input: Record<string, never>, ctx: AuthContext): Promise<LogoutAllResult>;
export function listLogins(input: Record<string, never>, ctx: AuthContext): Promise<ListLoginsResult>;
export function defaultTokenDir(env: Record<string, string | undefined>, platform: string): string;

export type LoginInput =
  | {
      url: string;          // component URL; the package reads its discovery document
      key?: string;         // key of the host; the default is described in D2
      id?: string;          // ID of the CSL registration (not the OAuth client ID); selects one advertised client
      allowHttp?: boolean;  // allows http for hosts that are not loopback hosts
      port?: number;        // one fixed loopback port, for an IdP that needs it
      prompt?: "login";     // asks the IdP for credentials; sent for this login only
    }
  | { key: string; prompt?: "login" }; // uses the stored data, no discovery request

// Display only. The package does not verify these values.
export interface Identity { issuer: string; subject: string; username?: string }

export interface LoginResult { key: string; identity: Identity; expiresAt: number }

export interface GetAccessTokenInput {
  key: string;
  targetUrl: string; // base URL of the request that uses the token
}
export interface AccessTokenResult { accessToken: string; expiresAt: number }

export interface LogoutResult {
  key: string;
  status: "logged-out" | "not-found"; // an unknown key is not an error
  warnings: AuthWarning[];
}

// One entry for each token file. `fileHash` is the file name without the extension.
export type LogoutEntry = { fileHash: string; key?: string } & (
  | { status: "logged-out"; warnings: AuthWarning[] }
  | { status: "failed"; error: AuthErrorData }  // for example lock-timeout
  | { status: "unreadable" }                    // corrupt file; the package keeps it
);
export interface LogoutAllResult { entries: LogoutEntry[] }

export interface ListLoginsResult {
  logins: StoredLogin[];
  unreadable: { fileHash: string }[]; // reported, never skipped silently
}
// A subset of D3 with no tokens and no endpoints.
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

`identity` comes from the claims of the ID token if the IdP returns one. Otherwise it comes from the access token (`sub`, `iss`). The package does not verify the signature, so a host uses the values for display only.

`login({ url, key?, id? })` reads the discovery document and starts the browser login. The host selects a client by `id`, the ID of the CSL registration. The package skips a discovery entry that has no `id`, no `issuer` or no `client_id`. It also skips an entry whose issuer has a user name, a password, a query or a fragment. It checks the host of `url` against `ctx.allowedHosts` of the issuer of the selected client. A host that is not on the list gives `host-not-allowed`. The login returns the key, the identity and the expiry. A login for an existing key replaces the stored data only after the new token passes the check of [#927](https://github.com/camunda/camunda-security-library/issues/927). `login({ key })` starts a browser login from the stored data and does the same host check for the stored `url`. If the key has no stored data, it fails with `login-required`. Then the host calls `login({ url, key })`.

`getAccessToken` checks the `targetUrl` before it sends any refresh request, so a refused call does not use the refresh token. A `targetUrl` that is missing, is not text or is not an http(s) URL gives `host-not-allowed` with the host `(invalid URL)`, also when the issuer has no list. Then the call makes sure that the host of `targetUrl` is allowed for the issuer ([#954](https://github.com/camunda/camunda-security-library/issues/954)). It refuses an http `targetUrl` that is not a loopback URL, unless the stored `allowHttp` is set. Then it returns the stored token if it is valid. If the access token expired, it refreshes the token at the token endpoint and reads no discovery document. The refresh request does not send the request parameters of the login. The IdP keeps the grant of the login, as for the refresh in the Java part of CSL. If no refresh is possible, or the IdP rejects the refresh with a 4xx answer that has an OAuth error, it fails with `login-required`. Every other answer that is not 2xx gives `refresh-failed` and keeps the stored tokens. This covers a network error, a 3xx, 5xx or 429 answer and a 4xx answer with no OAuth error. The HTTP status decides first.

The package checks the host signal before the refresh request and after it writes the tokens. Once the package sends the request, a cancel by the host does not stop it. Only the time limit of the request applies. A cancel during a refresh takes effect when the request ends, after at most the time limit. The package then stores the tokens of a 2xx answer and fails with `aborted`. One risk stays. If the time limit fires at the same moment as a complete answer, the package can lose the rotated refresh token. The worst case is one extra login. For `login`, if the host cancels while the login saves the tokens, the new login is already stored. The call still fails with `aborted`.

`logout({ key })` revokes the refresh token and removes the file of the key. `logoutAll` does this for each file. Both remove the stored login. They do not end the session at the IdP. If the revocation fails, the package still removes the file. It reports a warning in the result and as an event. One failure in `logoutAll`, for example `lock-timeout`, does not stop the other files. If the host cancels before the package removes a file, the file stays and the call fails with `aborted`. This also holds when the host cancels in a warning callback. The logins that `logoutAll` already removed stay removed. `listLogins` gives each stored login (the key and its stored data) of each readable file, with no tokens.

A stored file has one of these states:

- A file whose data the package read but cannot use is corrupt. It counts as "logged out". `logout({ key })` removes it and gives `logged-out` with a revocation warning, because the package cannot revoke a token that it cannot read. A later `login` for the same key replaces it. `logoutAll` keeps it and reports it as `unreadable`. `listLogins` also reports it as `unreadable`.
- A file that the process cannot open or read (for example `EACCES`), or that is larger than the read limit, has an unknown version. The package keeps it. `logout({ key })` and `login` fail with `storage-failed` (operation `read`). `logoutAll` reports it as `failed`. `listLogins` reports it as `unreadable`.
- A file with a newer `version` is never changed.
- A file that holds another key (the stored key differs from the requested key) is never read, revoked, removed or replaced. `getAccessToken` fails with `login-required` (reason `no-stored-data`). `logout` gives `not-found`. `login` fails with `storage-failed` (operation `write`, system code `EEXIST`).

**D5. `AuthContext` holds all host data.**

```ts
export interface AuthContext {
  tokenDir: string;                          // directory of the token files
  signal?: AbortSignal;                      // the host cancels the call
  fetch?: typeof fetch;                      // all HTTP requests, for proxy and CA settings
  onEvent?: (event: AuthEvent) => void;      // progress, the login URL and warnings
  openUrl?: (url: string) => void | Promise<void>; // opens the browser
  allowedHosts?: Record<string, string[]>;   // allowed hosts for each issuer
  now?: () => number;                        // clock in epoch milliseconds, for tests
}

export type AuthPhase =
  | "discovery" | "openid-configuration" | "browser" | "code-exchange" | "refresh" | "revocation";

export type AuthEvent =
  | { type: "login-url"; url: string }  // sent when the host gives no openUrl, or openUrl fails
  | { type: "progress"; phase: AuthPhase }
  | { type: "warning"; warning: AuthWarning };

export interface AuthWarning {
  code: "revocation-failed";
  key: string;
  message: string;
}
```

The host options go to these places:

- `allowedHosts` goes in `ctx`. It is a policy of the host that applies to each call. It is not in the token file, so a change of the file cannot remove it. The issuer match is an exact string comparison, as OIDC compares `iss`. An entry of a list is an exact host or a wildcard `*.` that stands for one or more leading labels. The wildcard matches on a label boundary and never matches an IP address. An entry can have a port. Then only that port matches, and 443 and 80 are the default ports of https and http. An entry with no port matches any port.
- `allowHttp` and `port` go in the input of `login({ url })`. The file keeps them, so the later calls need no new input.
- `prompt` goes in the input of `login`. It applies to one login and the file does not keep it.

If `openUrl` rejects or throws, the package sends the `login-url` event and continues to wait for the callback.

The package does not call `defaultTokenDir`. The host calls it and gives the result as `ctx.tokenDir`. On Windows it returns a path in `%LOCALAPPDATA%`, because `%APPDATA%` roams between machines and two machines can invalidate the rotated refresh tokens of each other.

**D6. The package owns its error codes.** Each failure of a public function is an `AuthError`, a subclass of `Error`. An async function rejects with it. The package wraps other errors, for example a network error of `fetch` or an abort, and keeps them in `cause`. No token is in `details`, `message` or `cause`. The host maps the codes as it needs.

```ts
export const AUTH_ERROR_CODES = [
  "discovery-not-found", "discovery-failed", "no-clients", "multiple-clients", "client-not-found",
  "unsupported-version", "idp-request-failed", "port-unavailable", "login-timeout",
  "login-cancelled", "aborted", "token-mismatch", "login-required", "refresh-failed",
  "storage-unsafe", "storage-failed", "lock-timeout", "insecure-url", "host-not-allowed",
] as const;
export type AuthErrorCode = (typeof AUTH_ERROR_CODES)[number];

export class AuthError<C extends AuthErrorCode = AuthErrorCode> extends Error {
  constructor(code: C, message: string, details: AuthErrorDetails[C], options?: { cause?: unknown });
  readonly code: C;
  readonly details: AuthErrorDetails[C];
}
// One member for each code, so that a check of `code` narrows `details`.
export type AnyAuthError = { [C in AuthErrorCode]: AuthError<C> }[AuthErrorCode];
export function isAuthError(value: unknown): value is AnyAuthError;
// Maps each code to the type of its details. The table below lists the types.
export interface AuthErrorDetails { /* one member for each code */ }
// Plain form of an error, for results and for a process boundary. Narrows like AnyAuthError.
export type AuthErrorData = {
  [C in AuthErrorCode]: { code: C; message: string; details: AuthErrorDetails[C] };
}[AuthErrorCode];
```

`details` is plain, serializable data. The package uses `Symbol.for("@camunda8/security-client/AuthError")` as a brand on each error, and `isAuthError` checks the brand. It does not use `instanceof`, because `instanceof` fails if the ES module build and the CommonJS build are both loaded. The global symbol registry gives the same symbol to both builds. The brand and the class do not cross a process boundary, for example Electron IPC. Before such a boundary, the host maps the error to plain data (`AuthErrorData`).

| Code | Meaning | `details` |
| --- | --- | --- |
| `discovery-not-found` | The component answers 404 for the discovery document. | `{ url }` |
| `discovery-failed` | The discovery request failed: network error, 5xx answer or invalid JSON. | `{ url; status?: number }` |
| `no-clients` | The document has no client. | `{ url }` |
| `multiple-clients` | The document has more than one client and the input has no `id`. | `{ clients: { id: string; name?: string; issuer: string; clientId: string }[] }` |
| `client-not-found` | The input `id` matches no advertised client. | `{ id: string; available: string[] }` |
| `unsupported-version` | A `version` is higher than the known version, in the document or in the token file. The package does not change the file. | `{ source: "discovery" \| "token-file"; found: number; supported: number }` |
| `idp-request-failed` | The package cannot read the OpenID configuration, or the code exchange fails: network error, 5xx answer or an OAuth error answer. | `{ step: "openid-configuration" \| "code-exchange"; status?: number; error?: string }` |
| `port-unavailable` | No port of the range, or the fixed port, is free. | `{ ports: number[] }` |
| `login-timeout` | The user did not finish the login in time. | `{ timeoutMs: number }` |
| `login-cancelled` | The user cancelled at the IdP, or the IdP returned an error to the redirect. | `{ error: string; errorDescription?: string }` |
| `aborted` | The host cancelled the call through `ctx.signal`. A cancel during a refresh request takes effect when the request ends. | `{}` |
| `token-mismatch` | The access token fails the check after the login, or the browser callback fails the issuer check before the code exchange. The callback check prevents a mix-up attack (RFC 9207). If the callback has `iss`, it must be equal to the issuer (`issuer-mismatch`). If the callback has no `iss` and the issuer announces that it sends `iss`, the login fails (`issuer-unverified`). If the callback has no `iss` and the issuer does not announce it, the authorization endpoint and the token endpoint must have the origin of the issuer (`issuer-unverified`). In both cases the package sends nothing to the token endpoint. | `{ reason: "not-a-jwt" } \| { reason: "issuer-mismatch"; expected: string; actual: string } \| { reason: "issuer-unverified" } \| { reason: "audience-mismatch"; accepted: string[]; actual: string[] }` |
| `login-required` | No valid token and no refresh is possible, the IdP rejected the refresh with a 4xx answer that has an OAuth error, or the key has no stored data (also when the file holds another key). | `{ key: string; reason: "no-stored-data" \| "no-refresh-token" \| "refresh-rejected"; error?: string }` |
| `refresh-failed` | The refresh request failed for a network error or any answer that is not 2xx and is not a 4xx with an OAuth error. A 2xx answer that is not a valid token response (invalid JSON, or no `access_token`) also gives this code, with its status. The stored tokens stay. | `{ key: string; status?: number }` |
| `storage-unsafe` | A directory or a file of the token store has an unsafe owner, mode or type. | `{ path: string; reason: "symlink" \| "owner" \| "mode" \| "writable-by-others" }` |
| `storage-failed` | A read, a write or a removal in the token store failed for a reason other than an unsafe path or a lock timeout. A corrupt token file is not this error. It means "logged out". A file that the process cannot read, or that is too large, is this error (operation `read`). The package keeps such a file. | `{ path: string; operation: "read" \| "write" \| "remove"; systemCode?: string }` (`systemCode` is the Node error code, for example `ENOSPC`) |
| `lock-timeout` | The package could not get the lock of the file in time. | `{ key: string; timeoutMs: number }` |
| `insecure-url` | The component URL, the issuer or the `targetUrl` uses http and the host is not a loopback host. `allowHttp` allows it. | `{ url: string; role: "component" \| "issuer" \| "target" }` |
| `host-not-allowed` | The host is not on the list of the issuer, or the `targetUrl` is missing or invalid (the host is then `(invalid URL)`). | `{ host: string; issuer: string }` |

At refresh, the HTTP status decides first. Only a 4xx answer with an OAuth error (`invalid_grant`, `invalid_client`, `unauthorized_client`) gives `login-required` with the reason `refresh-rejected` and the OAuth `error`. Every other answer that is not 2xx gives `refresh-failed`: a 3xx, 5xx or 429 answer, and a 4xx answer with no OAuth error. At the code exchange, `idp-request-failed` covers every failure, with the `status` and the OAuth `error` in the details, so the list has no extra code. A cancel by the host (`aborted`) and a cancel by the user at the IdP (`login-cancelled`) have different codes, because the host reacts in a different way. A warning is not an error. A failed revocation at logout is a warning.

**D7. The package has this layout.** `src/index.ts` exports only the public functions and types.

```
src/
  index.ts      public functions and types only
  context.ts    AuthContext
  errors.ts     AuthError and the codes
  services/     login, getAccessToken, logout, logoutAll, listLogins
  discovery/    read and check /.well-known/camunda-auth
  oidc/         OpenID configuration, PKCE, authorization URL, token exchange, refresh, revocation, iss and aud check
  loopback/     listener and the static pages
  store/        token file, key, lock, atomic write
  defaults.ts   defaultTokenDir
```

## Alternatives Considered

- **An object that the host keeps.** Rejected. It is not plain data, and the host must store more than one value. The key is a string that the host stores with its profile.
- **The issuer and the client ID as the key.** Rejected. A physical tenant and the root share both values and need different tokens. The host knows which one it wants.
- **Error codes of c8ctl.** Rejected. The package must not know its hosts. The host maps the codes.
- **`instanceof AuthError` for the check.** Rejected. It fails with two builds of the package.
- **A plain `{ code, message }` data object instead of a subclass of `Error`.** Rejected. A host needs a stack and a `cause`, and an async function must reject with an `Error`.
- **Keep the host options in the token file only.** Rejected for `allowedHosts`. A file that a user can write would then switch off the check.

## Consequences

- c8ctl wraps each function with no adapter logic. It maps each `AuthErrorCode` to a `C8ctlError` code and each `AuthEvent` to a `C8ctlEvent`.
- The host stores one string for each login. The host must keep it, because the package does not find a token without it. A host that loses the key calls `login` again.
- `listLogins` gives no tokens, so a host can show the stored logins with no risk of a leak.
- A new error code is a change of the public interface. A host that uses an exhaustive check of `code` must handle it. The package uses a `0.x` version, and consumers pin an exact version.
- A file with a newer `version` blocks an older client until the user updates it. The older client does not change the file, so the newer client still works.
- The package does not run in a browser or in an Electron renderer. It needs a file system and a loopback listener.

## Source

- Issue: [#924](https://github.com/camunda/camunda-security-library/issues/924). Epic: [#912](https://github.com/camunda/camunda-security-library/issues/912).
- Related issues: [#926](https://github.com/camunda/camunda-security-library/issues/926) (discovery), [#927](https://github.com/camunda/camunda-security-library/issues/927) (login), [#929](https://github.com/camunda/camunda-security-library/issues/929) (store), [#954](https://github.com/camunda/camunda-security-library/issues/954) (allowed hosts).
- Token file: [ADR 0002 of the PDP repository](https://github.com/camunda/pdp-initiative-ea-identity--access-at-scale/blob/main/user-based-auth-for-camunda-envs/adr/0002-file-based-token-storage.md).
- Discovery document: [ADR 0003 of the PDP repository](https://github.com/camunda/pdp-initiative-ea-identity--access-at-scale/blob/main/user-based-auth-for-camunda-envs/adr/0003-discovery-document-schema.md) and [section 7 of the findings](https://github.com/camunda/pdp-initiative-ea-identity--access-at-scale/blob/main/user-based-auth-for-camunda-envs/findings-discovery-endpoint.md#7-findings-for-the-typescript-client).
- Embedding contract: [`src/core/context.ts`](https://github.com/camunda/c8ctl/blob/main/src/core/context.ts) and [`src/internal/index.ts`](https://github.com/camunda/c8ctl/blob/main/src/internal/index.ts) of c8ctl.

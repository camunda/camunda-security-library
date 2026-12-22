# ADR-0060: The TypeScript security client has a key-based, plain-data interface

**DRI**: [Bojan Mudric](https://github.com/bmudric)

**Deciders**: [Bojan Mudric](https://github.com/bmudric), [Ben Sheppard](https://github.com/Ben-Sheppard), [Josh Wulf](https://github.com/jwulf), [Sebastian Bathke](https://github.com/megglos)

**Status**: Accepted (3.2.0)

**Purpose**: Defines the public interface of the TypeScript package `@camunda8/security-client` and where the package lives. The behavior rules are in the [contract of the package](../../typescript/security-client/docs/contract.md).

**Audience**: CSL maintainers, c8ctl owners, and engineers of other host apps that embed the package.

## Context

c8ctl and Desktop Modeler log in a user with the authorization code flow and PKCE. The public clients come from the discovery document of each component ([ADR-0056](0056-public-client-discovery-endpoint.md)). A TypeScript package, `@camunda8/security-client`, does the discovery, the login, the token storage, the refresh and the logout. Epic [#912](https://github.com/camunda/camunda-security-library/issues/912) tracks the work. This ADR is the first sub-issue, [#924](https://github.com/camunda/camunda-security-library/issues/924). The other sub-issues write the code and follow this interface.

The package has no knowledge of c8ctl. c8ctl wraps each function in a c8ctl service and exports it through `@camunda8/cli/internal` ([`context.ts`](https://github.com/camunda/c8ctl/blob/main/src/core/context.ts), [`index.ts`](https://github.com/camunda/c8ctl/blob/main/src/internal/index.ts)). The contract of c8ctl has these rules:

- A service is `fn(input, ctx)`. Inputs and results are plain, serializable objects.
- `ctx` holds all host data: cancellation, events, directories and `fetch`.
- A service does not read the environment, the arguments or the working directory. It does not print, prompt or exit.
- A failure is an error with a stable `code`.

Other facts shape the interface:

- The package has an ES module build and a CommonJS build. The tests of c8ctl load the CommonJS build.
- The token file stores a refresh token. The rules for the file are in [ADR 0002](https://github.com/camunda/pdp-initiative-ea-identity--access-at-scale/blob/main/user-based-auth-for-camunda-envs/adr/0002-file-based-token-storage.md) of the PDP repository and in [#929](https://github.com/camunda/camunda-security-library/issues/929).
- One URL can need more than one token. In the Orchestration Cluster, a physical tenant uses the same issuer and client ID as the root, but it needs another audience. Thus the issuer and the client ID are not a good handle for a token.
- A discovery document comes from the component URL that the user types. Thus the document cannot be the source of trust for its own issuer.

Which functions, which data and which errors does the package expose, and where does it live?

## Decision

**D1. Each function is `fn(input, ctx)`.** Inputs and results are plain, serializable objects. The package reads no environment variable, no argument and no working directory. It does not print, prompt or exit. The host gives all host data in `ctx`. Thus c8ctl wraps the functions with no adapter logic.

**D2. The key is the only handle of the host, and the key is opaque to the package.** `login` returns the key. The host stores only the key, for example with its profile. The package has no object that the host keeps. Without a key from the host, the package makes a default key from the issuer, the client ID and all request parameters. The text form of the default key is stable, because a change would orphan the stored logins. c8ctl uses the ID of the profile as the key, and its own key for Hub.

**D3. One self-contained, versioned token file for each key.** The file name is a hash of the key, so two keys never share a file. The file holds all data for later calls: the URLs, the endpoints, the host options, the identity, the tokens and a schema `version`. Thus `getAccessToken` and `logout` read no discovery document. The package trusts the file. The owner, mode and symbolic-link checks of the token store are the defence, as in the SDK. A refresh never raises the `version` of a file. Only `login` writes the newest `version`. The default token directory is a contract between hosts, because c8ctl and Desktop Modeler can share it and pin different package versions.

**D4. The package exports six functions.**

```ts
export function login(input: LoginInput, ctx: AuthContext): Promise<LoginResult>;
export function getAccessToken(input: GetAccessTokenInput, ctx: AuthContext): Promise<AccessTokenResult>;
export function logout(input: { key: string }, ctx: AuthContext): Promise<LogoutResult>;
export function logoutAll(input: Record<string, never>, ctx: AuthContext): Promise<LogoutAllResult>;
export function listLogins(input: Record<string, never>, ctx: AuthContext): Promise<ListLoginsResult>;
export function defaultTokenDir(env: Record<string, string | undefined>, platform: string): string;
```

The input and result types, `AuthContext` and `AuthEvent` are in the contract. `listLogins` returns no tokens. `getAccessToken` has a `forceRefresh` input, so that a host can get a new token after a 401 answer without a browser login.

**D5. Host policy goes in `ctx`, and the host check fails closed.** `ctx.allowedHosts` maps each issuer to the component hosts that the host trusts for it. If `ctx.allowedHosts` has no list for the issuer, `login` and `getAccessToken` fail with `host-not-allowed`. A discovery document can name any issuer and any public client, so it cannot choose this default. The host owns the list. For example, c8ctl ships the list for the SaaS issuer. For another issuer, c8ctl asks the user if the pair of component host and issuer is trusted, stores the answer, and calls again. `allowedHosts` is not in the token file, because it is host policy. The host can make it stricter for logins that already exist. `allowHttp` and `port` go in the input of `login` and the file keeps them. `prompt` applies to one login only.

**D6. The package owns its error codes and checks them with a brand.** Each failure is an `AuthError`, a subclass of `Error`, with a stable `code` and plain `details`. The host maps the codes as it needs. `isAuthError` checks a brand from `Symbol.for`, not `instanceof`, because `instanceof` fails when the ES module build and the CommonJS build are both loaded. The codes are:

```ts
export const AUTH_ERROR_CODES = [
  "discovery-not-found", "discovery-failed", "no-clients", "multiple-clients", "client-not-found",
  "unsupported-version", "idp-request-failed", "port-unavailable", "login-timeout",
  "login-cancelled", "aborted", "token-mismatch", "login-required", "refresh-failed",
  "storage-unsafe", "storage-failed", "lock-timeout", "insecure-url", "host-not-allowed",
] as const;
```

An error never contains a token. The details of each code are in the contract.

**D7. `src/index.ts` is the only public entry point.** It exports only the public functions and types. The other modules are internal, so the sub-issues can change them without a change to the interface.

**D8. The package lives in this repository, in `typescript/security-client`.** The package and the Java side share the discovery contract ([ADR-0056](0056-public-client-discovery-endpoint.md)) and the Keycloak test. Thus one pull request changes both.

## Alternatives Considered

- **An object that the host keeps.** Rejected. It is not plain data, and the host must store more than one value. The key is a string that the host stores with its profile.
- **The issuer and the client ID as the key.** Rejected. A physical tenant and the root share both values and need different tokens. The host knows which one it wants.
- **Error codes of c8ctl.** Rejected. The package must not know its hosts. The host maps the codes.
- **`instanceof AuthError` for the check.** Rejected. It fails with two builds of the package.
- **A plain `{ code, message }` data object instead of a subclass of `Error`.** Rejected. A host needs a stack and a `cause`, and an async function must reject with an `Error`.
- **Keep `allowedHosts` in the token file.** Rejected. It is host policy. In `ctx`, the host can change it for logins that already exist.
- **An open default for an issuer with no list, with a confirm step in the package.** Rejected. The package does not prompt (D1). The host asks the user and adds the answer to its list.
- **A repository of its own, as [ADR-0058](0058-shared-access-management-ui-package.md) chose for the access-management UI package.** Rejected. The discovery contract and the Keycloak test would then change in two repositories.
- **The c8ctl repository.** Rejected. Desktop Modeler also uses the package.

## Consequences

- c8ctl wraps each function with no adapter logic. It maps each `AuthErrorCode` to a `C8ctlError` code and each `AuthEvent` to a `C8ctlEvent`.
- The host stores one string for each login. The package does not find a token without it. A host that loses the key calls `login` again.
- A host must give `allowedHosts` for each issuer that it uses. Without it, no login works.
- A new error code is a change of the public interface. The package uses a `0.x` version, and hosts pin an exact version. The contract defines which changes are breaking.
- A file with a newer `version` blocks an older client until the user updates it. The older client does not change the file, so the newer client still works.
- The package does not run in a browser or in an Electron renderer. It needs a file system and a loopback listener.
- The only login flow is the authorization code flow with PKCE and a loopback redirect. It does not work when the browser runs on another machine (SSH, containers, CI, agents on remote hosts). These hosts keep using client credentials. The device authorization grant (RFC 8628) is out of scope for the first iteration, as [issue 31 of the PDP repository](https://github.com/camunda/pdp-initiative-ea-identity--access-at-scale/issues/31) decided. It is a stretch item that needs an analysis first, tracked in [#993](https://github.com/camunda/camunda-security-library/issues/993). If it comes, it is a new `login` input. The contract counts that as a minor change.
- On Linux and macOS, the checks of owner, mode and symbolic link stop other local users. On Windows, the directory takes the access rules of its parent. They do not stop another process that runs as the same user, for example a coding agent that can read the home directory. The decision accepts this risk. A refresh token is a long-lived credential of the user. Storage in the OS keychain, or with an external helper, is a stretch goal for a later version, as an opt-in, tracked in [#994](https://github.com/camunda/camunda-security-library/issues/994). It would be an optional `ctx` field, which is a minor change.
- This Maven repository gets a second language, a second toolchain, a CI workflow and an npm release.

## Source

- Contract: [`typescript/security-client/docs/contract.md`](../../typescript/security-client/docs/contract.md).
- Issue: [#924](https://github.com/camunda/camunda-security-library/issues/924). Epic: [#912](https://github.com/camunda/camunda-security-library/issues/912).
- Related issues: [#926](https://github.com/camunda/camunda-security-library/issues/926) (discovery), [#927](https://github.com/camunda/camunda-security-library/issues/927) (login), [#929](https://github.com/camunda/camunda-security-library/issues/929) (store), [#954](https://github.com/camunda/camunda-security-library/issues/954) (allowed hosts).
- Token file: [ADR 0002 of the PDP repository](https://github.com/camunda/pdp-initiative-ea-identity--access-at-scale/blob/main/user-based-auth-for-camunda-envs/adr/0002-file-based-token-storage.md).
- Discovery document: [ADR 0003 of the PDP repository](https://github.com/camunda/pdp-initiative-ea-identity--access-at-scale/blob/main/user-based-auth-for-camunda-envs/adr/0003-discovery-document-schema.md) and [section 7 of the findings](https://github.com/camunda/pdp-initiative-ea-identity--access-at-scale/blob/main/user-based-auth-for-camunda-envs/findings-discovery-endpoint.md#7-findings-for-the-typescript-client).
- Embedding contract: [`src/core/context.ts`](https://github.com/camunda/c8ctl/blob/main/src/core/context.ts) and [`src/internal/index.ts`](https://github.com/camunda/c8ctl/blob/main/src/internal/index.ts) of c8ctl.

# @camunda8/security-client

Status: internal. There is no compatibility promise. Pin an exact version.

This package is a TypeScript client for logins to Camunda components that use the Camunda Security
Library. A host program, such as a command-line tool, calls its functions. The package has the
functions below. Later changes add more. The planned
interface is in [ADR-0060](../../docs/adr/0060-typescript-security-client-interface.md).

The package is for Node.js. It does not run in a browser.

## Requirements

- Node.js `^22.20.0 || >=24.5.0`
- The package has no runtime dependencies.
- The package works as an ES module and as CommonJS.

## Rules for the code

- A function reads no environment variable, no argument and no working directory. It does not
  print and does not exit. The host gives all host data in a context object. A test checks this
  for the folder `src`.
- The package uses no code from other folders of the repository. It uses only `schemas/`. A test
  checks this for `src` and for the packed package.

## Stored logins

The package keeps one token file for each key in `ctx.tokenDir`. The path must be absolute, because the package does not read the working directory. A stored login is the stored data
of one key. A key is a text that the host chooses.

```ts
import {
  defaultTokenDir,
  listLogins,
  logout,
  logoutAll,
} from "@camunda8/security-client";

const ctx = { tokenDir: defaultTokenDir(process.env, process.platform) };
const { logins, unreadable } = await listLogins({}, ctx); // no tokens, no endpoints
await logout({ key: "my-profile" }, ctx);
await logoutAll({}, ctx);
```

- `defaultTokenDir(env, platform)` gives a directory for host apps that have none. On Windows it
  is in `%LOCALAPPDATA%`. On macOS it is in `~/Library/Application Support`. On other systems it
  is in `$XDG_DATA_HOME`, or in `~/.local/share`. The folder is `camunda/security-client`.
  The package never calls it. The host gives the result as `ctx.tokenDir`.
- `logout({ key })` revokes the refresh token at the IdP and removes the file. If the revocation
  fails, the call still removes the file. It reports a `revocation-failed` warning in the result
  and as an event. The call does not end the session at the IdP. An unknown key gives
  `not-found`. If the file of the key is corrupt, the call removes it and reports a
  `revocation-failed` warning, because it cannot read the refresh token.
- `logoutAll({})` does this for each file. One failure does not stop the other files. A corrupt
  file stays on disk and appears as `unreadable`. If the host cancels during the call, the logins
  that the call already processed stay logged out and their files stay removed. The login in
  progress keeps its file, also when the host cancels in the `revocation-failed` warning. The call
  then fails with `aborted`.
- `listLogins({})` gives each stored login of each readable file, and the files that it cannot
  read.

The package creates the directory with the mode 0700 and the files with the mode 0600. It refuses
a directory or a file that belongs to another user, that other users can write to, or that is a
symbolic link. The token directory itself must not be a link. A link in the path of the
directory is followed, as in the Camunda TypeScript SDK. The package then checks the canonical
path: each parent directory must belong to root or to the current user, and other users must not
write to it unless it has the sticky bit. A call uses the canonical path for all its operations.
The error is `storage-unsafe`. On Windows it does not check the mode and the owner, but it still
refuses a symbolic link. On Windows, a new token directory takes the access rules (ACL) of its parent directory. So
`tokenDir` must be inside the user profile. The result of `defaultTokenDir()` under
`%LOCALAPPDATA%` is safe. A file that is
corrupt or unreadable means "logged out". Only `logout` of that key and a new login of that key
change it: `logout` removes it, and a login replaces it. A file with a newer
`version` gives `unsupported-version`, and the package never changes it.
A file that the process cannot open or read (for example, the mode 0000) has an unknown version. The
package never changes it: `logout` and a login fail with `storage-failed` (operation `read`, with
the system code), and `logoutAll` reports it as `failed`.

A write goes to a temporary file and a rename. Each key has a lock file, so two processes do not
refresh the same login at the same time. A process that waits for the lock reads the file again
after it gets the lock. It skips the refresh if another process did it. Different keys never wait
for each other. The process that holds a lock refreshes the lock file every few seconds. A lock
file that is older than 20 seconds is stale, and the next process removes it. A wait ends with
`lock-timeout` after 30 seconds. `logout` and `logoutAll` also remove the temporary files that a
crashed write left, and `logout({ key })` removes a token file that is not safe to read.

Threat model. Other local users are in scope: they must not read, plant, replace or redirect a
token file. The same user and root are out of scope. The lock is for correctness and not for
security: it stops the own processes of a user from using one rotating refresh token twice. A
holder that stops for longer than 20 seconds (a stopped process, a debugger, a laptop that
sleeps) can lose its lock. The package checks the lock right before each rename and unlink, which
narrows the gap to a few system calls but does not close it. At worst one refresh token is used
twice and the user logs in again. A file never becomes corrupt, never holds foreign data and
nothing leaks. A network file system gets best effort only.

## Login

`login(input, ctx)` logs in a user in the browser. It uses the authorization code flow with PKCE
(`S256` only) and a loopback redirect. It stores the tokens under the key and returns the key,
the identity and the expiry.

```ts
import { login } from "@camunda8/security-client";

const ctx = {
  tokenDir,
  openUrl: (url) => openBrowser(url), // else the package sends a `login-url` event
  onEvent: (event) => show(event),
  // The issuers that you trust, and the hosts that may advertise each one. Without an entry for
  // the issuer, the login fails with `host-not-allowed`.
  allowedHosts: { "https://idp.example.com": ["oc.example.com"] },
};
// First login: the package reads the discovery document of the component.
const { key, identity } = await login(
  { url: "https://oc.example.com", key: "my-profile" },
  ctx,
);
// Later: log in again with the stored data of the key. No discovery request.
await login({ key: "my-profile", prompt: "login" }, ctx);
```

Use your own trusted issuer in `allowedHosts`. The key is the issuer of the client that the
component advertises. The value is the list of hosts that may advertise it. The example values
are not real.

- The package reads `/.well-known/camunda-auth` and the OpenID configuration of the issuer. It
  sends each key of `authorization_request` (for example `scope` and `clusterid`). It never takes
  `response_type`, `client_id`, `redirect_uri`, `state`, `nonce`, `code_challenge`,
  `code_challenge_method`, `response_mode`, `request`, `request_uri` or `prompt` from the document.
  It sends `prompt=login` only if the input asks for it. A `resource` goes on the code exchange
  too (RFC 8707). A refresh sends no request parameters.
- The listener is on `127.0.0.1`, with the path `/callback`. It tries the ports 28160 to 28164 in
  order. The input `port` sets one fixed port. It must be a whole number from 1 to 65535. If no
  port is free, or the fixed port is not valid, the error is `port-unavailable`. The same error
  covers a failure of the loopback server after the bind, for example when no file descriptor is
  free.
- The listener accepts one callback with the right `state`, and it stops after that. It also
  stops when `ctx.signal` fires, or after five minutes (`login-timeout`). The browser gets its
  answer when the login ends: the success page after the code exchange, the check of the token
  and the save, or the failure page. The success page shows the origin of the component and the
  user name. The failure page shows a short reason. If the IdP returns `access_denied`, the page
  says that the login was cancelled. For any other IdP error, the page also shows the
  `error_description` of the IdP, but only when the `state` of the callback is right. A callback
  with a wrong `state` gets a general failure page with no text from the request. A later request after the login accepted its callback gets a neutral page (410). The pages
  have no script and load no external file. They are escaped, and they come with a
  `Content-Security-Policy` header.
- https is required for the component URL, the issuer and its endpoints. http is allowed for
  `localhost`, `127.0.0.1` and `[::1]`, and for other hosts if the input sets `allowHttp`. The
  stored data of the key keeps `allowHttp` and `port`. Else the error is `insecure-url`.
- The host of the component URL must be on the list of `ctx.allowedHosts` for the issuer, or
  the error is `host-not-allowed`. The check fails closed: with no `allowedHosts`, or with no list
  for the issuer, no host is allowed. The list is a policy of the host and is not stored. See
  [Allowed hosts](#allowed-hosts) for the rules of an entry.
- The access token must be a JWT. The package reads `iss` and `aud` from its payload and does not
  check the signature, because the component does. A token that is not a JWT gives
  `token-mismatch` with the reason `not-a-jwt`. This happens, for example, at Auth0 when the
  request has only `resource`. A wrong `iss` or an `aud` with no accepted audience gives
  `issuer-mismatch` or `audience-mismatch`. A document with no accepted audience sets no audience
  rule.
- The package checks that the IdP supports PKCE with `S256` before it opens the browser. If the
  OpenID configuration has `code_challenge_methods_supported`, the value must be an array with
  `S256`. Else the error is `idp-request-failed`. If the field is missing, the login goes on.
- The package checks the issuer of the callback before it sends the code to the token endpoint
  (RFC 9207, the mix-up attack). If the callback has an `iss` parameter, it must equal the issuer
  of the login. Else the error is `token-mismatch` with the reason `issuer-mismatch`. If the
  callback has no `iss`, the error is `token-mismatch` with the reason `issuer-unverified` if the
  OpenID configuration of the IdP has `authorization_response_iss_parameter_supported: true`
  (RFC 9207, section 2.4). The package stores this fact in the token file, so `login({ key })`
  uses it too. If the IdP does not say so, and the callback has no `iss`, the authorization
  endpoint must be on the origin of the issuer (same scheme, host and port). Else the error is
  `token-mismatch` with the reason `issuer-unverified`. Without this rule, an issuer that you trust
  could name the authorization endpoint of another IdP as its own, and get the code and the PKCE
  verifier. The package does not compare the token endpoint, because some IdPs put it on another
  host. A callback with a correct `iss` needs no origin check. In the error cases the package
  sends no request to the token endpoint.
- Limitation: an IdP that does not send `iss` and has its login page on another host than its
  issuer cannot log in. AWS Cognito is an example: the issuer is
  `https://cognito-idp.<region>.amazonaws.com/<pool>`, and the login page is on
  `https://<domain>.auth.<region>.amazoncognito.com`. There is no option to allow it.
- A login for an existing key replaces the stored login only after the new token passes the check.
  A failed login leaves the stored login as it was.
- The host signal is checked again after the save. If the host cancels while the login saves the
  tokens, the save is not stopped. The new login is already stored and has replaced the previous
  login of the key. The call still fails with `aborted`, and the browser gets the error page. The `details` of
  this error are `{ key, stored: true }`, with the key of the stored login. In all other cases of
  `aborted`, `details` is `{}`.

## Get an access token

`getAccessToken({ key, targetUrl }, ctx)` returns an access token for a request to `targetUrl`.
`targetUrl` is the base URL of the request. The host app gives the URL that it already uses for
the request. The user does not enter it.

```ts
import { getAccessToken } from "@camunda8/security-client";

const ctx = {
  tokenDir,
  allowedHosts: { "https://idp.example.com/realms/csl": ["*.example.com"] },
};
const { accessToken, expiresAt } = await getAccessToken(
  { key: "my-profile", targetUrl: "https://oc.example.com/v2" },
  ctx,
);
```

- The call returns the stored token while more than a margin is left: the smaller of 30 seconds
  and half of the lifetime of the token. Else it refreshes the token at the stored token endpoint,
  under the lock of the key. It reads no discovery document. With `forceRefresh: true`, it
  refreshes also when the stored token is valid. See [Errors](#errors) for the margin, the
  refresh and `forceRefresh`.
- The call checks `targetUrl` before it returns a token. It also checks before it sends a
  refresh request, so a refused call does not use the refresh token. The checks run again on the
  stored login that the call uses after it gets the lock.
  1. `targetUrl` must be an http or https URL. A missing value or an invalid URL gives
     `host-not-allowed` with the host `(invalid URL)`, also when `allowedHosts` has no list for
     the issuer. This is not a request to add a host to the list.
  2. An http URL needs a loopback host (`localhost`, `127.0.0.1` or `[::1]`), unless the login
     stored `allowHttp`. Else the error is `insecure-url` with the role `target`.
  3. The host of `targetUrl` must be on the list of `ctx.allowedHosts` for the issuer of the
     stored login. Else the error is `host-not-allowed`, with the host and the issuer in
     `details`. With no `allowedHosts`, or with no list for the issuer, no host is allowed.
- `allowHttp` does not change the host check. A host that is not on the list gets no token, also
  when the login stored `allowHttp`.
- An error never holds a user name, a password, a query or a fragment of `targetUrl`.
- Other errors: `login-required` (no stored login, no refresh token, or the IdP rejected the
  refresh), `refresh-failed`, `unsupported-version`, `aborted`, `lock-timeout`, `storage-unsafe`
  and `storage-failed`. The host signal is checked before the refresh request and after the new
  tokens are stored.

### Allowed hosts

`ctx.allowedHosts` maps an issuer to a list of entries. The issuer match is exact. The host gives
the list in each call. The token file does not hold it, and the package has no built-in list.
`login` checks the host of the component URL. `getAccessToken` checks the host of `targetUrl`.
The check fails closed: a call with no list for the issuer fails with `host-not-allowed`, before
any request to the IdP.

An entry is a host name, an IP address or a bracketed IPv6 address, with an optional `:port`. A
wildcard is allowed only as a leading `*.`. The package normalizes an entry like the host of a
URL: the letter case, internationalized names (punycode), IPv6 compression and a trailing dot do
not matter. An entry that does not parse, or a list that is not an array, matches nothing.

| Entry                 | Matches                                                        | Does not match                  |
| --------------------- | -------------------------------------------------------------- | ------------------------------- |
| `oc.example.com`      | `oc.example.com`                                               | `a.oc.example.com`              |
| `*.example.com`       | `a.example.com`, `a.b.example.com`                             | `example.com`, `badexample.com` |
| `oc.example.com:8443` | `oc.example.com` on port 8443                                  | `oc.example.com` on port 443    |
| `*.example.com:443`   | `a.example.com` on port 443, also with no port in an https URL | `a.example.com:8443`            |

- `*.` at the start stands for one or more labels. The match is on a label boundary.
- A `*` in any other place matches nothing. A wildcard never matches an IP address.
- A wildcard needs a base host with two or more labels. `*.com`, `*.local` and `*.localhost` do
  not parse, so they match nothing. `*.camunda.local` is valid. An exact entry such as
  `localhost` is valid.
- An entry with no port matches any port. An entry with a port matches that port only. A URL
  with no port has the default port of its protocol: 443 for https and 80 for http. A wildcard
  entry follows the same rule.
- An empty list allows no host.

## Errors

A function of the package fails with an `AuthError`. It is a subclass of `Error`. It has a stable
`code`, a `details` object and, if there is one, a `cause`. The codes are in `AUTH_ERROR_CODES`.
A check of `code` narrows the type of `details`.

```ts
import { isAuthError } from "@camunda8/security-client";

try {
  await someFunction(input, ctx);
} catch (error) {
  if (isAuthError(error) && error.code === "multiple-clients") {
    console.log(error.details.clients);
  }
}
```

The refresh request has only `grant_type`, `refresh_token` and `client_id`. It does not send the
request parameters of the login, because the IdP keeps the grant of the login.

A refresh has these results. The status of the answer decides first. A network error, a 5xx
answer or a 429 answer gives `refresh-failed`. A 4xx answer with an OAuth `error` gives
`login-required` with the reason `refresh-rejected`. A 4xx answer with no OAuth `error` gives
`refresh-failed`. A 2xx answer with a body that is not a valid token response also gives
`refresh-failed`. In these cases, the stored tokens stay unchanged.

Two `refresh-failed` cases are different. In both, the IdP sent a complete and valid token
response, and the package stores the new tokens before it reports the error. The IdP can rotate
the refresh token, so the stored refresh token can be a new one. The first case is a response
that did not end before the time limit, although all of its bytes arrived. The second case is a
response whose access token has already expired. In the second case, the response has no
`expires_in`, and the `exp` claim of the access token is in the past. A call after the error
uses the stored tokens.

If a token response has no `expires_in`, the package uses the `exp` claim of the access token,
or 60 seconds if the token has none.

A refresh runs the same check of the access token as the login: the token must be a JWT, its `iss`
must equal the issuer of the login, and its `aud` must hold an accepted audience. The check comes
before the check of the expiry. A change of the IdP can give a token that the login refuses, and
the refresh must refuse it too. If the check fails, the call gives `token-mismatch` with the same
reason and details as the login. The IdP may have already rotated the refresh token, so the package
stores the new refresh token. It never stores or returns the rejected access token. The stored
access token stays, with an expiry in the past, and the identity stays. Each next call refreshes
again and fails again, until the user logs in again.

A stored access token is valid while more than a margin is left. The margin is the smaller of
30 seconds and half of the lifetime of the token. The lifetime is the expiry minus the time that
the package sent the token request (`obtainedAt` in the token file). A token with a life of 20 seconds is
refreshed when 10 seconds is left. A token file without `obtainedAt`, for example one of an older
version of the package, uses the margin of 30 seconds.

`getAccessToken` has the input `forceRefresh`. If it is `true`, the call refreshes even if the
stored access token is valid. Use it when a server answered `401` to a token that the package
counts as valid. The call takes the lock of the key and reads the file again. If another process
stored a new access token while the call waited, the call returns that token and sends no request.
Without a refresh token, the call gives `login-required` with the reason `no-refresh-token`.

The host signal (`signal`) is checked before the refresh request is sent and after the new tokens
are written. In between, it does not cancel the request: only the time limit of the request
applies. A cancel during a refresh takes effect when the request ends, after at most the time
limit. The package then stores the tokens of a 2xx answer and fails with `aborted`. This keeps the
rotated refresh token. One risk stays: if the time limit fires in the same turn as a complete
answer, the rotated refresh token can be lost. The effect is one extra login, as for a time limit
just before the headers arrive.

Use `isAuthError`, not `instanceof`. `isAuthError` also works when the ES module build and the
CommonJS build of the package are both loaded. Before an error crosses a process boundary, such as
Electron IPC, call `toAuthErrorData(error)`. It gives a plain object with `code`, `message` and
`details`. The package puts no token in an error.

## Build and test

Run the commands in this folder.

```sh
npm ci            # install the dependencies
npm run lint      # check the code with Biome, and the types of src and tests
npm run build     # check the types, then build dist/ with tsup (ES module, CommonJS, types)
npm test          # build, then run the tests (no Docker)
npm run test:integration  # log in against Keycloak in a container (needs Docker)
```

The tests use the test runner of Node.js. One test packs the package with `npm pack`, installs
the tarball in a temporary folder and loads it from CommonJS and from an ES module.

The integration test in `tests/integration/` starts Keycloak 26.4 with the `docker` command and a
mock component. The mock component serves the discovery document and checks the signature, `iss`
and `aud` of the token with the keys of Keycloak. The test does the browser step with HTTP
requests to the login form of Keycloak. It needs Docker and takes about 15 seconds.

## CI

The workflow `.github/workflows/security-client.yml` runs the lint, the unit tests and the
integration test. The unit tests also build the package. The integration test runs on Linux only,
because the runners for macOS and Windows have no Docker. The workflow runs when the package or
`schemas/camunda-auth/` changes. The job `security-client-gate` is the single check for the
ruleset. It passes when the other jobs pass, or when they are skipped because nothing changed.

A pull request runs the tests on Linux (Node 22.20.0, 22 and 24). It also runs them on macOS and
Windows if it changes one of these files, or if it has the label `ci:full-matrix`:

- the token store and its code: `src/store/`, `src/services/`, `src/oidc/`, `src/internal/` and
  `src/loopback/`
- `src/defaults.ts`
- `package.json`, `package-lock.json`, `tsup.config.ts` or a `tsconfig` file
- a file in `tests/`
- the workflow file

A push to `main` runs all three systems if it changes the package, `schemas/camunda-auth/` or the
workflow file. A manual run always runs all three systems.

## Release

The workflow `.github/workflows/security-client-release.yml` publishes the package to npm. It is
separate from the Maven release. It does not change the Maven release.

How a release happens:

1. A pull request that changes this directory merges into `main`. The repository squash-merges, so
   the title of the pull request becomes the commit header.
2. A maintainer starts the workflow by hand (Actions, `security-client-release`, Run workflow, branch
   `main`). Nothing starts it on a push. The workflow takes two inputs (see "Alpha and latest").
   For a real release, set `dry-run` off.
3. The job `test` runs the lint, the build, the unit tests and the integration test (Keycloak in
   Docker) on the commit of `main` that started the run. The job `release` waits for it and
   releases that commit. If `main` moved in the meantime, the job stops and releases nothing: start
   the workflow again.
4. semantic-release reads the commits since the last release tag. It uses only the commits that
   change a file in this directory. A commit that changes only Java code has no effect.
5. The type in the header sets the version change: `feat` raises the minor version, and `fix`,
   `perf` and `revert` raise the patch version. A breaking change (`!` before the colon, as in
   `feat(security-client)!: ...`, or a `BREAKING CHANGE:` footer) also raises the minor version,
   because the version stays 0.x. Other types (`chore`, `docs`, `test`, `ci` and so on) make no
   release. If no commit is due, the run publishes nothing.
6. If a release is due, the job `release` builds the package, pushes the tag and publishes the
   package with provenance. It commits nothing to `main`, so there is no `CHANGELOG.md`. It makes
   no GitHub release and keeps no release notes. To see the notes of the next release, start a
   dry run: it prints them in the log of the run.

The tag has the format `security-client-v<version>`, for example `security-client-v0.1.0`. The
Maven release tags are plain versions (`1.2.3`). The two formats do not conflict. The Maven
workflow reads only tags of the form `<number>.<number>.<number>`.

The package has its own version. It starts at 0.x. semantic-release starts a new package at 1.0.0,
so a seed tag `security-client-v0.0.0` is needed (see "One-time setup"). If the seed tag is
missing, the release stops with an error before it makes a tag or a package.

### Alpha and latest

The input `kind` of the workflow selects the npm dist-tag:

- `alpha` (default) publishes to the dist-tag `alpha`. Install it with
  `npm install @camunda8/security-client@alpha`.
- `latest` publishes to the dist-tag `latest`. This is the default for
  `npm install @camunda8/security-client`.

The versions are plain (0.x.y) in both cases, not prerelease versions (0.x.y-alpha.n). The workflow
passes `kind` to `release.config.mjs` in the variable `SECURITY_CLIENT_CHANNEL`. semantic-release
reads the last version from the tags, whatever the dist-tag. So an alpha release followed by a
`latest` release raises the version as usual.

A run publishes only if a commit is due. To put a version that is already on `alpha` on `latest`
without a new commit, a person with npm admin rights runs this command:

```
npm dist-tag add @camunda8/security-client@<version> latest
```

To start 1.0.0, change the last release rule in `release.config.mjs` and remove the guard
`verifyRelease` in `release/package-commits.mjs`.

### Dry run

Start the workflow by hand (Actions, `security-client-release`, Run workflow). The input `dry-run`
is on by default. A dry run runs the job `test`. Then it runs semantic-release with `--dry-run`,
and prints the next version and the release notes. It needs no npm login, it uses no environment,
and it creates no tag and no npm version. It can start from any branch. The config reads the
branch name from `GITHUB_REF_NAME`, and it keeps the channel of the input `kind`. A real release
runs only from `main`.

### Security

- The workflow has no `NPM_TOKEN`. It logs in to npm with its GitHub OIDC token (npm trusted
  publishing). The job `release` has the permissions `contents: write` (the tag) and
  `id-token: write`. It runs in the GitHub environment `npm-release`. It runs `npm ci` with
  `--ignore-scripts`. npm writes the provenance statement.
- The job `test` has only `contents: read`.
- The workflow does not run for a pull request or in a fork.
- One real release runs at a time. A second run waits. A run that publishes is never cancelled.
  A dry run has its own queue.

### One-time setup (outside the workflow)

A maintainer, a repository admin and the npm admin must do these steps. The workflow cannot do
them.

1. Maintainer: push the seed tag `security-client-v0.0.0`. It is a lightweight tag (no note) on the
   commit before the first commit of the package. Use a user that may create tags.

   ```
   first=$(git log --diff-filter=A --format=%H -- typescript/security-client/package.json | tail -n 1)
   git tag security-client-v0.0.0 "$first^"
   git push origin security-client-v0.0.0
   ```

2. Repository admin: create the GitHub environment `npm-release` (Settings, Environments). Set the
   deployment branches to "Selected branches" with the rule `main`. Reviewers are optional.
3. npm admin of `@camunda8`: publish a placeholder version by hand, because a trusted publisher
   needs a package that exists. Then deprecate it. npm sets the dist-tag `latest` on the first
   publish, so a later `latest` release or the command in "Alpha and latest" sets it.

   ```
   npm publish --access public --tag init
   npm deprecate @camunda8/security-client@0.0.0-init "Placeholder for trusted publishing. Do not use."
   ```

   The placeholder needs the version `0.0.0-init` in its `package.json` (use a temporary folder
   with only that file and a `LICENSE`).
4. npm admin: on npmjs.com, open the package, then Settings, then Trusted Publisher. Choose GitHub
   Actions and enter: organization or user `camunda`, repository `camunda-security-library`,
   workflow filename `security-client-release.yml`, environment `npm-release`.
5. Optional: set "Require two-factor authentication and disallow tokens" for the package.

The workflow file name and the environment name are part of the trusted publisher. A rename needs
a change on npmjs.com.

## License

Apache License 2.0. See [LICENSE](LICENSE). The rest of the repository uses the Camunda License
1.0.

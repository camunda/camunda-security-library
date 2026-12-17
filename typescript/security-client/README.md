# @camunda8/security-client

Status: internal. There is no compatibility promise. Pin an exact version.

This package is a TypeScript client for logins to Camunda components that use the Camunda Security
Library. A host program, such as a command-line tool, calls its functions. The package has no
public functions yet. Later changes add discovery, login, the token store and more. The planned
interface is in
[ADR-0060](../../docs/adr/0060-typescript-security-client-interface.md).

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
npm test          # build, then run the tests
```

The tests use the test runner of Node.js. One test packs the package with `npm pack`, installs
the tarball in a temporary folder and loads it from CommonJS and from an ES module.

## CI

The workflow `.github/workflows/security-client.yml` runs the lint and the unit tests. The unit
tests also build the package. The workflow runs when the package or `schemas/camunda-auth/`
changes. The job `security-client-gate` is the single check for the ruleset. It passes when the
other jobs pass, or when they are skipped because nothing changed.

A pull request runs the tests on Linux (Node 22.20.0, 22 and 24). It also runs them on macOS and
Windows if it changes one of these files, or if it has the label `ci:full-matrix`:

- the token store (`src/store/`) or `src/defaults.ts`
- `package.json`, `package-lock.json`, `tsup.config.ts` or a `tsconfig` file
- a file in `tests/`
- the workflow file

A push to `main` runs all three systems if it changes the package, `schemas/camunda-auth/` or the
workflow file. A manual run always runs all three systems.

## License

Apache License 2.0. See [LICENSE](LICENSE). The rest of the repository uses the Camunda License
1.0.

/**
 * Load test: pack the package, install the tarball in a temporary project, and load it from
 * CommonJS and from an ES module. This catches a broken `exports` map or a missing file.
 */
import assert from "node:assert";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, test } from "node:test";
import { npm } from "./helpers/exec.ts";
import { PACKAGE_DIR } from "./helpers/paths.ts";

describe("packed package", () => {
  let work = "";
  let project = "";

  before(() => {
    work = mkdtempSync(join(tmpdir(), "security-client-load-"));
    project = join(work, "consumer");
    const packDir = join(work, "pack");
    mkdirSync(project);
    mkdirSync(packDir);
    writeFileSync(
      join(project, "package.json"),
      '{"name":"consumer","private":true}',
    );
    const packed = JSON.parse(
      npm(
        ["pack", "--json", "--ignore-scripts", "--pack-destination", packDir],
        PACKAGE_DIR,
      ),
    );
    npm(
      ["install", "--no-audit", "--no-fund", join(packDir, packed[0].filename)],
      project,
    );
  });

  after(() => rmSync(work, { recursive: true, force: true }));

  const run = (args: string[]): string =>
    execFileSync(process.execPath, args, { cwd: project, encoding: "utf8" });

  const lines = (out: string): string[] =>
    out
      .trim()
      .split(/\r?\n/)
      .map((l) => l.replace(/\\/g, "/"));

  test("require() loads the CommonJS build", () => {
    const out = run([
      "-e",
      "const m = require('@camunda8/security-client');" +
        "console.log(typeof m); console.log(require.resolve('@camunda8/security-client'));",
    ]);
    const [type, resolved] = lines(out);
    assert.strictEqual(type, "object");
    assert.ok(
      resolved?.endsWith("/dist/index.cjs"),
      `require() resolved to ${resolved}`,
    );
  });

  test("import() loads the ES module build", () => {
    const out = run([
      "--input-type=module",
      "-e",
      "const m = await import('@camunda8/security-client');" +
        "console.log(typeof m); console.log(import.meta.resolve('@camunda8/security-client'));",
    ]);
    const [type, resolved] = lines(out);
    assert.strictEqual(type, "object");
    assert.ok(
      resolved?.endsWith("/dist/index.js"),
      `import resolved to ${resolved}`,
    );
  });

  test("both builds in one process recognize the errors of each other", () => {
    const script = `
      import { createRequire } from "node:module";
      const cjs = createRequire(import.meta.url)("@camunda8/security-client");
      const esm = await import("@camunda8/security-client");
      const fromCjs = new cjs.AuthError("aborted", "cjs", {});
      const fromEsm = new esm.AuthError("aborted", "esm", {});
      console.log(JSON.stringify([
        cjs.AuthError !== esm.AuthError,
        fromCjs instanceof esm.AuthError,
        fromEsm instanceof cjs.AuthError,
        esm.isAuthError(fromCjs),
        cjs.isAuthError(fromEsm),
        esm.isAuthError(fromEsm),
        cjs.isAuthError(fromCjs),
        esm.isAuthError(new Error("x")),
      ]));
    `;
    const out = run(["--input-type=module", "-e", script]);
    assert.deepStrictEqual(JSON.parse(out), [
      true, // two classes
      false, // instanceof fails across builds
      false,
      true, // the brand works both ways
      true,
      true,
      true,
      false,
    ]);
  });
});

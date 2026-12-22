/**
 * Load test: pack the package, install the tarball in a temporary project, and load it from
 * CommonJS and from an ES module. This catches a broken `exports` map or a missing file. It also
 * checks that the tarball holds each file that `package.json` names, such as the type files.
 */
import assert from "node:assert";
import { execFileSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, test } from "node:test";
import { npm } from "./helpers/exec.ts";
import { PACKAGE_DIR } from "./helpers/paths.ts";

describe("packed package", () => {
  let work = "";
  let project = "";
  let packedFiles: string[] = [];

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
    packedFiles = packed[0].files.map((f: { path: string }) => f.path);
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

  /** Every file path in a `package.json` value, such as the targets in the `exports` map. */
  const filePaths = (value: unknown): string[] => {
    if (typeof value === "string") return value.startsWith("./") ? [value] : [];
    if (value && typeof value === "object")
      return Object.values(value).flatMap(filePaths);
    return [];
  };

  test("the tarball holds each file that package.json names", () => {
    const pkg = JSON.parse(
      readFileSync(join(PACKAGE_DIR, "package.json"), "utf8"),
    );
    const named = [
      ...new Set(filePaths([pkg.exports, pkg.main, pkg.module, pkg.types])),
    ].map((p) => p.replace(/^\.\//, ""));
    for (const file of [
      "dist/index.d.ts",
      "dist/index.d.cts",
      "dist/index.js",
      "dist/index.cjs",
    ]) {
      assert.ok(named.includes(file), `package.json does not name ${file}`);
    }
    for (const file of named) {
      assert.ok(packedFiles.includes(file), `the tarball has no ${file}`);
    }
  });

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

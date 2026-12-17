/**
 * The package uses nothing from the repository except its own folder and `schemas/`, which are
 * both Apache-2.0. The Camunda License 1.0 code of other folders must not enter the package.
 *
 * Two checks cover this. The first reads each import in `src`. The second builds the bundle and
 * reads the list of inputs that the bundler (esbuild, through tsup) used, so code that enters
 * `dist/` by any route shows up. The packed file list alone cannot show this, because `npm pack`
 * only lists paths inside the package.
 */
import assert from "node:assert";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import { after, describe, test } from "node:test";
import { build } from "tsup";
import { npm } from "./helpers/exec.ts";
import {
  listTsFiles,
  PACKAGE_DIR,
  SCHEMAS_DIR,
  SRC_DIR,
} from "./helpers/paths.ts";
import { findModuleSpecifiers } from "./helpers/scan.ts";

function isInside(parent: string, child: string): boolean {
  const rel = relative(parent, child);
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
}

const isAllowedPath = (path: string): boolean =>
  isInside(PACKAGE_DIR, path) || isInside(SCHEMAS_DIR, path);

/** The relative imports of a source text that point outside the allowed folders. */
export function outsideImports(file: string, source: string): string[] {
  return findModuleSpecifiers(file, source)
    .filter((spec) => spec.text.startsWith(".") || isAbsolute(spec.text))
    .filter((spec) => !isAllowedPath(resolve(dirname(file), spec.text)))
    .map((spec) => `${spec.text} (line ${spec.line})`);
}

const tempDirs: string[] = [];
after(() => {
  for (const dir of tempDirs) {
    rmSync(dir, { recursive: true, force: true });
  }
});

/**
 * Build the bundle with the production config of `tsup.config.ts` and return the inputs of each
 * output file. The test changes only the output folder, the metafile and the type files, so it
 * checks the same entries and options as the published build. The entry paths in the config are
 * relative to the package folder, so the build runs there.
 */
async function bundleInputs(): Promise<string[]> {
  const outDir = mkdtempSync(join(tmpdir(), "security-client-bundle-"));
  tempDirs.push(outDir);
  const config = (await import("../tsup.config.ts")).default;
  assert.ok(
    !Array.isArray(config) && typeof config !== "function",
    "tsup.config.ts must export one options object.",
  );
  const previous = process.cwd();
  process.chdir(PACKAGE_DIR);
  try {
    await build({
      ...config,
      config: false,
      silent: true,
      dts: false,
      clean: false,
      metafile: true,
      outDir,
    });
  } finally {
    process.chdir(previous);
  }
  const inputs = new Set<string>();
  for (const name of readdirSync(outDir).filter((n) =>
    /^metafile-.*\.json$/.test(n),
  )) {
    const metafile = JSON.parse(readFileSync(join(outDir, name), "utf8"));
    for (const input of Object.keys(metafile.inputs)) {
      // esbuild writes input paths relative to the working directory (the package folder), with forward slashes.
      inputs.add(resolve(PACKAGE_DIR, input));
    }
  }
  assert.ok(
    inputs.size > 0,
    "The bundle has no inputs. The check would pass with nothing to check.",
  );
  return [...inputs];
}

describe("package content", () => {
  test("no import in src points outside the package and schemas", () => {
    const violations = listTsFiles(SRC_DIR).flatMap((file) =>
      outsideImports(file, readFileSync(file, "utf8")).map(
        (v) => `  - ${file}: ${v}`,
      ),
    );
    assert.deepStrictEqual(violations, [], `Found:\n${violations.join("\n")}`);
  });

  test("the import check finds a path outside the allowed folders", () => {
    const file = resolve(SRC_DIR, "x.ts");
    assert.deepStrictEqual(
      outsideImports(file, 'import "../../../core/Secret.js";').length,
      1,
    );
    assert.deepStrictEqual(
      outsideImports(file, 'await import("../../../../api/x.js");').length,
      1,
    );
    assert.deepStrictEqual(outsideImports(file, 'import "./errors.js";'), []);
    assert.deepStrictEqual(
      outsideImports(
        file,
        'import "../../../schemas/camunda-auth/v1/schema.json";',
      ),
      [],
    );
    assert.deepStrictEqual(outsideImports(file, 'import "node:fs";'), []);
  });

  test("each input of the bundle is inside the package or schemas", async () => {
    const outside = (await bundleInputs()).filter(
      (input) => !isAllowedPath(input),
    );
    assert.deepStrictEqual(
      outside,
      [],
      `The bundle uses files from outside:\n${outside.join("\n")}`,
    );
  });

  test("each file of the packed package is in the allowlist", () => {
    const out = npm(
      ["pack", "--dry-run", "--json", "--ignore-scripts"],
      PACKAGE_DIR,
    );
    const files: string[] = JSON.parse(out)[0].files.map(
      (f: { path: string }) => f.path,
    );
    assert.ok(
      files.includes("LICENSE"),
      "The packed package must contain LICENSE.",
    );
    assert.ok(files.includes("package.json"));
    const unexpected = files.filter((p) => {
      const normal = p.replace(/\\/g, "/");
      const allowed =
        normal === "LICENSE" ||
        normal === "package.json" ||
        /^README(\.md)?$/i.test(normal) ||
        (normal.startsWith("dist/") &&
          !normal.endsWith(".map") &&
          !/metafile/.test(normal));
      return !allowed || normal.split("/").includes("..") || isAbsolute(normal);
    });
    assert.deepStrictEqual(
      unexpected,
      [],
      `Unexpected files in the package:\n${unexpected.join("\n")}`,
    );
  });
});

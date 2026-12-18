import assert from "node:assert";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { listTsFiles } from "./helpers/paths.ts";

test("listTsFiles lists .ts, .mts and .cts files and nothing else", () => {
  const dir = mkdtempSync(join(tmpdir(), "paths-"));
  try {
    mkdirSync(join(dir, "sub"));
    for (const name of [
      "a.ts",
      "b.mts",
      "c.cts",
      "d.js",
      "e.json",
      "sub/f.mts",
    ]) {
      writeFileSync(join(dir, name), "");
    }
    // Windows paths use "\\". Compare with "/" so the test is the same on every system.
    const found = listTsFiles(dir).map((file) =>
      file.slice(dir.length + 1).replaceAll("\\", "/"),
    );
    assert.deepStrictEqual(found, ["a.ts", "b.mts", "c.cts", "sub/f.mts"]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

import { readdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const PACKAGE_DIR = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "..",
);
export const SRC_DIR = join(PACKAGE_DIR, "src");
/** The only folder outside the package that the package may use. */
export const SCHEMAS_DIR = resolve(PACKAGE_DIR, "..", "..", "schemas");

/** TypeScript source files: .ts, .mts and .cts. */
const TS_FILE = /\.[mc]?ts$/;

export function listTsFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true, recursive: true })
    .filter((entry) => entry.isFile() && TS_FILE.test(entry.name))
    .map((entry) => join(entry.parentPath, entry.name))
    .sort();
}

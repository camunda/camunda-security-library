/**
 * Architectural guard: the package reads nothing but its context.
 *
 * A host such as c8ctl or Desktop Modeler runs the package in its own long-lived process. A
 * function of the package gets all host data from its context. It must not read the environment,
 * the arguments or the working directory. It must not exit or print. See ADR 0060, decision D1.
 */
import assert from "node:assert";
import { readFileSync } from "node:fs";
import { describe, test } from "node:test";
import { listTsFiles, SRC_DIR } from "./helpers/paths.ts";
import { findForbiddenReads } from "./helpers/scan.ts";

describe("boundary: src reads nothing but its context", () => {
  test("no file in src reads the process or uses the console", () => {
    const violations: string[] = [];
    for (const file of listTsFiles(SRC_DIR)) {
      for (const read of findForbiddenReads(file, readFileSync(file, "utf8"))) {
        violations.push(
          `  - ${file.slice(SRC_DIR.length + 1)}:${read.line} ${read.text}`,
        );
      }
    }
    assert.deepStrictEqual(
      violations,
      [],
      `A function must take host data from its context. Found:\n${violations.join("\n")}`,
    );
  });

  const found = (source: string): string[] =>
    findForbiddenReads("x.ts", source).map((f) => f.text);

  const cases: [string, string, string][] = [
    ["process.env", "const a = process.env.HOME;", "process.env"],
    ["process.argv", "const b = process.argv;", "process.argv"],
    ["process.cwd", "const c = process.cwd();", "process.cwd"],
    ["process.exit", "process.exit(1);", "process.exit"],
    ["console.log", "console.log('x');", "console.log"],
    ["console.table (any member)", "console.table([]);", "console.table"],
    ["console element access", "console['dir'](1);", "console['dir']"],
    ["process element access", "const e = process['env'];", "process['env']"],
    [
      "globalThis.process",
      "const e = globalThis.process.env;",
      "globalThis.process.env",
    ],
    [
      "globalThis.console",
      "globalThis.console.log(1);",
      "globalThis.console.log",
    ],
    ["process destructuring", "const { env } = process;", "env } = process"],
    [
      "globalThis.process destructuring",
      "const { argv } = globalThis.process;",
      "argv } = globalThis.process",
    ],
    [
      "import of node:process",
      "import process from 'node:process';",
      "import process from 'node:process';",
    ],
    [
      "import of process",
      "import { env } from 'process';",
      "import { env } from 'process';",
    ],
    [
      "require of node:process",
      "const p = require('node:process');",
      "require('node:process')",
    ],
    [
      "dynamic import of process",
      "const p = await import('process');",
      "import('process')",
    ],
    [
      "console destructuring",
      "const { log } = console; log('x');",
      "log } = console",
    ],
    [
      "globalThis.console destructuring",
      "const { warn } = globalThis.console;",
      "warn } = globalThis.console",
    ],
    [
      "import of node:console",
      "import { log } from 'node:console';",
      "import { log } from 'node:console';",
    ],
    [
      "import of console",
      "import { log } from 'console';",
      "import { log } from 'console';",
    ],
    [
      "require of node:console",
      "const c = require('node:console');",
      "require('node:console')",
    ],
    [
      "dynamic import of node:console",
      "const c = await import('node:console');",
      "import('node:console')",
    ],
  ];

  for (const [name, source, expected] of cases) {
    test(`the scanner finds ${name}`, () => {
      const hits = found(source);
      assert.ok(
        hits.some((hit) => hit.includes(expected)),
        `Expected a hit with "${expected}", got ${JSON.stringify(hits)}`,
      );
    });
  }

  test("the scanner ignores comments, strings and other objects", () => {
    const source = [
      "// process.env",
      "const s = 'console.log';",
      "/* process.exit(1) */",
      "const t = `process.env`;",
      "const { a } = other;",
      "other.env.x = 1;",
      "const v = process.version;",
    ].join("\n");
    assert.deepStrictEqual(found(source), []);
  });
});

/**
 * The release plugin `release/package-commits.mjs` decides which commits count for an npm release
 * of this package. The tests run it against a real temporary git repository with the release
 * rules of `release.config.mjs`, so a change to the commit filter, the rules or the version guard
 * fails the build before it can break a release.
 */
import assert from "node:assert";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, test } from "node:test";
import {
  analyzeCommits,
  generateNotes,
  verifyRelease,
} from "../release/package-commits.mjs";
import releaseConfig from "../release.config.mjs";

type Plugin = [string, Record<string, unknown>];
const pluginConfig = (releaseConfig.plugins as Plugin[]).find(
  ([name]) => name === "./release/package-commits.mjs",
)?.[1] as Record<string, unknown>;

const PACKAGE = "typescript/security-client";
const JAVA = "core";

let repo: string;
let packageDir: string;
let counter = 0;

function git(...args: string[]): string {
  return execFileSync(
    "git",
    ["-c", "user.name=Test", "-c", "user.email=test@example.com", ...args],
    {
      cwd: repo,
      encoding: "utf8",
      env: { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null" },
    },
  ).trim();
}

/** Commit a change to one file below `dir`. Returns the commit as semantic-release passes it. */
function commit(dir: string, message: string) {
  counter += 1;
  writeFileSync(join(repo, dir, `file-${counter}.txt`), String(counter));
  git("add", "-A");
  git("commit", "-m", message);
  return { hash: git("rev-parse", "HEAD"), message };
}

/** Merge a branch with a merge commit. Returns the merge commit. */
function mergeBranch(dir: string, branchMessage: string, mergeMessage: string) {
  const base = git("rev-parse", "--abbrev-ref", "HEAD");
  git("checkout", "-b", `topic-${++counter}`);
  commit(dir, branchMessage);
  git("checkout", base);
  git("merge", "--no-ff", "-m", mergeMessage, "-");
  return { hash: git("rev-parse", "HEAD"), message: mergeMessage };
}

const logger = { log: () => {}, error: () => {} };

function analyze(...commits: { hash: string; message: string }[]) {
  return analyzeCommits(pluginConfig, { cwd: packageDir, commits, logger });
}

before(() => {
  repo = mkdtempSync(join(tmpdir(), "security-client-release-"));
  packageDir = join(repo, PACKAGE);
  mkdirSync(packageDir, { recursive: true });
  mkdirSync(join(repo, JAVA));
  git("init", "-q", "-b", "main");
  commit(PACKAGE, "chore: start");
});

after(() => {
  rmSync(repo, { recursive: true, force: true });
});

describe("analyzeCommits: which commits release", () => {
  test("a feat that changes the package is a minor release", async () => {
    assert.strictEqual(
      await analyze(commit(PACKAGE, "feat(security-client): add x")),
      "minor",
    );
  });

  test("a fix, a perf and a revert that change the package are patch releases", async () => {
    for (const type of ["fix", "perf", "revert"]) {
      assert.strictEqual(
        await analyze(commit(PACKAGE, `${type}(security-client): y`)),
        "patch",
        type,
      );
    }
  });

  test("the types chore, docs, test and ci make no release", async () => {
    for (const type of ["chore", "docs", "test", "ci"]) {
      assert.strictEqual(
        await analyze(commit(PACKAGE, `${type}(security-client): y`)),
        null,
        type,
      );
    }
  });

  test("a feat that changes only Java code makes no release", async () => {
    assert.strictEqual(
      await analyze(commit(JAVA, "feat(core): add a Java port")),
      null,
    );
  });

  test("a Java-only breaking change makes no release", async () => {
    assert.strictEqual(
      await analyze(commit(JAVA, "feat(core)!: remove a port")),
      null,
    );
  });

  test("the commits of the package count when Java-only commits are mixed in", async () => {
    const java = commit(JAVA, "feat(core): java");
    const pkg = commit(PACKAGE, "fix(security-client): z");
    assert.strictEqual(await analyze(java, pkg), "patch");
  });

  test("a commit that changes both the package and Java code counts", async () => {
    counter += 1;
    writeFileSync(join(repo, JAVA, `both-${counter}.txt`), "x");
    const both = commit(PACKAGE, "fix(security-client): both");
    assert.strictEqual(await analyze(both), "patch");
  });
});

describe("analyzeCommits: breaking changes keep the version at 0.x", () => {
  test("a header with ! is a minor release, whatever the type", async () => {
    assert.strictEqual(
      await analyze(commit(PACKAGE, "fix(security-client)!: change y")),
      "minor",
    );
    assert.strictEqual(
      await analyze(commit(PACKAGE, "chore(security-client)!: drop node 20")),
      "minor",
    );
  });

  test("a BREAKING CHANGE footer is a minor release", async () => {
    const message =
      "fix(security-client): y\n\nBREAKING CHANGE: the option is gone";
    assert.strictEqual(await analyze(commit(PACKAGE, message)), "minor");
  });

  test("the plugin never returns major", async () => {
    const results = await Promise.all([
      analyze(commit(PACKAGE, "feat(security-client)!: a")),
      analyze(commit(PACKAGE, "feat: b\n\nBREAKING CHANGE: b")),
    ]);
    assert.deepStrictEqual(results, ["minor", "minor"]);
  });
});

describe("analyzeCommits: merge commits", () => {
  test("a merge commit of a package change counts", async () => {
    const merge = mergeBranch(
      PACKAGE,
      "wip: work",
      "fix(security-client): merged fix",
    );
    assert.strictEqual(await analyze(merge), "patch");
  });

  test("a merge commit of Java-only changes does not count", async () => {
    const merge = mergeBranch(JAVA, "wip: java", "feat(core): merged java");
    assert.strictEqual(await analyze(merge), null);
  });
});

describe("generateNotes", () => {
  const nextRelease = { version: "0.2.0", gitTag: "security-client-v0.2.0" };
  const context = (commits: { hash: string; message: string }[]) => ({
    cwd: packageDir,
    commits,
    logger,
    options: { repositoryUrl: "https://github.com/camunda/x" },
    lastRelease: {},
    nextRelease,
  });

  test("the notes list the package commit and leave out the Java-only commit", async () => {
    const pkg = commit(PACKAGE, "feat(security-client): the package subject");
    const java = commit(JAVA, "feat(core): the java subject");
    const text: string = await generateNotes(
      pluginConfig,
      context([pkg, java]),
    );
    assert.match(text, /the package subject/);
    assert.doesNotMatch(text, /the java subject/);
  });
});

describe("verifyRelease: the seed tag guard", () => {
  const verify = (version: string) =>
    verifyRelease({}, { nextRelease: { version } });

  test("accepts a 0.x version", () => {
    assert.doesNotThrow(() => verify("0.1.0"));
    assert.doesNotThrow(() => verify("0.12.3"));
  });

  test("refuses version 1.0.0, the sign of a missing seed tag", () => {
    assert.throws(() => verify("1.0.0"), /seed tag security-client-v0\.0\.0/);
  });

  test("refuses any version with major 1 or more", () => {
    assert.throws(() => verify("1.4.2"));
    assert.throws(() => verify("2.0.0"));
  });
});

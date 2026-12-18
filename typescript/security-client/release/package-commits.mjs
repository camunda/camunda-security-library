// A semantic-release plugin for the package in this directory. It runs the standard commit
// analyzer and the standard release notes generator, but only on the commits that change a file
// of this directory. The repository is a monorepo: a commit that changes only Java code must
// not cause an npm release, and its subject must not appear in the release notes.
//
// Why not semantic-release-monorepo: it also sets the tag format from the package name, it wraps
// every plugin, and its releases are rare. This file does one thing, in plain code.

import { execFileSync } from "node:child_process";
import { analyzeCommits as analyze } from "@semantic-release/commit-analyzer";
import { generateNotes as notes } from "@semantic-release/release-notes-generator";

/**
 * Tells if a commit changes a file below the current directory.
 * The option -m makes git list the files of a merge commit against its first parent too.
 * @param {{ hash: string }} commit
 * @param {string} cwd
 */
function touchesDirectory(commit, cwd) {
  const files = execFileSync(
    "git",
    [
      "diff-tree",
      "--no-commit-id",
      "--name-only",
      "-r",
      "-m",
      "--first-parent",
      commit.hash,
      "--",
      ".",
    ],
    { cwd, encoding: "utf8" },
  );
  return files.trim().length > 0;
}

function onlyThisDirectory(context) {
  const cwd = context.cwd ?? process.cwd();
  const commits = context.commits.filter((commit) =>
    touchesDirectory(commit, cwd),
  );
  context.logger.log(
    "%d of %d commits change files in this directory.",
    commits.length,
    context.commits.length,
  );
  return { ...context, commits };
}

/**
 * A guard: the version of this package stays 0.x. A new package starts at 1.0.0 in semantic-release,
 * so a version with major 1 or more means that the seed tag security-client-v0.0.0 is missing
 * (see "One-time setup" in README.md). The guard stops the release before the tag and the publish.
 * Remove it when the release of 1.0.0 is intended.
 */
export function verifyRelease(_pluginConfig, { nextRelease }) {
  const major = Number(nextRelease.version.split(".")[0]);
  if (major >= 1) {
    throw new Error(
      `The next version is ${nextRelease.version}, but this package stays 0.x. The seed tag security-client-v0.0.0 is probably missing. Create it as the README of the package says. Remove the guard verifyRelease in release/package-commits.mjs if 1.0.0 is intended.`,
    );
  }
}

export function analyzeCommits(pluginConfig, context) {
  return analyze(pluginConfig, onlyThisDirectory(context));
}

export function generateNotes(pluginConfig, context) {
  return notes(pluginConfig, onlyThisDirectory(context));
}

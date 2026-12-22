// semantic-release configuration for @camunda8/security-client. See the section "Release" in
// README.md. Nothing is committed to the branch and no GitHub release is made: semantic-release
// only pushes the tag security-client-v<version> and publishes the package to npm.

// The workflow sets SECURITY_CLIENT_CHANNEL from the input "kind" of the run. The branch is main.
// A dry run can start from any branch, so there the branch is GITHUB_REF_NAME (Actions sets it),
// or main if it is not set. The channel rule below is the same for every branch name. Do not
// replace the branches with the option --branches of semantic-release: it drops the channel.
// "alpha" publishes to the npm dist-tag "alpha". "latest" publishes to the dist-tag "latest" (the
// default channel of semantic-release, so no channel is set). The versions are plain 0.x.y in
// both cases: semantic-release takes the last version from the tags of the branch, whatever the
// channel. A dry run (the workflow sets SECURITY_CLIENT_DRY_RUN) uses only the analysis plugin, so
// it needs no npm login.
const dryRun = process.env.SECURITY_CLIENT_DRY_RUN === "true";
const kind = process.env.SECURITY_CLIENT_CHANNEL ?? "alpha";
if (kind !== "alpha" && kind !== "latest") {
  throw new Error(
    `SECURITY_CLIENT_CHANNEL must be "alpha" or "latest", not "${kind}".`,
  );
}
const name = (dryRun && process.env.GITHUB_REF_NAME) || "main";
const branch = kind === "alpha" ? { name, channel: "alpha" } : name;

// A breaking change has "!" in the header, for example "feat(security-client)!: ...". The
// header of a squash-merged commit is the title of the pull request.
const parserOpts = {
  breakingHeaderPattern: /^(\w*)(?:\((.*)\))?!: (.*)$/,
};

export default {
  // biome-ignore lint/suspicious/noTemplateCurlyInString: semantic-release fills in ${version}.
  tagFormat: "security-client-v${version}",
  branches: [branch],
  plugins: [
    [
      "./release/package-commits.mjs",
      {
        parserOpts,
        // The version stays 0.x: a breaking change raises the minor version. To start 1.0.0,
        // change "minor" to "major" in the last rule and
        // remove the guard verifyRelease in release/package-commits.mjs.
        releaseRules: [
          { type: "feat", release: "minor" },
          { type: "fix", release: "patch" },
          { type: "perf", release: "patch" },
          { type: "revert", release: "patch" },
          { breaking: true, release: "minor" },
        ],
      },
    ],
    ...(dryRun ? [] : [["@semantic-release/npm", { npmPublish: true }]]),
  ],
};

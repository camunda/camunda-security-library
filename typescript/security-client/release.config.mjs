// semantic-release configuration for @camunda8/security-client. See the section "Release" in
// README.md. Nothing is committed to the branch: semantic-release only pushes the tag, and it
// creates the GitHub release with the release notes.

// Every release goes to the dist-tag "alpha". A person with npm admin rights moves "latest" by
// hand. The branch is main. A dry run (the workflow sets SECURITY_CLIENT_DRY_RUN) uses only the
// analysis plugin, so it needs no npm login and no GitHub token that can write.
const dryRun = process.env.SECURITY_CLIENT_DRY_RUN === "true";

// A breaking change has "!" in the header, for example "feat(security-client)!: ...". The
// header of a squash-merged commit is the title of the pull request.
const parserOpts = {
  breakingHeaderPattern: /^(\w*)(?:\((.*)\))?!: (.*)$/,
};

export default {
  // biome-ignore lint/suspicious/noTemplateCurlyInString: semantic-release fills in ${version}.
  tagFormat: "security-client-v${version}",
  branches: [{ name: "main", channel: "alpha" }],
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
    ...(dryRun
      ? []
      : [
          ["@semantic-release/npm", { npmPublish: true }],
          // No comments on issues and pull requests, no labels: the workflow needs no write
          // access to them.
          [
            "@semantic-release/github",
            {
              successComment: false,
              failComment: false,
              releasedLabels: false,
            },
          ],
        ]),
  ],
};

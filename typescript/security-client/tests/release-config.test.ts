/**
 * `release.config.mjs` maps the run kind to an npm dist-tag. These tests load the file with a
 * query string, so that each test gets a fresh copy that reads its own environment.
 */
import assert from "node:assert";
import { afterEach, describe, test } from "node:test";

const VARIABLES = [
  "SECURITY_CLIENT_CHANNEL",
  "SECURITY_CLIENT_DRY_RUN",
  "GITHUB_REF_NAME",
];
const saved = new Map(VARIABLES.map((name) => [name, process.env[name]]));
let counter = 0;

type Config = { branches: unknown[]; plugins: unknown[] };

async function loadConfig(env: Record<string, string>): Promise<Config> {
  for (const name of VARIABLES) {
    delete process.env[name];
  }
  Object.assign(process.env, env);
  counter += 1;
  const module = await import(`../release.config.mjs?run=${counter}`);
  return module.default as Config;
}

const pluginNames = (config: Config): string[] =>
  config.plugins.map((plugin) => (Array.isArray(plugin) ? plugin[0] : plugin));

describe("release.config.mjs", () => {
  afterEach(() => {
    for (const [name, value] of saved) {
      if (value === undefined) {
        delete process.env[name];
      } else {
        process.env[name] = value;
      }
    }
  });

  test("the kind alpha publishes main to the dist-tag alpha", async () => {
    const config = await loadConfig({ SECURITY_CLIENT_CHANNEL: "alpha" });
    assert.deepStrictEqual(config.branches, [
      { name: "main", channel: "alpha" },
    ]);
  });

  test("no kind means alpha", async () => {
    const config = await loadConfig({});
    assert.deepStrictEqual(config.branches, [
      { name: "main", channel: "alpha" },
    ]);
  });

  test("the kind latest publishes main to the default dist-tag", async () => {
    const config = await loadConfig({ SECURITY_CLIENT_CHANNEL: "latest" });
    assert.deepStrictEqual(config.branches, ["main"]);
  });

  test("a kind that is not alpha or latest fails", async () => {
    await assert.rejects(
      loadConfig({ SECURITY_CLIENT_CHANNEL: "beta" }),
      /must be "alpha" or "latest", not "beta"/,
    );
  });

  test("a real run has the npm plugin", async () => {
    const config = await loadConfig({ SECURITY_CLIENT_CHANNEL: "latest" });
    assert.ok(pluginNames(config).includes("@semantic-release/npm"));
  });

  test("a dry run has no npm plugin", async () => {
    const config = await loadConfig({
      SECURITY_CLIENT_CHANNEL: "latest",
      SECURITY_CLIENT_DRY_RUN: "true",
    });
    assert.ok(!pluginNames(config).includes("@semantic-release/npm"));
    assert.ok(pluginNames(config).includes("./release/package-commits.mjs"));
  });

  test("a dry run of the kind alpha uses the branch of the run and keeps the dist-tag alpha", async () => {
    const config = await loadConfig({
      SECURITY_CLIENT_CHANNEL: "alpha",
      SECURITY_CLIENT_DRY_RUN: "true",
      GITHUB_REF_NAME: "feat/x",
    });
    assert.deepStrictEqual(config.branches, [
      { name: "feat/x", channel: "alpha" },
    ]);
  });

  test("a dry run of the kind latest uses the branch of the run", async () => {
    const config = await loadConfig({
      SECURITY_CLIENT_CHANNEL: "latest",
      SECURITY_CLIENT_DRY_RUN: "true",
      GITHUB_REF_NAME: "feat/x",
    });
    assert.deepStrictEqual(config.branches, ["feat/x"]);
  });

  test("a real run uses main, whatever the branch of the run is", async () => {
    const alpha = await loadConfig({
      SECURITY_CLIENT_CHANNEL: "alpha",
      GITHUB_REF_NAME: "feat/x",
    });
    assert.deepStrictEqual(alpha.branches, [
      { name: "main", channel: "alpha" },
    ]);
    const latest = await loadConfig({
      SECURITY_CLIENT_CHANNEL: "latest",
      GITHUB_REF_NAME: "feat/x",
    });
    assert.deepStrictEqual(latest.branches, ["main"]);
  });

  test("a dry run with no branch name uses main", async () => {
    const config = await loadConfig({
      SECURITY_CLIENT_CHANNEL: "alpha",
      SECURITY_CLIENT_DRY_RUN: "true",
    });
    assert.deepStrictEqual(config.branches, [
      { name: "main", channel: "alpha" },
    ]);
    const empty = await loadConfig({
      SECURITY_CLIENT_CHANNEL: "latest",
      SECURITY_CLIENT_DRY_RUN: "true",
      GITHUB_REF_NAME: "",
    });
    assert.deepStrictEqual(empty.branches, ["main"]);
  });
});

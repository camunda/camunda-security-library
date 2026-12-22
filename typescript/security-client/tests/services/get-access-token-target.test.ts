import assert from "node:assert";
import { describe, test } from "node:test";
import {
  type AnyAuthError,
  type AuthContext,
  getAccessToken,
  isAuthError,
} from "../../src/index.ts";
import {
  ownerOf,
  saveLogin,
  withLoginLock,
  writeLogin,
} from "../../src/store/index.ts";
import { fakeFetch, jsonResponse } from "../helpers/fake-fetch.ts";
import { makeJwt } from "../helpers/fake-idp.ts";
import { freshTokenDir, loginFile, NOW } from "../helpers/store.ts";

const KEY = "profile-1";
const ISSUER = "https://idp.example.com";
const OTHER_ISSUER = "https://other-idp.example.com";
const TARGET = "https://oc.example.com/v2";
/** The default list of `setup`: it allows the hosts that the tests use as a target. */
const ALLOWED_TEST_HOSTS = [
  "oc.example.com",
  "*.example.com",
  "*.example.net",
  "localhost",
  "127.0.0.1",
  "[::1]",
];
const expiredTokens = {
  accessToken: "access-old",
  expiresAt: NOW - 1000,
  refreshToken: "refresh-old",
};
const REFRESHED_TOKEN = makeJwt({ iss: ISSUER, aud: ["aud"] });
const refreshed = () =>
  jsonResponse({
    access_token: REFRESHED_TOKEN,
    token_type: "Bearer",
    expires_in: 300,
  });

async function setup(overrides = {}) {
  const tokenDir = freshTokenDir();
  await saveLogin({ tokenDir }, loginFile(KEY, overrides));
  const fake = fakeFetch(refreshed);
  const ctx: AuthContext = {
    tokenDir,
    fetch: fake.fetch,
    now: () => NOW,
    allowedHosts: { [ISSUER]: ALLOWED_TEST_HOSTS },
  };
  return { tokenDir, fake, ctx };
}

async function failure(promise: Promise<unknown>): Promise<AnyAuthError> {
  try {
    await promise;
  } catch (error) {
    assert.ok(isAuthError(error), `not an AuthError: ${String(error)}`);
    return error;
  }
  throw new assert.AssertionError({ message: "The call did not fail." });
}

describe("getAccessToken: the host of targetUrl", () => {
  test("a host on the list of the issuer gets the stored token", async () => {
    const { ctx } = await setup();
    const token = await getAccessToken(
      { key: KEY, targetUrl: TARGET },
      {
        ...ctx,
        allowedHosts: { [ISSUER]: ["*.example.com", "oc.example.com"] },
      },
    );
    assert.strictEqual(token.accessToken, "access-old");
  });

  test("a host that is not on the list gets no token and the error names the host and the issuer", async () => {
    const { ctx } = await setup();
    const error = await failure(
      getAccessToken(
        { key: KEY, targetUrl: "https://evil.example.net:8443/x" },
        { ...ctx, allowedHosts: { [ISSUER]: ["*.example.com"] } },
      ),
    );
    assert.strictEqual(error.code, "host-not-allowed");
    assert.deepStrictEqual(error.details, {
      host: "evil.example.net:8443",
      issuer: ISSUER,
    });
  });

  test("a host that is not on the list gets no refresh request and the refresh token stays", async () => {
    const { ctx, fake } = await setup({ tokens: expiredTokens });
    const error = await failure(
      getAccessToken(
        { key: KEY, targetUrl: "https://evil.example.net" },
        { ...ctx, allowedHosts: { [ISSUER]: ["oc.example.com"] } },
      ),
    );
    assert.strictEqual(error.code, "host-not-allowed");
    assert.strictEqual(fake.calls.length, 0);
    // The same call for an allowed host still refreshes with the stored refresh token.
    const token = await getAccessToken(
      { key: KEY, targetUrl: TARGET },
      { ...ctx, allowedHosts: { [ISSUER]: ["oc.example.com"] } },
    );
    assert.strictEqual(token.accessToken, REFRESHED_TOKEN);
    assert.strictEqual(fake.calls.length, 1);
  });

  test("an allowed host gets the token after a refresh", async () => {
    const { ctx, fake } = await setup({ tokens: expiredTokens });
    const token = await getAccessToken(
      { key: KEY, targetUrl: TARGET },
      { ...ctx, allowedHosts: { [ISSUER]: ["oc.example.com"] } },
    );
    assert.strictEqual(token.accessToken, REFRESHED_TOKEN);
    assert.strictEqual(fake.calls.length, 1);
  });

  test("a context with no allowedHosts allows no host and sends no request", async () => {
    const { ctx, fake } = await setup({ tokens: expiredTokens });
    const { allowedHosts: _list, ...open } = ctx;
    const error = await failure(
      getAccessToken({ key: KEY, targetUrl: TARGET }, open),
    );
    assert.strictEqual(error.code, "host-not-allowed");
    assert.deepStrictEqual(error.details, {
      host: "oc.example.com",
      issuer: ISSUER,
    });
    assert.strictEqual(fake.calls.length, 0);
  });

  test("allowedHosts with no entry for the issuer allows no host and sends no request", async () => {
    const { ctx, fake } = await setup({ tokens: expiredTokens });
    const error = await failure(
      getAccessToken(
        { key: KEY, targetUrl: TARGET },
        { ...ctx, allowedHosts: { [OTHER_ISSUER]: ["oc.example.com"] } },
      ),
    );
    assert.strictEqual(error.code, "host-not-allowed");
    assert.strictEqual(fake.calls.length, 0);
  });

  test("an issuer with an empty list allows no host", async () => {
    const { ctx } = await setup();
    const error = await failure(
      getAccessToken(
        { key: KEY, targetUrl: TARGET },
        { ...ctx, allowedHosts: { [ISSUER]: [] } },
      ),
    );
    assert.strictEqual(error.code, "host-not-allowed");
  });

  test("a key with no stored login gives login-required", async () => {
    const { ctx } = await setup();
    const error = await failure(
      getAccessToken({ key: "nope", targetUrl: TARGET }, ctx),
    );
    assert.strictEqual(error.code, "login-required");
  });

  test("the error shows no user name, password, query or fragment of targetUrl", async () => {
    const { ctx } = await setup();
    const error = await failure(
      getAccessToken(
        {
          key: KEY,
          targetUrl:
            "https://user:pw-secret@evil.example.net/p?token=abc-secret#frag-secret",
        },
        { ...ctx, allowedHosts: { [ISSUER]: ["oc.example.com"] } },
      ),
    );
    assert.strictEqual(error.code, "host-not-allowed");
    assert.doesNotMatch(
      `${error.message} ${JSON.stringify(error.details)} ${String(error.cause)}`,
      /secret|user/,
    );
  });

  test("a targetUrl that is not an http or https URL gives host-not-allowed, even with no list", async () => {
    const { ctx } = await setup();
    for (const targetUrl of [
      "",
      "not a url",
      "ftp://oc.example.com",
      "file:///etc/passwd",
      "https://u:pw-secret@",
    ]) {
      const error = await failure(getAccessToken({ key: KEY, targetUrl }, ctx));
      assert.strictEqual(error.code, "host-not-allowed", targetUrl);
      assert.deepStrictEqual(error.details, {
        host: "(invalid URL)",
        issuer: ISSUER,
      });
      assert.doesNotMatch(error.message, /secret/);
    }
  });
});

describe("getAccessToken: a missing or wrong targetUrl", () => {
  test("a targetUrl that is not a string is refused, with a list or with no list", async () => {
    const { ctx } = await setup();
    const contexts = [
      ctx,
      { ...ctx, allowedHosts: { [ISSUER]: ["oc.example.com"] } },
    ];
    for (const c of contexts) {
      for (const targetUrl of [undefined, null, 42, {}]) {
        const error = await failure(
          getAccessToken({ key: KEY, targetUrl } as never, c),
        );
        assert.strictEqual(error.code, "host-not-allowed");
        assert.deepStrictEqual(error.details, {
          host: "(invalid URL)",
          issuer: ISSUER,
        });
      }
    }
  });

  test("a list that is not an array allows no host", async () => {
    const { ctx } = await setup();
    for (const list of ["oc.example.com", null, 5, {}]) {
      const error = await failure(
        getAccessToken(
          { key: KEY, targetUrl: TARGET },
          { ...ctx, allowedHosts: { [ISSUER]: list } as never },
        ),
      );
      assert.strictEqual(error.code, "host-not-allowed");
    }
  });
});

describe("getAccessToken: http targets and allowHttp", () => {
  test("an http target on a host that is not a loopback host gives insecure-url", async () => {
    const { ctx } = await setup();
    const error = await failure(
      getAccessToken(
        {
          key: KEY,
          targetUrl: "http://user:pw-secret@oc.example.com/a?q=secret",
        },
        ctx,
      ),
    );
    assert.strictEqual(error.code, "insecure-url");
    assert.deepStrictEqual(error.details, {
      url: "http://oc.example.com/a",
      role: "target",
    });
  });

  test("an http target on a loopback host passes", async () => {
    const { ctx } = await setup();
    for (const targetUrl of [
      "http://localhost:8080",
      "http://127.0.0.1",
      "http://[::1]:9",
    ]) {
      assert.ok(await getAccessToken({ key: KEY, targetUrl }, ctx));
    }
  });

  test("the stored allowHttp allows an http target, and the host check still applies", async () => {
    const { ctx } = await setup({ allowHttp: true });
    const target = "http://oc.example.com";
    assert.ok(await getAccessToken({ key: KEY, targetUrl: target }, ctx));
    assert.ok(
      await getAccessToken(
        { key: KEY, targetUrl: target },
        { ...ctx, allowedHosts: { [ISSUER]: ["oc.example.com:80"] } },
      ),
    );
    const error = await failure(
      getAccessToken(
        { key: KEY, targetUrl: "http://evil.example.net" },
        { ...ctx, allowedHosts: { [ISSUER]: ["oc.example.com"] } },
      ),
    );
    assert.strictEqual(error.code, "host-not-allowed");
  });

  test("allowHttp does not allow a host that is not on the list, also on a loopback host", async () => {
    const { ctx } = await setup({ allowHttp: true });
    const error = await failure(
      getAccessToken(
        { key: KEY, targetUrl: "http://localhost:8080" },
        { ...ctx, allowedHosts: { [ISSUER]: ["oc.example.com"] } },
      ),
    );
    assert.strictEqual(error.code, "host-not-allowed");
  });
});

describe("getAccessToken: the file changes while the call waits", () => {
  const otherIssuerFile = loginFile(KEY, {
    issuer: OTHER_ISSUER,
    tokens: {
      accessToken: "by-other",
      expiresAt: NOW + 600_000,
      refreshToken: "refresh-by-other",
    },
  });

  test("the check uses the issuer that the file has under the lock", async () => {
    const { ctx, tokenDir, fake } = await setup({ tokens: expiredTokens });
    const guarded = {
      ...ctx,
      allowedHosts: {
        [ISSUER]: ["oc.example.com"],
        [OTHER_ISSUER]: ["nope.example.com"],
      },
    };
    let call: Promise<unknown> | undefined;
    await withLoginLock({ tokenDir }, ownerOf(KEY), async (lock) => {
      call = getAccessToken({ key: KEY, targetUrl: TARGET }, guarded);
      await writeLogin(lock, otherIssuerFile);
    });
    const error = await failure(call as Promise<unknown>);
    assert.strictEqual(error.code, "host-not-allowed");
    assert.strictEqual(
      (error.details as { issuer: string }).issuer,
      OTHER_ISSUER,
    );
    assert.strictEqual(fake.calls.length, 0);
  });

  test("the check uses the issuer of a token that another process stored during a rejected refresh", async () => {
    const { tokenDir } = await setup({ tokens: expiredTokens });
    const fake = fakeFetch(async () => {
      const { heldStub } = await import("../helpers/store.ts");
      await writeLogin(heldStub(tokenDir), otherIssuerFile);
      return jsonResponse({ error: "invalid_grant" }, 400);
    });
    const error = await failure(
      getAccessToken(
        { key: KEY, targetUrl: TARGET },
        {
          tokenDir,
          fetch: fake.fetch,
          now: () => NOW,
          allowedHosts: {
            [ISSUER]: ["oc.example.com"],
            [OTHER_ISSUER]: ["nope.example.com"],
          },
        },
      ),
    );
    assert.strictEqual(error.code, "host-not-allowed");
  });
});

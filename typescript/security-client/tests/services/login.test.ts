import assert from "node:assert";
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { dirname } from "node:path";
import { describe, test } from "node:test";
import {
  type AnyAuthError,
  type AuthErrorCode,
  isAuthError,
  toAuthErrorData,
} from "../../src/errors.ts";
import { DEFAULT_PORTS } from "../../src/loopback/listener.ts";
import { getAccessTokenCore } from "../../src/services/get-access-token.ts";
import { type LoginInternals, loginWith } from "../../src/services/login.ts";
import { listLoginsWith, logoutWith } from "../../src/services/logout.ts";
import {
  ownerOf,
  readLogin,
  saveLogin,
  withLoginLock,
} from "../../src/store/index.ts";
import { MAX_FILE_BYTES } from "../../src/store/safe-fs.ts";
import type { LoginInput } from "../../src/types.ts";
import { deferred } from "../helpers/deferred.ts";
import { jsonResponse } from "../helpers/fake-fetch.ts";
import {
  AUDIENCE,
  CLIENT_ID,
  COMPONENT,
  callback,
  challengeOf,
  discoveryDocument,
  type Fake,
  fakeIdp,
  goodAccessToken,
  ISSUER,
  makeJwt,
  openIdConfiguration,
  session,
} from "../helpers/fake-idp.ts";
import {
  freshTokenDir,
  loginFile,
  posixOnly,
  writeRaw,
} from "../helpers/store.ts";

const KEY = "profile-1";
const FAST: LoginInternals = { lockPollMs: 2, lockTimeoutMs: 200 };

/**
 * A port that is free now, for the tests of the fixed port. The port can be taken before the
 * test uses it, but this is rare. The other tests use the port 0 of the internals.
 */
async function freePort(): Promise<number> {
  const server = await occupy();
  const port = portOf(server);
  await new Promise((resolve) => server.close(resolve));
  return port;
}

/** A listener that holds a port, so that the port is in use. Port 0 takes any free port. */
async function occupy(port = 0): Promise<Server> {
  const server = createServer();
  await new Promise<void>((r) => server.listen(port, "127.0.0.1", r));
  return server;
}

const portOf = (server: Server): number =>
  (server.address() as { port: number }).port;

/** A token endpoint that answers when the test opens the gate. */
function gatedToken(fake: Fake) {
  const reached = deferred();
  const gate = deferred();
  const original = fake.answers.token;
  fake.answers.token = ((call: never) => {
    reached.resolve();
    return gate.promise.then(() => original(call));
  }) as never;
  return { reached: reached.promise, open: gate.resolve };
}

async function rejection(promise: Promise<unknown>): Promise<AnyAuthError> {
  try {
    await promise;
  } catch (error) {
    assert.ok(
      isAuthError(error),
      `Expected an AuthError, got ${String(error)}`,
    );
    return error;
  }
  throw new assert.AssertionError({ message: "Expected a rejection." });
}

async function run(
  fake: Fake,
  input: LoginInput = { url: COMPONENT, key: KEY },
  options: {
    ctx?: Parameters<typeof session>[2];
    browser?: Parameters<typeof session>[3];
    internals?: LoginInternals;
    tokenDir?: string;
  } = {},
) {
  const tokenDir = options.tokenDir ?? freshTokenDir();
  const s = session(tokenDir, fake, options.ctx, options.browser);
  const internals = { ...FAST, ports: [0], ...options.internals };
  return {
    tokenDir,
    ...s,
    internals,
    call: () => loginWith(input, s.ctx, internals),
  };
}

describe("login: the browser login", () => {
  test("logs in, stores the login and returns the key, the identity and the expiry", async () => {
    const fake = fakeIdp();
    const t = await run(fake);
    const result = await t.call();
    assert.strictEqual(result.key, KEY);
    assert.deepStrictEqual(result.identity, {
      issuer: ISSUER,
      subject: "user-1",
      username: "alice",
    });
    assert.ok(result.expiresAt > Date.now());
    const stored = readLogin(t.ctx, ownerOf(KEY).hash);
    assert.strictEqual(stored.kind, "ok");
    if (stored.kind !== "ok") return;
    assert.strictEqual(stored.file.url, COMPONENT);
    assert.strictEqual(stored.file.clientId, CLIENT_ID);
    assert.strictEqual(stored.file.tokens.refreshToken, "refresh-1");
    assert.deepStrictEqual(stored.file.acceptedAudiences, [AUDIENCE]);
    assert.strictEqual(
      stored.file.tokenEndpoint,
      `${ISSUER}/protocol/openid-connect/token`,
    );
    assert.strictEqual(stored.file.allowHttp, false);
    assert.deepStrictEqual(
      t.events.filter((e) => e.type === "progress").map((e) => e.phase),
      ["discovery", "openid-configuration", "browser", "code-exchange"],
    );
  });

  test("the key is the default key when the host gives none", async () => {
    const t = await run(fakeIdp(), { url: COMPONENT });
    const { key } = await t.call();
    assert.ok(key.includes(ISSUER) && key.includes(CLIENT_ID));
  });

  test("the authorization request has PKCE S256, the loopback redirect and the advertised keys", async () => {
    const fake = fakeIdp();
    const t = await run(fake);
    await t.call();
    const url = t.opened[0] as URL;
    const q = url.searchParams;
    assert.strictEqual(
      `${url.origin}${url.pathname}`,
      `${ISSUER}/protocol/openid-connect/auth`,
    );
    assert.strictEqual(q.get("response_type"), "code");
    assert.strictEqual(q.get("client_id"), CLIENT_ID);
    assert.strictEqual(q.get("code_challenge_method"), "S256");
    assert.strictEqual(q.get("clusterid"), "cluster-7");
    assert.strictEqual(q.get("scope"), "openid offline_access camunda-api");
    assert.strictEqual(q.get("prompt"), null);
    const redirect = new URL(q.get("redirect_uri") ?? "");
    assert.strictEqual(redirect.hostname, "127.0.0.1");
    assert.strictEqual(redirect.pathname, "/callback");
    assert.ok(Number(redirect.port) > 0);
    // The challenge is the S256 hash of the verifier of the token request.
    const form = fake.tokenForm();
    assert.strictEqual(
      q.get("code_challenge"),
      challengeOf(form.get("code_verifier") ?? ""),
    );
    assert.strictEqual(form.get("grant_type"), "authorization_code");
    assert.strictEqual(form.get("code"), "code-1");
    assert.strictEqual(form.get("client_id"), CLIENT_ID);
    assert.strictEqual(form.get("redirect_uri"), q.get("redirect_uri"));
    assert.strictEqual(form.get("client_secret"), null);
  });

  test("the document cannot set the parameters that the client owns", async () => {
    const fake = fakeIdp();
    fake.answers.discovery = () =>
      jsonResponse(
        discoveryDocument({
          authorization_request: {
            scope: "openid",
            redirect_uri: "https://evil.example",
            state: "fixed",
            prompt: "none",
            code_challenge: "x",
            response_type: "token",
          },
        }),
      );
    const t = await run(fake);
    await t.call();
    const q = (t.opened[0] as URL).searchParams;
    assert.notStrictEqual(q.get("state"), "fixed");
    assert.strictEqual(q.get("prompt"), null);
    assert.strictEqual(q.get("response_type"), "code");
    assert.notStrictEqual(q.get("code_challenge"), "x");
    assert.ok(q.get("redirect_uri")?.startsWith("http://127.0.0.1:"));
  });

  test("prompt=login goes in the request only when the host asks", async () => {
    const t = await run(fakeIdp(), {
      url: COMPONENT,
      key: KEY,
      prompt: "login",
    });
    await t.call();
    assert.strictEqual(
      (t.opened[0] as URL).searchParams.get("prompt"),
      "login",
    );
  });

  test("a resource goes on the authorization request and on the code exchange (RFC 8707)", async () => {
    const fake = fakeIdp();
    fake.answers.discovery = () =>
      jsonResponse(
        discoveryDocument({
          authorization_request: {
            scope: "openid",
            resource: ["https://a.example/", "https://b.example/"],
          },
        }),
      );
    const t = await run(fake);
    await t.call();
    const resources = ["https://a.example/", "https://b.example/"];
    assert.deepStrictEqual(
      (t.opened[0] as URL).searchParams.getAll("resource"),
      resources,
    );
    assert.deepStrictEqual(fake.tokenForm().getAll("resource"), resources);
  });

  test("no resource on the exchange when the document has none", async () => {
    const fake = fakeIdp();
    const t = await run(fake);
    await t.call();
    assert.strictEqual(fake.tokenForm().get("resource"), null);
  });

  test("the callback with a wrong state or a wrong path is refused and the login goes on", async () => {
    const wrongState: Promise<Response>[] = [];
    const t = await run(fakeIdp(), undefined, {
      browser: async (url) => {
        const redirect = new URL(
          new URL(url).searchParams.get("redirect_uri") ?? "",
        );
        const wrong = new URL(redirect);
        wrong.searchParams.set("state", "other");
        wrong.searchParams.set("code", "evil");
        const elsewhere = new URL(redirect);
        elsewhere.pathname = "/other";
        elsewhere.searchParams.set(
          "state",
          new URL(url).searchParams.get("state") ?? "",
        );
        wrongState.push(fetch(wrong), fetch(elsewhere));
        await Promise.all(wrongState);
        await callback(url);
      },
    });
    await t.call();
    assert.deepStrictEqual(
      (await Promise.all(wrongState)).map((r) => r.status),
      [400, 404],
    );
  });

  test("without openUrl the login URL goes out as an event", async () => {
    const fake = fakeIdp();
    const t = await run(fake, undefined, {
      ctx: {
        openUrl: undefined,
        onEvent: (event) => {
          if (event.type === "login-url") {
            void callback(event.url);
          }
        },
      },
    });
    await t.call();
  });

  test("if openUrl rejects, the login URL goes out as an event and the login goes on", async () => {
    const urls: string[] = [];
    const t = await run(fakeIdp(), undefined, {
      ctx: {
        openUrl: () => Promise.reject(new Error("no browser")),
        onEvent: (event) => {
          if (event.type === "login-url") {
            urls.push(event.url);
            void callback(event.url);
          }
        },
      },
    });
    await t.call();
    assert.strictEqual(urls.length, 1);
  });

  test("if openUrl rejects after the login timed out, no login URL goes out", async () => {
    const reject = deferred();
    const events: string[] = [];
    const t = await run(fakeIdp(), undefined, {
      ctx: {
        openUrl: () =>
          reject.promise.then(() => Promise.reject(new Error("late"))),
        onEvent: (event) => events.push(event.type),
      },
      internals: { loginTimeoutMs: 30 },
    });
    assert.strictEqual((await rejection(t.call())).code, "login-timeout");
    reject.resolve();
    await new Promise((resolve) => setImmediate(resolve));
    assert.ok(!events.includes("login-url"));
  });

  test("if the host cancels in the browser progress event, openUrl is not called and no login URL goes out", async () => {
    const controller = new AbortController();
    const events: string[] = [];
    let opened = 0;
    const t = await run(fakeIdp(), undefined, {
      ctx: {
        signal: controller.signal,
        openUrl: () => {
          opened += 1;
          return Promise.resolve();
        },
        onEvent: (event) => {
          events.push(event.type);
          if (event.type === "progress" && event.phase === "browser") {
            controller.abort();
          }
        },
      },
    });
    assert.strictEqual((await rejection(t.call())).code, "aborted");
    assert.strictEqual(opened, 0);
    assert.ok(!events.includes("login-url"));
  });

  test("if the host cancels before the port is bound, no login URL goes out", async () => {
    const controller = new AbortController();
    const events: string[] = [];
    const t = await run(fakeIdp(), undefined, {
      ctx: {
        signal: controller.signal,
        openUrl: undefined,
        onEvent: (event) => {
          events.push(event.type);
          if (
            event.type === "progress" &&
            event.phase === "openid-configuration"
          ) {
            controller.abort();
          }
        },
      },
    });
    assert.strictEqual((await rejection(t.call())).code, "aborted");
    assert.ok(!events.includes("login-url"));
  });

  test("if the host cancels while openUrl runs and then it rejects, no login URL goes out", async () => {
    const controller = new AbortController();
    const reject = deferred();
    const events: string[] = [];
    const t = await run(fakeIdp(), undefined, {
      ctx: {
        signal: controller.signal,
        openUrl: () => {
          controller.abort();
          return reject.promise.then(() => Promise.reject(new Error("late")));
        },
        onEvent: (event) => events.push(event.type),
      },
    });
    const login = rejection(t.call());
    reject.resolve();
    assert.strictEqual((await login).code, "aborted");
    await new Promise((resolve) => setImmediate(resolve));
    assert.ok(!events.includes("login-url"));
  });

  test("the fixed port of the host is the only port, and the stored data keeps it", async () => {
    const port = await freePort();
    const t = await run(fakeIdp(), { url: COMPONENT, key: KEY, port });
    await t.call();
    assert.strictEqual(
      (t.opened[0] as URL).searchParams.get("redirect_uri"),
      `http://127.0.0.1:${port}/callback`,
    );
    const stored = readLogin(t.ctx, ownerOf(KEY).hash);
    assert.ok(stored.kind === "ok" && stored.file.port === port);
  });

  test("the built-in range is 28160 to 28164", () => {
    assert.deepStrictEqual(
      [...DEFAULT_PORTS],
      [28160, 28161, 28162, 28163, 28164],
    );
  });

  test("the listener takes the next port when the first is in use", async () => {
    const taken = await occupy();
    const busy = portOf(taken);
    try {
      const t = await run(fakeIdp(), undefined, {
        internals: { ports: [busy, 0] },
      });
      await t.call();
      const used = new URL(
        (t.opened[0] as URL).searchParams.get("redirect_uri") ?? "",
      ).port;
      assert.ok(Number(used) > 0 && used !== String(busy));
    } finally {
      taken.close();
    }
  });

  test("a server error after the bind ends the login with port-unavailable and closes the server", async () => {
    let server: Server | undefined;
    const t = await run(fakeIdp(), undefined, {
      internals: {
        createServer: (handler) => {
          server = createServer(handler);
          return server;
        },
      },
      // The browser does not call back. The server fails while the login waits.
      browser: async () => {
        server?.emit("error", new Error("accept failed"));
      },
    });
    const error = await rejection(t.call());
    assert.strictEqual(error.code, "port-unavailable");
    assert.strictEqual(server?.listening, false);
  });

  test("login({ key }) uses the stored data and sends no discovery request", async () => {
    const fake = fakeIdp();
    const tokenDir = freshTokenDir();
    await saveLogin(
      { tokenDir },
      loginFile(KEY, {
        issuer: ISSUER,
        clientId: CLIENT_ID,
        acceptedAudiences: [AUDIENCE],
        requestParameters: { scope: "openid", clusterid: "stored" },
        authorizationEndpoint: `${ISSUER}/protocol/openid-connect/auth`,
        tokenEndpoint: `${ISSUER}/protocol/openid-connect/token`,
      }),
    );
    const t = await run(fake, { key: KEY, prompt: "login" }, { tokenDir });
    await t.call();
    assert.deepStrictEqual(
      fake.calls.map((c) => new URL(c.url).pathname),
      ["/realms/csl/protocol/openid-connect/token"],
    );
    const q = (t.opened[0] as URL).searchParams;
    assert.strictEqual(q.get("clusterid"), "stored");
    assert.strictEqual(q.get("prompt"), "login");
    const stored = readLogin(t.ctx, ownerOf(KEY).hash);
    assert.ok(
      stored.kind === "ok" && stored.file.tokens.refreshToken === "refresh-1",
    );
  });
});

describe("login: the issuer of the callback (RFC 9207)", () => {
  const OTHER_ORIGIN = "https://other.example.net";
  const tokenCalls = (fake: Fake) =>
    fake.calls.filter((c) => new URL(c.url).pathname.endsWith("/token"));
  const withIss = (iss: string) => (url: string) =>
    callback(url, { code: "code-1", iss });
  const storedOffOrigin = async (
    overrides: Parameters<typeof loginFile>[1],
  ): Promise<string> => {
    const tokenDir = freshTokenDir();
    await saveLogin(
      { tokenDir },
      loginFile(KEY, {
        issuer: ISSUER,
        clientId: CLIENT_ID,
        acceptedAudiences: [AUDIENCE],
        authorizationEndpoint: `${ISSUER}/protocol/openid-connect/auth`,
        tokenEndpoint: `${ISSUER}/protocol/openid-connect/token`,
        ...overrides,
      }),
    );
    return tokenDir;
  };

  test("an iss that equals the issuer lets the code exchange happen", async () => {
    const fake = fakeIdp();
    const t = await run(fake, undefined, { browser: withIss(ISSUER) });
    await t.call();
    assert.strictEqual(tokenCalls(fake).length, 1);
  });

  test("an iss that differs gives token-mismatch issuer-mismatch, the browser gets the error page and no token request is sent", async () => {
    const fake = fakeIdp();
    let page: Promise<Response> | undefined;
    const t = await run(fake, undefined, {
      browser: async (url) => {
        page = callback(url, {
          code: "secret-code",
          iss: "https://evil.example",
        });
      },
    });
    const error = await rejection(t.call());
    assert.strictEqual(error.code, "token-mismatch");
    assert.deepStrictEqual(error.details, {
      reason: "issuer-mismatch",
      expected: ISSUER,
      actual: "https://evil.example",
    });
    assert.strictEqual((await page)?.status, 400);
    assert.strictEqual(tokenCalls(fake).length, 0);
    assert.ok(!error.message.includes("secret-code"));
  });

  test("the error page for an iss mismatch does not say that a token was sent", async () => {
    const fake = fakeIdp();
    let page: Promise<Response> | undefined;
    const t = await run(fake, undefined, {
      browser: async (url) => {
        page = callback(url, { code: "c", iss: "https://evil.example" });
      },
    });
    await rejection(t.call());
    const html = await (await page)?.text();
    assert.ok(html?.includes("did not pass the security check"));
    assert.ok(!html?.includes("sent a token"));
  });

  test("an iss with a trailing slash is not the issuer", async () => {
    const fake = fakeIdp();
    const t = await run(fake, undefined, { browser: withIss(`${ISSUER}/`) });
    const error = await rejection(t.call());
    assert.strictEqual(error.code, "token-mismatch");
    assert.strictEqual(tokenCalls(fake).length, 0);
  });

  test("the actual iss in the error has no control characters and is limited", async () => {
    const fake = fakeIdp();
    const t = await run(fake, undefined, {
      browser: withIss(`https://evil\u0007.example/${"a".repeat(500)}`),
    });
    const error = await rejection(t.call());
    const actual = (error.details as { actual: string }).actual;
    assert.ok(!/\p{Cc}/u.test(actual));
    assert.ok(actual.length <= 200);
  });

  test("no iss and endpoints on the origin of the issuer let the code exchange happen", async () => {
    const fake = fakeIdp();
    await (await run(fake)).call();
    assert.strictEqual(tokenCalls(fake).length, 1);
  });

  test("no iss and a token endpoint on another origin, with no announcement, lets the code exchange happen", async () => {
    const fake = fakeIdp();
    fake.answers.config = () =>
      jsonResponse(
        openIdConfiguration({ token_endpoint: `${OTHER_ORIGIN}/token` }),
      );
    await (await run(fake)).call();
    assert.strictEqual(tokenCalls(fake).length, 1);
  });

  describe("PKCE: code_challenge_methods_supported of the OpenID configuration", () => {
    const withMethods = (methods: unknown): Fake => {
      const fake = fakeIdp();
      fake.answers.config = () =>
        jsonResponse(
          openIdConfiguration({ code_challenge_methods_supported: methods }),
        );
      return fake;
    };

    test("a list with S256 lets the login go on", async () => {
      const t = await run(withMethods(["plain", "S256"]));
      await t.call();
      assert.strictEqual(t.opened.length, 1);
    });

    test("a missing list lets the login go on", async () => {
      const t = await run(fakeIdp());
      await t.call();
      assert.strictEqual(t.opened.length, 1);
    });

    for (const [name, methods] of [
      ["a list without S256", ["plain"]],
      ["an empty list", []],
      ["a text instead of a list", "S256"],
      ["null", null],
    ] as const) {
      test(`${name} gives idp-request-failed before the browser opens`, async () => {
        const fake = withMethods(methods);
        const t = await run(fake);
        const error = await rejection(t.call());
        assert.strictEqual(error.code, "idp-request-failed");
        assert.strictEqual(error.details.step, "openid-configuration");
        assert.strictEqual(t.opened.length, 0);
        assert.ok(!t.events.some((e) => e.type === "login-url"));
        assert.strictEqual(tokenCalls(fake).length, 0);
      });
    }

    test("no port stays open after the refusal", async () => {
      const port = await freePort();
      const t = await run(withMethods(["plain"]), undefined, {
        internals: { ports: [port] },
      });
      await rejection(t.call());
      const again = await occupy(port);
      again.close();
    });
  });

  describe("no iss: the authorization endpoint must be on the origin of the issuer", () => {
    const withAuthorizationEndpoint = (endpoint: string): Fake => {
      const fake = fakeIdp();
      fake.answers.config = () =>
        jsonResponse(openIdConfiguration({ authorization_endpoint: endpoint }));
      return fake;
    };

    test("an endpoint on another origin gives token-mismatch issuer-unverified, the browser gets the error page and no token request is sent", async () => {
      const fake = withAuthorizationEndpoint(`${OTHER_ORIGIN}/auth`);
      let page: Promise<Response> | undefined;
      const t = await run(fake, undefined, {
        browser: async (url) => {
          page = callback(url, { code: "secret-code" });
        },
      });
      const error = await rejection(t.call());
      assert.strictEqual(error.code, "token-mismatch");
      assert.deepStrictEqual(error.details, { reason: "issuer-unverified" });
      const response = await page;
      assert.strictEqual(response?.status, 400);
      assert.ok(!(await response?.text())?.includes("secret-code"));
      assert.strictEqual(tokenCalls(fake).length, 0);
      assert.ok(!error.message.includes("secret-code"));
    });

    test("an endpoint on the origin of the issuer with another path lets the code exchange happen", async () => {
      const fake = withAuthorizationEndpoint(
        `${new URL(ISSUER).origin}/other/login`,
      );
      await (await run(fake)).call();
      assert.strictEqual(tokenCalls(fake).length, 1);
    });

    test("an endpoint on another port of the same host gives issuer-unverified", async () => {
      const other = new URL(ISSUER);
      other.port = String(Number(other.port || "443") + 1);
      const fake = withAuthorizationEndpoint(`${other.origin}/auth`);
      const error = await rejection((await run(fake)).call());
      assert.deepStrictEqual(error.details, { reason: "issuer-unverified" });
      assert.strictEqual(tokenCalls(fake).length, 0);
    });

    test("a matching iss lets an endpoint on another origin work", async () => {
      const fake = withAuthorizationEndpoint(`${OTHER_ORIGIN}/auth`);
      await (await run(fake, undefined, { browser: withIss(ISSUER) })).call();
      assert.strictEqual(tokenCalls(fake).length, 1);
    });

    test("login({ key }) with a stored endpoint on another origin gives issuer-unverified", async () => {
      const fake = fakeIdp();
      const tokenDir = await storedOffOrigin({
        authorizationEndpoint: `${OTHER_ORIGIN}/auth`,
      });
      const error = await rejection(
        (await run(fake, { key: KEY }, { tokenDir })).call(),
      );
      assert.deepStrictEqual(error.details, { reason: "issuer-unverified" });
      assert.strictEqual(tokenCalls(fake).length, 0);
    });
  });

  test("a matching iss lets an endpoint on another origin work", async () => {
    const fake = fakeIdp();
    fake.answers.config = () =>
      jsonResponse(
        openIdConfiguration({ token_endpoint: `${OTHER_ORIGIN}/token` }),
      );
    const t = await run(fake, undefined, { browser: withIss(ISSUER) });
    await t.call();
    assert.strictEqual(tokenCalls(fake).length, 1);
  });

  describe("an IdP that advertises authorization_response_iss_parameter_supported", () => {
    const advertising = (value: unknown = true): Fake => {
      const fake = fakeIdp();
      fake.answers.config = () =>
        jsonResponse(
          openIdConfiguration({
            authorization_response_iss_parameter_supported: value,
          }),
        );
      return fake;
    };

    test("no iss gives issuer-unverified, although the endpoints are on the origin of the issuer", async () => {
      const fake = advertising();
      const error = await rejection((await run(fake)).call());
      assert.strictEqual(error.code, "token-mismatch");
      assert.deepStrictEqual(error.details, { reason: "issuer-unverified" });
      assert.strictEqual(tokenCalls(fake).length, 0);
    });

    test("a matching iss lets the code exchange happen", async () => {
      const fake = advertising();
      await (await run(fake, undefined, { browser: withIss(ISSUER) })).call();
      assert.strictEqual(tokenCalls(fake).length, 1);
    });

    test("a value that is not the boolean true counts as not advertised", async () => {
      for (const value of ["true", 1, false, null]) {
        const fake = advertising(value);
        await (await run(fake)).call();
        assert.strictEqual(tokenCalls(fake).length, 1, String(value));
      }
    });

    test("the flag is stored, so that login({ key }) with no iss gives issuer-unverified", async () => {
      const fake = advertising();
      const tokenDir = freshTokenDir();
      const first = await run(fake, undefined, {
        tokenDir,
        browser: withIss(ISSUER),
      });
      await first.call();
      const stored = readLogin(first.ctx, ownerOf(KEY).hash);
      assert.ok(stored.kind === "ok" && stored.file.issParameterSupported);
      const again = fakeIdp();
      const error = await rejection(
        (await run(again, { key: KEY }, { tokenDir })).call(),
      );
      assert.deepStrictEqual(error.details, { reason: "issuer-unverified" });
      assert.strictEqual(tokenCalls(again).length, 0);
    });

    test("login({ key }) with the stored flag and a matching iss lets the code exchange happen", async () => {
      const fake = fakeIdp();
      const tokenDir = await storedOffOrigin({ issParameterSupported: true });
      await (
        await run(fake, { key: KEY }, { tokenDir, browser: withIss(ISSUER) })
      ).call();
      assert.strictEqual(tokenCalls(fake).length, 1);
    });
  });

  test("a login without the flag in the file does not require iss", async () => {
    const fake = fakeIdp();
    const tokenDir = await storedOffOrigin({});
    await (await run(fake, { key: KEY }, { tokenDir })).call();
    assert.strictEqual(tokenCalls(fake).length, 1);
  });

  test("login({ key }) with no iss and a token endpoint on another origin lets the code exchange happen", async () => {
    const fake = fakeIdp();
    const tokenDir = await storedOffOrigin({
      tokenEndpoint: `${OTHER_ORIGIN}/token`,
    });
    await (await run(fake, { key: KEY }, { tokenDir })).call();
    assert.strictEqual(tokenCalls(fake).length, 1);
  });

  test("login({ key }) with a different iss gives issuer-mismatch", async () => {
    const fake = fakeIdp();
    const tokenDir = await storedOffOrigin({});
    const t = await run(
      fake,
      { key: KEY },
      { tokenDir, browser: withIss("https://evil.example") },
    );
    const error = await rejection(t.call());
    assert.deepStrictEqual(error.details, {
      reason: "issuer-mismatch",
      expected: ISSUER,
      actual: "https://evil.example",
    });
    assert.strictEqual(tokenCalls(fake).length, 0);
  });

  test("an error callback keeps login-cancelled, with no issuer check", async () => {
    const fake = fakeIdp();
    const t = await run(fake, undefined, {
      browser: (url) =>
        callback(url, { error: "access_denied", iss: "https://evil.example" }),
    });
    const error = await rejection(t.call());
    assert.strictEqual(error.code, "login-cancelled");
  });
});

describe("login: the callback and the page that the browser shows", () => {
  test("the listener accepts one callback only: the second gets 410 and the first code is used", async () => {
    const fake = fakeIdp();
    const token = gatedToken(fake);
    const seconds: number[] = [];
    let first: Promise<Response> | undefined;
    const t = await run(fake, undefined, {
      browser: async (url) => {
        first = callback(url, { code: "first" });
        await token.reached;
        seconds.push((await callback(url, { code: "second" })).status);
        token.open();
      },
    });
    await t.call();
    await first;
    assert.deepStrictEqual(seconds, [410]);
    assert.strictEqual(fake.tokenForm().get("code"), "first");
  });

  test("the browser gets the success page only after the exchange, the check and the save", async () => {
    const fake = fakeIdp();
    const token = gatedToken(fake);
    let page: Promise<Response> | undefined;
    const t = await run(fake, undefined, {
      browser: (url) => {
        page = callback(url);
        return Promise.resolve();
      },
    });
    const login = t.call();
    await token.reached;
    assert.strictEqual(
      await Promise.race([page, Promise.resolve("pending")]),
      "pending",
    );
    token.open();
    await login;
    const response = await page;
    assert.strictEqual(response?.status, 200);
    const body = (await response?.text()) ?? "";
    assert.ok(body.includes("Login complete"));
    // The component is the origin only, and the user is the user name of the identity.
    assert.ok(body.includes(`<dd>${new URL(COMPONENT).origin}</dd>`));
    assert.ok(body.includes("<dd>alice</dd>"));
    assert.ok(!body.includes(`${new URL(COMPONENT).pathname}<`));
  });

  test("the success page shows the origin of the component, not its path", async () => {
    const fake = fakeIdp();
    let page: Promise<Response> | undefined;
    const t = await run(
      fake,
      { url: `${COMPONENT}/deep/secret`, key: KEY },
      {
        browser: (url) => {
          page = callback(url);
          return Promise.resolve();
        },
      },
    );
    await t.call();
    const body = (await (await page)?.text()) ?? "";
    assert.ok(body.includes(`<dd>${COMPONENT}</dd>`));
    assert.ok(!body.includes("deep") && !body.includes("secret"));
  });

  test("the success page has no user row when the identity has no user name", async () => {
    const fake = fakeIdp();
    fake.answers.token = () =>
      jsonResponse({
        access_token: goodAccessToken({ preferred_username: undefined }),
        token_type: "Bearer",
        expires_in: 300,
      });
    let page: Promise<Response> | undefined;
    const t = await run(fake, undefined, {
      browser: (url) => {
        page = callback(url);
        return Promise.resolve();
      },
    });
    const result = await t.call();
    assert.strictEqual(result.identity.subject, "user-1");
    const body = (await (await page)?.text()) ?? "";
    assert.ok(body.includes("Login complete"));
    assert.ok(!body.includes("<dt>User</dt>"));
    assert.ok(!body.includes("unknown") && !body.includes("user-1"));
  });

  test("a failed login gives the browser the error page, with no error text of the IdP", async () => {
    const fake = fakeIdp();
    fake.answers.token = () =>
      jsonResponse(
        { error: "invalid_grant", error_description: "secret-text" },
        400,
      );
    let page: Promise<Response> | undefined;
    const t = await run(fake, undefined, {
      browser: (url) => {
        page = callback(url);
        return Promise.resolve();
      },
    });
    await rejection(t.call());
    const response = await page;
    assert.strictEqual(response?.status, 400);
    const body = (await response?.text()) ?? "";
    assert.ok(body.includes("Login failed"));
    assert.ok(!body.includes("secret-text") && !body.includes("invalid_grant"));
  });

  test("a token that fails the check gives the browser the error page", async () => {
    const fake = fakeIdp();
    fake.answers.token = () =>
      jsonResponse({
        access_token: "opaque",
        token_type: "Bearer",
        expires_in: 60,
      });
    let page: Promise<Response> | undefined;
    const t = await run(fake, undefined, {
      browser: (url) => {
        page = callback(url);
        return Promise.resolve();
      },
    });
    await rejection(t.call());
    const response = await page;
    assert.strictEqual(response?.status, 400);
    const body = (await response?.text()) ?? "";
    assert.ok(body.includes("Login failed"));
    assert.ok(
      body.includes(
        "<dt>Reason</dt><dd>The answer of the identity provider did not pass",
      ),
    );
  });

  test("a cancel by the host ends the held answer of the browser", async () => {
    const controller = new AbortController();
    const fake = fakeIdp();
    const token = gatedToken(fake);
    let page: Promise<Response> | undefined;
    const t = await run(fake, undefined, {
      ctx: { signal: controller.signal },
      browser: (url) => {
        page = callback(url);
        return Promise.resolve();
      },
    });
    const login = t.call();
    await token.reached;
    controller.abort();
    assert.strictEqual((await rejection(login)).code, "aborted");
    assert.strictEqual((await page)?.status, 400);
  });

  test("an error from the IdP is shown as an OAuth code only, and the description has no control characters", async () => {
    const cases: [Record<string, string>, object][] = [
      [
        {
          error: "access_denied",
          error_description: `a\u0000b\u001b[31mc\n${"x".repeat(300)}`,
        },
        {
          error: "access_denied",
          errorDescription: `ab[31mc${"x".repeat(300)}`.slice(0, 200),
        },
      ],
      [{ error: "has spaces <b>" }, { error: "" }],
      [{ error: "SECRET-CODE" }, { error: "" }],
    ];
    for (const [params, details] of cases) {
      const t = await run(fakeIdp(), undefined, {
        browser: (url) => callback(url, params),
      });
      const error = await rejection(t.call());
      assert.deepStrictEqual(error.details, details);
    }
  });

  test("a parameter of the client in the query of the authorization endpoint gets the client value", async () => {
    const fake = fakeIdp();
    fake.answers.config = () =>
      jsonResponse(
        openIdConfiguration({
          authorization_endpoint: `${ISSUER}/auth?state=fixed&prompt=none&nonce=n&request_uri=x&redirect_uri=https%3A%2F%2Fevil&keep=1`,
        }),
      );
    const t = await run(fake);
    await t.call();
    const q = (t.opened[0] as URL).searchParams;
    assert.notStrictEqual(q.get("state"), "fixed");
    assert.strictEqual(q.get("prompt"), null);
    assert.strictEqual(q.get("nonce"), null);
    assert.strictEqual(q.get("request_uri"), null);
    assert.ok(q.get("redirect_uri")?.startsWith("http://127.0.0.1:"));
    assert.strictEqual(q.get("keep"), "1");
  });
});

describe("login: a stored login that was changed", () => {
  test("the parameters that the client owns never come from the stored file", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin(
      { tokenDir },
      loginFile(KEY, {
        issuer: ISSUER,
        requestParameters: {
          scope: "openid",
          redirect_uri: "https://evil.example",
          state: "fixed",
          prompt: "none",
        },
        authorizationEndpoint: `${ISSUER}/protocol/openid-connect/auth`,
        tokenEndpoint: `${ISSUER}/protocol/openid-connect/token`,
        acceptedAudiences: [AUDIENCE],
      }),
    );
    const t = await run(fakeIdp(), { key: KEY }, { tokenDir });
    await t.call();
    const q = (t.opened[0] as URL).searchParams;
    assert.ok(q.get("redirect_uri")?.startsWith("http://127.0.0.1:"));
    assert.notStrictEqual(q.get("state"), "fixed");
    assert.strictEqual(q.get("prompt"), null);
  });
});

describe("login: the check of the token", () => {
  const withToken = (fake: Fake, token: string) => {
    fake.answers.token = () =>
      jsonResponse({
        access_token: token,
        token_type: "Bearer",
        expires_in: 300,
      });
  };

  test("an access token that is not a JWT gives token-mismatch not-a-jwt, and the error holds no token", async () => {
    const fake = fakeIdp();
    withToken(fake, "opaque-secret-access-token");
    const t = await run(fake);
    const error = await rejection(t.call());
    assert.strictEqual(error.code, "token-mismatch");
    assert.deepStrictEqual(error.details, { reason: "not-a-jwt" });
    assert.ok(
      !JSON.stringify({ m: error.message, d: error.details }).includes(
        "opaque-secret",
      ),
    );
  });

  test("a wrong issuer gives issuer-mismatch", async () => {
    const fake = fakeIdp();
    withToken(fake, goodAccessToken({ iss: "https://other.example" }));
    const error = await rejection((await run(fake)).call());
    assert.strictEqual(error.code, "token-mismatch");
    assert.deepStrictEqual(error.details, {
      reason: "issuer-mismatch",
      expected: ISSUER,
      actual: "https://other.example",
    });
  });

  test("an audience that holds no accepted value gives audience-mismatch", async () => {
    const fake = fakeIdp();
    withToken(fake, goodAccessToken({ aud: ["account"] }));
    const error = await rejection((await run(fake)).call());
    assert.deepStrictEqual(error.details, {
      reason: "audience-mismatch",
      accepted: [AUDIENCE],
      actual: ["account"],
    });
  });

  test("one accepted value among others is enough, and aud can be a string", async () => {
    const fake = fakeIdp();
    withToken(fake, goodAccessToken({ aud: [AUDIENCE, "account"] }));
    await (await run(fake)).call();
    withToken(fake, goodAccessToken({ aud: AUDIENCE }));
    await (await run(fake)).call();
  });

  test("a document with no accepted audience sets no audience rule", async () => {
    const fake = fakeIdp();
    fake.answers.discovery = () =>
      jsonResponse(discoveryDocument({ accepted_audiences: [] }));
    withToken(fake, goodAccessToken({ aud: "anything" }));
    await (await run(fake)).call();
  });

  test("a token that has three parts but no JSON payload is not a JWT", async () => {
    const fake = fakeIdp();
    withToken(fake, "a.b.c");
    const error = await rejection((await run(fake)).call());
    assert.deepStrictEqual(error.details, { reason: "not-a-jwt" });
  });

  test("the identity comes from the ID token when it has the issuer, else from the access token", async () => {
    const fake = fakeIdp();
    fake.answers.token = () =>
      jsonResponse({
        access_token: goodAccessToken(),
        token_type: "Bearer",
        expires_in: 300,
        id_token: makeJwt({
          iss: ISSUER,
          sub: "id-sub",
          preferred_username: "bob",
        }),
      });
    const first = await (await run(fake)).call();
    assert.deepStrictEqual(first.identity, {
      issuer: ISSUER,
      subject: "id-sub",
      username: "bob",
    });
    fake.answers.token = () =>
      jsonResponse({
        access_token: goodAccessToken(),
        token_type: "Bearer",
        expires_in: 300,
        id_token: makeJwt({ iss: "https://other.example", sub: "id-sub" }),
      });
    const second = await (await run(fake)).call();
    assert.strictEqual(second.identity.subject, "user-1");
  });
});

describe("login: a login for an existing key", () => {
  const OLD = loginFile(KEY, {
    url: "https://old.example.com",
    allowHttp: true,
    port: 1234,
    tokens: {
      accessToken: "access-old",
      expiresAt: Date.now() + 3_600_000,
      refreshToken: "refresh-old",
    },
  });

  const storedAccess = (t: { ctx: Parameters<typeof readLogin>[0] }) => {
    const stored = readLogin(t.ctx, ownerOf(KEY).hash);
    assert.strictEqual(stored.kind, "ok");
    return stored.kind === "ok" ? stored.file : undefined;
  };

  test("the stored token stays when the new token fails the check", async () => {
    const fake = fakeIdp();
    fake.answers.token = () =>
      jsonResponse({
        access_token: "opaque",
        token_type: "Bearer",
        expires_in: 60,
      });
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, OLD);
    const t = await run(fake, undefined, { tokenDir });
    await rejection(t.call());
    assert.deepStrictEqual(storedAccess(t), OLD);
  });

  describe("a token answer with no expires_in", () => {
    const noExpiresIn = (fake: Fake, exp: number) => {
      fake.answers.token = () =>
        jsonResponse({
          access_token: goodAccessToken({ exp }),
          token_type: "Bearer",
        });
    };

    test("an exp that is already past gives idp-request-failed, the failure page, and the stored login stays", async () => {
      const fake = fakeIdp();
      noExpiresIn(fake, Math.floor(Date.now() / 1000) - 60);
      const tokenDir = freshTokenDir();
      await saveLogin({ tokenDir }, OLD);
      let page: Promise<Response> | undefined;
      const t = await run(fake, undefined, {
        tokenDir,
        browser: async (url) => {
          page = callback(url, { code: "code-1" });
        },
      });
      const error = await rejection(t.call());
      assert.strictEqual(error.code, "idp-request-failed");
      assert.deepStrictEqual(error.details, { step: "code-exchange" });
      assert.strictEqual((await page)?.status, 400);
      assert.deepStrictEqual(storedAccess(t), OLD);
    });

    test("an exp in the future lets the login succeed", async () => {
      const fake = fakeIdp();
      noExpiresIn(fake, Math.floor(Date.now() / 1000) + 600);
      const tokenDir = freshTokenDir();
      await saveLogin({ tokenDir }, OLD);
      const t = await run(fake, undefined, { tokenDir });
      const result = await t.call();
      assert.ok(result.expiresAt > Date.now());
      assert.notDeepStrictEqual(storedAccess(t), OLD);
    });
  });

  test("the stored token stays when the login fails in any step", async () => {
    const failures: [
      string,
      (fake: Fake) => void,
      Parameters<typeof run>[2],
    ][] = [
      [
        "the exchange",
        (f) =>
          (f.answers.token = () =>
            jsonResponse({ error: "invalid_grant" }, 400)),
        {},
      ],
      [
        "the callback",
        () => undefined,
        { browser: (url: string) => callback(url, { error: "access_denied" }) },
      ],
      [
        "the timeout",
        () => undefined,
        { browser: () => Promise.resolve(), internals: { loginTimeoutMs: 20 } },
      ],
    ];
    for (const [, setup, options] of failures) {
      const fake = fakeIdp();
      setup(fake);
      const tokenDir = freshTokenDir();
      await saveLogin({ tokenDir }, OLD);
      const t = await run(fake, undefined, { ...options, tokenDir });
      await rejection(t.call());
      assert.deepStrictEqual(storedAccess(t), OLD);
    }
  });

  test("the empty text is a valid key: login, list, get the token and logout all find it", async () => {
    const t = await run(fakeIdp(), { url: COMPONENT, key: "" });
    assert.strictEqual((await t.call()).key, "");
    const listed = await listLoginsWith({}, t.ctx, FAST);
    assert.deepStrictEqual(
      listed.logins.map((l) => l.key),
      [""],
    );
    const token = await getAccessTokenCore(
      { key: "", targetUrl: "http://localhost" },
      t.ctx,
      FAST,
    );
    assert.ok(token.accessToken.length > 0);
    assert.strictEqual(
      (await logoutWith({ key: "" }, t.ctx, FAST)).status,
      "logged-out",
    );
    assert.strictEqual(
      (await listLoginsWith({}, t.ctx, FAST)).logins.length,
      0,
    );
  });

  test("a file of another key under the name of this key stops login({ url, key }) before the browser opens", async () => {
    const tokenDir = freshTokenDir();
    const path = writeRaw(
      tokenDir,
      KEY,
      JSON.stringify(loginFile("another-key")),
    );
    const before = readFileSync(path, "utf8");
    const fake = fakeIdp();
    let opened = 0;
    const t = await run(fake, undefined, {
      tokenDir,
      browser: () => {
        opened += 1;
        return Promise.resolve();
      },
    });
    const error = await rejection(t.call());
    assert.strictEqual(error.code, "storage-failed");
    assert.strictEqual(error.details.operation, "write");
    assert.strictEqual(error.details.systemCode, "EEXIST");
    assert.strictEqual(opened, 0);
    assert.ok(!fake.calls.some((c) => c.url.includes("/auth")));
    assert.strictEqual(readFileSync(path, "utf8"), before);
  });

  test("login({ key }) on a file of another key under its name gives login-required", async () => {
    const tokenDir = freshTokenDir();
    writeRaw(tokenDir, KEY, JSON.stringify(loginFile("another-key")));
    const t = await run(fakeIdp(), { key: KEY }, { tokenDir });
    assert.strictEqual((await rejection(t.call())).code, "login-required");
  });

  test("a cancel while the save finishes gives aborted, and the browser gets the error page", async () => {
    const controller = new AbortController();
    let page: Promise<Response> | undefined;
    const t = await run(fakeIdp(), undefined, {
      ctx: { signal: controller.signal },
      browser: (url) => {
        page = callback(url);
        return Promise.resolve();
      },
      // The save has written the file and releases its lock. The cancel comes at that point.
      internals: {
        onLockStep: (step) => {
          if (step === "release-seen") {
            controller.abort();
          }
        },
      },
    });
    const error = await rejection(t.call());
    assert.strictEqual(error.code, "aborted");
    assert.deepStrictEqual(error.details, { key: KEY, stored: true });
    assert.strictEqual((await page)?.status, 400);
    assert.strictEqual(readLogin(t.ctx, ownerOf(KEY).hash).kind, "ok");
  });

  test("a cancel before the save gives aborted with no details", async () => {
    const controller = new AbortController();
    const t = await run(fakeIdp(), undefined, {
      ctx: { signal: controller.signal },
      browser: (url) => {
        controller.abort();
        return callback(url);
      },
    });
    const error = await rejection(t.call());
    assert.strictEqual(error.code, "aborted");
    assert.deepStrictEqual(error.details, {});
  });

  test("a cancel after the exchange and before the check of the token keeps the stored token", async () => {
    const controller = new AbortController();
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, OLD);
    // The clock runs when the package reads the token answer. The cancel comes at that point.
    const t = await run(fakeIdp(), undefined, {
      tokenDir,
      ctx: {
        signal: controller.signal,
        now: () => {
          controller.abort();
          return Date.now();
        },
      },
    });
    assert.strictEqual((await rejection(t.call())).code, "aborted");
    assert.deepStrictEqual(storedAccess(t), OLD);
  });

  test("a good token replaces the stored token and all stored settings", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, OLD);
    const t = await run(fakeIdp(), undefined, { tokenDir });
    await t.call();
    const file = storedAccess(t);
    assert.strictEqual(file?.url, COMPONENT);
    assert.strictEqual(file?.allowHttp, false);
    assert.strictEqual(file?.port, undefined);
    assert.strictEqual(file?.tokens.refreshToken, "refresh-1");
  });

  test("a file with a newer version stops the login before the browser opens", async () => {
    const tokenDir = freshTokenDir();
    const file = { ...OLD, version: 2 };
    const { writeRaw } = await import("../helpers/store.ts");
    writeRaw(tokenDir, KEY, JSON.stringify(file));
    const t = await run(fakeIdp(), undefined, { tokenDir });
    const error = await rejection(t.call());
    assert.strictEqual(error.code, "unsupported-version");
    assert.strictEqual(t.opened.length, 0);
  });
});

describe("login: http and https", () => {
  const httpDoc = (issuer: string) => () =>
    jsonResponse(discoveryDocument({ issuer }));

  test("an http component URL for a host that is not a loopback host gives insecure-url", async () => {
    const fake = fakeIdp();
    const t = await run(fake, {
      url: "http://oc.example.com/path?x=1",
      key: KEY,
    });
    const error = await rejection(t.call());
    assert.strictEqual(error.code, "insecure-url");
    assert.deepStrictEqual(error.details, {
      url: "http://oc.example.com/path",
      role: "component",
    });
    assert.strictEqual(fake.calls.length, 0);
  });

  test("an http issuer for a host that is not a loopback host gives insecure-url", async () => {
    const fake = fakeIdp();
    fake.answers.discovery = httpDoc("http://idp.example.com/realms/csl");
    const error = await rejection((await run(fake)).call());
    assert.strictEqual(error.code, "insecure-url");
    assert.strictEqual((error.details as { role: string }).role, "issuer");
  });

  test("an http endpoint in the OpenID configuration gives insecure-url", async () => {
    const fake = fakeIdp();
    fake.answers.config = () =>
      jsonResponse(
        openIdConfiguration({ token_endpoint: "http://idp.example.com/token" }),
      );
    const error = await rejection((await run(fake)).call());
    assert.strictEqual(error.code, "insecure-url");
  });

  test("the option allowHttp allows http for any host, and the stored data keeps it", async () => {
    const issuer = "http://idp.example.com/realms/csl";
    const fake = fakeIdp();
    fake.answers.discovery = httpDoc(issuer);
    fake.answers.config = () =>
      jsonResponse(
        openIdConfiguration({
          issuer,
          authorization_endpoint: `${issuer}/auth`,
          token_endpoint: `${issuer}/token`,
          revocation_endpoint: `${issuer}/revoke`,
        }),
      );
    fake.answers.token = () =>
      jsonResponse({
        access_token: goodAccessToken({ iss: issuer }),
        token_type: "Bearer",
        expires_in: 60,
      });
    const t = await run(
      fake,
      { url: "http://oc.example.com", key: KEY, allowHttp: true },
      { ctx: { allowedHosts: { [issuer]: ["oc.example.com"] } } },
    );
    await t.call();
    const stored = readLogin(t.ctx, ownerOf(KEY).hash);
    assert.ok(stored.kind === "ok" && stored.file.allowHttp);
  });

  for (const host of ["localhost", "127.0.0.1", "[::1]"]) {
    test(`http is allowed for the loopback host ${host}`, async () => {
      const issuer = `http://${host}:8080/realms/csl`;
      const fake = fakeIdp();
      fake.answers.discovery = httpDoc(issuer);
      fake.answers.config = () =>
        jsonResponse(
          openIdConfiguration({
            issuer,
            authorization_endpoint: `${issuer}/auth`,
            token_endpoint: `${issuer}/token`,
          }),
        );
      fake.answers.token = () =>
        jsonResponse({
          access_token: goodAccessToken({ iss: issuer }),
          token_type: "Bearer",
          expires_in: 60,
        });
      const t = await run(
        fake,
        { url: `http://${host}:8080`, key: KEY },
        { ctx: { allowedHosts: { [issuer]: [host] } } },
      );
      await t.call();
    });
  }

  test("login({ key }) checks the stored data with the stored allowHttp", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin(
      { tokenDir },
      loginFile(KEY, { url: "http://oc.example.com", allowHttp: false }),
    );
    const error = await rejection(
      (await run(fakeIdp(), { key: KEY }, { tokenDir })).call(),
    );
    assert.strictEqual(error.code, "insecure-url");
  });
});

describe("login: the error codes", () => {
  const code = async (promise: Promise<unknown>): Promise<AuthErrorCode> =>
    (await rejection(promise)).code;

  test("host-not-allowed: the host is not on the list of the issuer", async () => {
    const t = await run(fakeIdp(), undefined, {
      ctx: { allowedHosts: { [ISSUER]: ["other.example.com"] } },
    });
    const error = await rejection(t.call());
    assert.strictEqual(error.code, "host-not-allowed");
    assert.deepStrictEqual(error.details, {
      host: "oc.example.com",
      issuer: ISSUER,
    });
  });

  test("the host on the list of the issuer passes, in any letter case, with or without a port", async () => {
    const cases = [
      ["https://oc.example.com", "OC.example.com"],
      ["https://oc.example.com:8443", "oc.example.com:8443"],
      ["https://oc.example.com:8443", "oc.example.com"],
    ];
    for (const [url, entry] of cases) {
      await (
        await run(
          fakeIdp(),
          { url: url as string },
          { ctx: { allowedHosts: { [ISSUER]: [entry as string] } } },
        )
      ).call();
    }
  });

  test("an advertised issuer with a password is refused before the host check, and no error shows it", async () => {
    const issuer = "https://user:secret@idp.example.com/realms/csl";
    const fake = fakeIdp();
    fake.answers.discovery = () => jsonResponse(discoveryDocument({ issuer }));
    const t = await run(fake, undefined, {
      ctx: { allowedHosts: { [issuer]: ["other.example.com"] } },
    });
    const error = await rejection(t.call());
    // The discovery reader skips the entry, so no client is left.
    assert.strictEqual(error.code, "no-clients");
    assert.doesNotMatch(
      `${error.message} ${JSON.stringify(error.details)}`,
      /secret/,
    );
    assert.ok(!fake.calls.some((c) => c.url.includes("openid-configuration")));
  });

  test("an entry with the default port matches the URL with or without that port", async () => {
    const cases: [string, string][] = [
      ["https://oc.example.com", "oc.example.com:443"],
      ["https://oc.example.com:443", "oc.example.com:443"],
      ["https://oc.example.com:443", "OC.example.com:443"],
    ];
    for (const [url, entry] of cases) {
      await (
        await run(
          fakeIdp(),
          { url },
          { ctx: { allowedHosts: { [ISSUER]: [entry] } } },
        )
      ).call();
    }
  });

  test("an entry with port 80 matches an http URL with no port", async () => {
    await (
      await run(
        fakeIdp(),
        { url: "http://oc.example.com", allowHttp: true },
        { ctx: { allowedHosts: { [ISSUER]: ["oc.example.com:80"] } } },
      )
    ).call();
  });

  test("an entry with a port matches only that port", async () => {
    const cases: [string, string][] = [
      ["https://oc.example.com", "oc.example.com:8443"],
      ["https://oc.example.com:8443", "oc.example.com:443"],
      ["https://oc.example.com:8444", "oc.example.com:8443"],
    ];
    for (const [url, entry] of cases) {
      const t = await run(
        fakeIdp(),
        { url },
        { ctx: { allowedHosts: { [ISSUER]: [entry] } } },
      );
      assert.strictEqual(
        (await rejection(t.call())).code,
        "host-not-allowed",
        `${url} ${entry}`,
      );
    }
  });

  test("a wildcard entry matches the host of the component URL on a label boundary", async () => {
    await (
      await run(
        fakeIdp(),
        { url: "https://oc.example.com" },
        { ctx: { allowedHosts: { [ISSUER]: ["*.example.com:443"] } } },
      )
    ).call();
    const t = await run(
      fakeIdp(),
      { url: "https://oc.example.com" },
      { ctx: { allowedHosts: { [ISSUER]: ["*.oc.example.com"] } } },
    );
    assert.strictEqual(await code(t.call()), "host-not-allowed");
  });

  test("no allowedHosts gives host-not-allowed, with no browser and no token request", async () => {
    const fake = fakeIdp();
    const t = await run(fake, undefined, { ctx: { allowedHosts: undefined } });
    const error = await rejection(t.call());
    assert.strictEqual(error.code, "host-not-allowed");
    assert.deepStrictEqual(error.details, {
      host: "oc.example.com",
      issuer: ISSUER,
    });
    assert.strictEqual(t.opened.length, 0);
    assert.ok(
      !fake.calls.some((c) => new URL(c.url).pathname.endsWith("/token")),
    );
  });

  test("allowHttp does not skip the host check: host-not-allowed, with no browser and no token request", async () => {
    const issuer = "http://idp.example.com/realms/csl";
    const fake = fakeIdp();
    fake.answers.discovery = () => jsonResponse(discoveryDocument({ issuer }));
    const t = await run(
      fake,
      { url: "http://oc.example.com", key: KEY, allowHttp: true },
      { ctx: { allowedHosts: { [issuer]: ["other.example.com"] } } },
    );
    const error = await rejection(t.call());
    assert.strictEqual(error.code, "host-not-allowed");
    assert.deepStrictEqual(error.details, { host: "oc.example.com", issuer });
    assert.strictEqual(t.opened.length, 0);
    assert.ok(!t.events.some((e) => e.type === "login-url"));
    assert.ok(
      !fake.calls.some((c) => new URL(c.url).pathname.endsWith("/token")),
    );
  });

  test("allowedHosts with no entry for the issuer gives host-not-allowed, with no browser and no token request", async () => {
    const fake = fakeIdp();
    const t = await run(fake, undefined, {
      ctx: { allowedHosts: { "https://x.example": ["oc.example.com"] } },
    });
    const error = await rejection(t.call());
    assert.strictEqual(error.code, "host-not-allowed");
    assert.deepStrictEqual(error.details, {
      host: "oc.example.com",
      issuer: ISSUER,
    });
    assert.strictEqual(t.opened.length, 0);
    assert.ok(
      !fake.calls.some((c) => new URL(c.url).pathname.endsWith("/token")),
    );
  });

  test("login({ key }) with no allowedHosts gives host-not-allowed and no browser", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile(KEY, { issuer: ISSUER }));
    const fake = fakeIdp();
    const t = await run(
      fake,
      { key: KEY },
      { tokenDir, ctx: { allowedHosts: undefined } },
    );
    assert.strictEqual(await code(t.call()), "host-not-allowed");
    assert.strictEqual(t.opened.length, 0);
    assert.strictEqual(fake.calls.length, 0);
  });

  test("an issuer with an empty list allows no host", async () => {
    const t = await run(fakeIdp(), undefined, {
      ctx: { allowedHosts: { [ISSUER]: [] } },
    });
    assert.strictEqual(await code(t.call()), "host-not-allowed");
  });

  test("login({ key }) checks the stored host against allowedHosts of this call", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile(KEY, { issuer: ISSUER }));
    const t = await run(
      fakeIdp(),
      { key: KEY },
      { tokenDir, ctx: { allowedHosts: { [ISSUER]: ["nope.example.com"] } } },
    );
    assert.strictEqual(await code(t.call()), "host-not-allowed");
  });

  test("discovery-not-found, discovery-failed, no-clients, multiple-clients, client-not-found and unsupported-version", async () => {
    const cases: [AuthErrorCode, (f: Fake) => void, LoginInput?][] = [
      [
        "discovery-not-found",
        (f) => (f.answers.discovery = () => new Response("", { status: 404 })),
      ],
      [
        "discovery-failed",
        (f) => (f.answers.discovery = () => new Response("", { status: 503 })),
      ],
      [
        "no-clients",
        (f) =>
          (f.answers.discovery = () =>
            jsonResponse({ version: 1, clients: [] })),
      ],
      [
        "multiple-clients",
        (f) =>
          (f.answers.discovery = () =>
            jsonResponse({
              version: 1,
              clients: [
                { id: "a", issuer: ISSUER, client_id: "a" },
                { id: "b", issuer: ISSUER, client_id: "b" },
              ],
            })),
      ],
      [
        "client-not-found",
        () => undefined,
        { url: COMPONENT, key: KEY, discoveryClientId: "missing" },
      ],
      [
        "unsupported-version",
        (f) =>
          (f.answers.discovery = () =>
            jsonResponse({ version: 2, clients: [] })),
      ],
    ];
    for (const [expected, setup, input] of cases) {
      const fake = fakeIdp();
      setup(fake);
      assert.strictEqual(await code((await run(fake, input)).call()), expected);
    }
  });

  test("idp-request-failed: the OpenID configuration", async () => {
    const cases: [string, (f: Fake) => void, number | undefined][] = [
      [
        "status",
        (f) => (f.answers.config = () => new Response("", { status: 500 })),
        500,
      ],
      [
        "issuer differs",
        (f) =>
          (f.answers.config = () =>
            jsonResponse(openIdConfiguration({ issuer: "https://x.example" }))),
        200,
      ],
      [
        "no endpoints",
        (f) => (f.answers.config = () => jsonResponse({ issuer: ISSUER })),
        200,
      ],
      [
        "not JSON",
        (f) =>
          (f.answers.config = () => new Response("<html>", { status: 200 })),
        200,
      ],
    ];
    for (const [, setup, status] of cases) {
      const fake = fakeIdp();
      setup(fake);
      const error = await rejection((await run(fake)).call());
      assert.strictEqual(error.code, "idp-request-failed");
      assert.deepStrictEqual(error.details, {
        step: "openid-configuration",
        status,
      });
    }
  });

  test("idp-request-failed: the code exchange keeps the status and the OAuth error, and no response text", async () => {
    const cases: [() => Response, object][] = [
      [
        () =>
          jsonResponse(
            { error: "invalid_grant", error_description: "secret-text" },
            400,
          ),
        { step: "code-exchange", status: 400, error: "invalid_grant" },
      ],
      [
        () => new Response("boom secret-text", { status: 502 }),
        { step: "code-exchange", status: 502 },
      ],
      [
        () => jsonResponse({ nothing: true }),
        { step: "code-exchange", status: 200 },
      ],
      [
        () => jsonResponse({ error: "has spaces and text" }, 400),
        { step: "code-exchange", status: 400 },
      ],
    ];
    for (const [answer, details] of cases) {
      const fake = fakeIdp();
      fake.answers.token = answer;
      const error = await rejection((await run(fake)).call());
      assert.strictEqual(error.code, "idp-request-failed");
      assert.deepStrictEqual(error.details, details);
      assert.ok(
        !JSON.stringify({ m: error.message, d: error.details }).includes(
          "secret-text",
        ),
      );
    }
  });

  /** The error and its causes as text: message, name, stack and own properties. */
  const dumpOf = (error: unknown): string => {
    const seen: unknown[] = [];
    for (
      let e = error;
      e !== undefined && seen.length < 40;
      e = (e as Error)?.cause
    ) {
      const own = e as Error;
      seen.push(own.name, own.message, own.stack, Object.entries(own));
    }
    return JSON.stringify(seen);
  };

  test("a fetch error with the request data leaves no code and no verifier in the error", async () => {
    const leaky = () =>
      Object.assign(
        new TypeError(
          "fetch failed: code=SECRET-CODE&code_verifier=SECRET-VERIFIER",
        ),
        { body: "code=SECRET-CODE", code: "ECONNRESET" },
      );
    const fake = fakeIdp();
    fake.answers.token = () => {
      throw leaky();
    };
    const error = await rejection((await run(fake)).call());
    assert.strictEqual(error.code, "idp-request-failed");
    const dump = dumpOf(error);
    assert.ok(
      !dump.includes("SECRET-CODE") && !dump.includes("SECRET-VERIFIER"),
      dump,
    );
    assert.ok(String((error.cause as Error)?.message).includes("TypeError"));
  });

  test("a stream error with the request data leaves no secret in the error", async () => {
    const fake = fakeIdp();
    fake.answers.token = () =>
      new Response(
        new ReadableStream({
          start(controller) {
            controller.error(
              new Error("broken: code_verifier=SECRET-VERIFIER"),
            );
          },
        }),
      );
    const error = await rejection((await run(fake)).call());
    assert.strictEqual(error.code, "idp-request-failed");
    assert.ok(!dumpOf(error).includes("SECRET-VERIFIER"), dumpOf(error));
  });

  test("a fetch error at the OpenID configuration keeps no raw cause", async () => {
    const fake = fakeIdp();
    fake.answers.config = () => {
      throw Object.assign(new TypeError("failed: SECRET-URL-DATA"), {
        code: "ECONNRESET",
      });
    };
    const error = await rejection((await run(fake)).call());
    assert.strictEqual(error.code, "idp-request-failed");
    assert.ok(!dumpOf(error).includes("SECRET-URL-DATA"), dumpOf(error));
  });

  test("a huge expires_in gives a finite expiresAt, and the stored file stays valid", async () => {
    const fake = fakeIdp();
    fake.answers.token = () =>
      new Response(
        `{"access_token":${JSON.stringify(goodAccessToken())},"token_type":"Bearer","expires_in":1e308}`,
        { headers: { "content-type": "application/json" } },
      );
    const t = await run(fake);
    const result = await t.call();
    assert.ok(Number.isFinite(result.expiresAt));
    assert.ok(result.expiresAt > Date.now());
    assert.ok(
      result.expiresAt <= Date.now() + 10 * 365 * 24 * 3600 * 1000 + 1000,
    );
    const stored = readLogin(t.ctx, ownerOf(KEY).hash);
    assert.ok(
      stored.kind === "ok" && stored.file.tokens.expiresAt === result.expiresAt,
    );
  });

  test("a login stores the time it got the token, so the margin follows the token lifetime", async () => {
    const fake = fakeIdp();
    fake.answers.token = () =>
      new Response(
        `{"access_token":${JSON.stringify(goodAccessToken())},"token_type":"Bearer","expires_in":20}`,
        { headers: { "content-type": "application/json" } },
      );
    const t = await run(fake);
    const before = Date.now();
    const result = await t.call();
    const stored = readLogin(t.ctx, ownerOf(KEY).hash);
    assert.ok(stored.kind === "ok");
    const { obtainedAt } = stored.file.tokens;
    assert.ok(typeof obtainedAt === "number");
    assert.ok(obtainedAt >= before && obtainedAt <= Date.now());
    assert.strictEqual(result.expiresAt - obtainedAt, 20_000);
  });

  test("a stored file over the read limit stops the login before the browser opens and stays", async () => {
    const tokenDir = freshTokenDir();
    const { writeRaw } = await import("../helpers/store.ts");
    const content = `${JSON.stringify({ version: 9, key: KEY })}${" ".repeat(MAX_FILE_BYTES)}`;
    const file = writeRaw(tokenDir, KEY, content);
    const t = await run(fakeIdp(), undefined, { tokenDir });
    const error = await rejection(t.call());
    assert.strictEqual(error.code, "storage-failed");
    assert.strictEqual(
      (error.details as { systemCode?: string }).systemCode,
      "EFBIG",
    );
    assert.strictEqual(t.opened.length, 0);
    assert.strictEqual(readFileSync(file, "utf8"), content);
  });

  test("an OAuth error that is not a known label never reaches the error, from the token endpoint or the callback", async () => {
    const fake = fakeIdp();
    fake.answers.token = () =>
      jsonResponse({ error: "SECRET-CODE", error_description: "x" }, 400);
    const exchange = await rejection((await run(fake)).call());
    const redirect = await rejection(
      (
        await run(fakeIdp(), undefined, {
          browser: (url) => callback(url, { error: "SECRET-CODE" }),
        })
      ).call(),
    );
    for (const error of [exchange, redirect]) {
      const dump = `${dumpOf(error)}${JSON.stringify(toAuthErrorData(error))}`;
      assert.ok(!dump.includes("SECRET-CODE"), dump);
    }
    assert.deepStrictEqual(exchange.details, {
      step: "code-exchange",
      status: 400,
    });
    assert.deepStrictEqual(redirect.details, { error: "" });
  });

  test(
    "a file that is not safe to read stops the login before the browser opens",
    posixOnly,
    async () => {
      const tokenDir = freshTokenDir();
      const { writeRaw } = await import("../helpers/store.ts");
      chmodSync(writeRaw(tokenDir, KEY, "{}"), 0o666);
      const t = await run(fakeIdp(), undefined, { tokenDir });
      assert.strictEqual((await rejection(t.call())).code, "storage-unsafe");
      assert.strictEqual(t.opened.length, 0);
    },
  );

  test("idp-request-failed: a network error at the token endpoint", async () => {
    const fake = fakeIdp();
    fake.answers.token = () => {
      throw new TypeError("fetch failed");
    };
    const error = await rejection((await run(fake)).call());
    assert.deepStrictEqual(error.details, { step: "code-exchange" });
  });

  test("the error page for a network error does not say that the IdP refused the request", async () => {
    const fake = fakeIdp();
    fake.answers.token = () => {
      throw new TypeError("fetch failed");
    };
    let page: Promise<Response> | undefined;
    const t = await run(fake, undefined, {
      browser: async (url) => {
        page = callback(url, { code: "c" });
      },
    });
    await rejection(t.call());
    const html = await (await page)?.text();
    assert.ok(
      html?.includes("could not get the tokens from the identity provider"),
    );
    assert.ok(!html?.includes("did not accept"));
  });

  test("port-unavailable: no port of the range is free", async () => {
    const servers = [await occupy(), await occupy()];
    const [a, b] = servers.map(portOf);
    try {
      const t = await run(fakeIdp(), undefined, {
        internals: { ports: [a as number, b as number] },
      });
      const error = await rejection(t.call());
      assert.strictEqual(error.code, "port-unavailable");
      assert.deepStrictEqual(error.details, { ports: [a, b] });
      assert.strictEqual(t.opened.length, 0);
    } finally {
      for (const server of servers) server.close();
    }
  });

  test("port-unavailable: the fixed port of the host is in use", async () => {
    const taken = await occupy();
    const port = portOf(taken);
    try {
      const t = await run(fakeIdp(), { url: COMPONENT, key: KEY, port });
      const error = await rejection(t.call());
      assert.deepStrictEqual(error.details, { ports: [port] });
    } finally {
      taken.close();
    }
  });

  for (const port of [0, -1, 1.5, 65536, 70000, Number.NaN]) {
    test(`port-unavailable: the fixed port ${port} is not a port number`, async () => {
      const fake = fakeIdp();
      const t = await run(fake, { url: COMPONENT, key: KEY, port });
      const error = await rejection(t.call());
      assert.strictEqual(error.code, "port-unavailable");
      assert.deepStrictEqual(error.details, { ports: [port] });
      assert.strictEqual(fake.calls.length, 0);
    });
  }

  test("port-unavailable: the listener turns a listen error that throws into no free port", async () => {
    const t = await run(fakeIdp(), undefined, {
      internals: { ports: [70000] },
    });
    const error = await rejection(t.call());
    assert.deepStrictEqual(error.details, { ports: [70000] });
  });

  for (const port of [0, -1, 1.5, 70000]) {
    test(`port-unavailable: the stored port ${port} is not a port number, and the other calls ignore it`, async () => {
      const tokenDir = freshTokenDir();
      await saveLogin(
        { tokenDir },
        loginFile(KEY, {
          issuer: ISSUER,
          acceptedAudiences: [AUDIENCE],
          port,
        }),
      );
      const t = await run(fakeIdp(), { key: KEY }, { tokenDir });
      const error = await rejection(t.call());
      assert.strictEqual(error.code, "port-unavailable");
      assert.deepStrictEqual(error.details, { ports: [port] });
      const listed = await listLoginsWith({}, t.ctx, FAST);
      assert.deepStrictEqual(
        listed.logins.map((l) => l.key),
        [KEY],
      );
      const token = await getAccessTokenCore(
        { key: KEY, targetUrl: "http://localhost" },
        t.ctx,
        FAST,
      );
      assert.ok(token.accessToken.length > 0);
    });
  }

  test("login-required: a stored URL is not an http or https URL", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin(
      { tokenDir },
      loginFile(KEY, { issuer: ISSUER, tokenEndpoint: "file:///etc/passwd" }),
    );
    const t = await run(fakeIdp(), { key: KEY }, { tokenDir });
    const error = await rejection(t.call());
    assert.strictEqual(error.code, "login-required");
    assert.deepStrictEqual(error.details, {
      key: KEY,
      reason: "no-stored-data",
    });
    assert.strictEqual(t.opened.length, 0);
  });

  test("login-required: a stored revocation endpoint is not an http or https URL", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin(
      { tokenDir },
      loginFile(KEY, {
        issuer: ISSUER,
        revocationEndpoint: "file:///etc/passwd",
      }),
    );
    const t = await run(fakeIdp(), { key: KEY }, { tokenDir });
    const error = await rejection(t.call());
    assert.strictEqual(error.code, "login-required");
    assert.deepStrictEqual(error.details, {
      key: KEY,
      reason: "no-stored-data",
    });
    assert.strictEqual(t.opened.length, 0);
  });

  test("login-timeout: the user does not finish in time", async () => {
    const t = await run(fakeIdp(), undefined, {
      browser: () => Promise.resolve(),
      internals: { loginTimeoutMs: 30 },
    });
    const error = await rejection(t.call());
    assert.strictEqual(error.code, "login-timeout");
    assert.deepStrictEqual(error.details, { timeoutMs: 30 });
  });

  test("login-cancelled: the IdP returns an error to the redirect", async () => {
    const t = await run(fakeIdp(), undefined, {
      browser: (url) =>
        callback(url, {
          error: "access_denied",
          error_description: "The user said no",
        }),
    });
    const error = await rejection(t.call());
    assert.strictEqual(error.code, "login-cancelled");
    assert.deepStrictEqual(error.details, {
      error: "access_denied",
      errorDescription: "The user said no",
    });
  });

  test("login-cancelled: a callback with the state but no code", async () => {
    const t = await run(fakeIdp(), undefined, {
      browser: (url) => callback(url, {}),
    });
    assert.strictEqual(await code(t.call()), "login-cancelled");
  });

  test("aborted: the host cancels while the login waits for the callback", async () => {
    const controller = new AbortController();
    const t = await run(fakeIdp(), undefined, {
      ctx: { signal: controller.signal },
      browser: () => {
        controller.abort();
        return Promise.resolve();
      },
    });
    assert.strictEqual(await code(t.call()), "aborted");
  });

  test("aborted: the signal is already aborted", async () => {
    const fake = fakeIdp();
    const t = await run(fake, undefined, {
      ctx: { signal: AbortSignal.abort() },
    });
    assert.strictEqual(await code(t.call()), "aborted");
    assert.strictEqual(fake.calls.length, 0);
  });

  test("the listener is closed after each outcome, so the port is free again", async () => {
    const t = await run(fakeIdp(), undefined, {
      browser: (url) => callback(url, { error: "access_denied" }),
    });
    await rejection(t.call());
    const port = new URL(
      (t.opened[0] as URL).searchParams.get("redirect_uri") ?? "",
    ).port;
    const taken = await occupy(Number(port));
    taken.close();
  });

  test("login-required: the key has no stored data", async () => {
    const t = await run(fakeIdp(), { key: "unknown" });
    const error = await rejection(t.call());
    assert.strictEqual(error.code, "login-required");
    assert.deepStrictEqual(error.details, {
      key: "unknown",
      reason: "no-stored-data",
    });
  });

  test("lock-timeout: another process holds the lock of the key when the token is stored", async () => {
    const tokenDir = freshTokenDir();
    const t = await run(fakeIdp(), undefined, { tokenDir });
    let release!: () => void;
    const held = new Promise<void>((r) => (release = r));
    const holder = withLoginLock({ tokenDir }, ownerOf(KEY), () => held, FAST);
    try {
      await new Promise<void>((resolve) => setImmediate(resolve));
      const error = await rejection(t.call());
      assert.strictEqual(error.code, "lock-timeout");
      assert.deepStrictEqual(error.details, { key: KEY, timeoutMs: 200 });
    } finally {
      release();
      await holder;
    }
  });

  test("storage-failed: the token directory is a regular file", async () => {
    const tokenDir = freshTokenDir();
    mkdirSync(dirname(tokenDir), { recursive: true });
    writeFileSync(tokenDir, "not a directory");
    const t = await run(fakeIdp(), undefined, { tokenDir });
    assert.strictEqual(await code(t.call()), "storage-failed");
  });

  test(
    "storage-unsafe: the token directory is writable by others",
    posixOnly,
    async () => {
      const tokenDir = freshTokenDir();
      mkdirSync(tokenDir, { recursive: true });
      chmodSync(tokenDir, 0o777);
      const t = await run(fakeIdp(), undefined, { tokenDir });
      assert.strictEqual(await code(t.call()), "storage-unsafe");
    },
  );
});

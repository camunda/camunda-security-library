/**
 * The login against a real Keycloak (26.4, in a container) and a mock component. The browser step
 * is a set of HTTP requests to the login form of Keycloak. The test needs Docker. Run it with
 * `npm run test:integration`.
 */
import assert from "node:assert";
import { after, before, describe, test } from "node:test";
import type { AuthContext } from "../../src/context.ts";
import { isAuthError } from "../../src/errors.ts";
import { getAccessTokenCore } from "../../src/services/get-access-token.ts";
import { type LoginInternals, loginWith } from "../../src/services/login.ts";
import { ownerOf, readLogin } from "../../src/store/index.ts";
import type { LoginInput, LoginResult } from "../../src/types.ts";
import { freshTokenDir } from "../helpers/store.ts";
import { CLIENT_ID, type Keycloak, signIn, startKeycloak } from "./keycloak.ts";
import { type MockComponent, startMockComponent } from "./mock-component.ts";

/** Port 0: the listener takes any free port, not the range of the package. */
const TEST_PORTS: LoginInternals = { ports: [0] };

describe("login with Keycloak", { timeout: 300_000 }, () => {
  let keycloak: Keycloak;
  let component: MockComponent;

  before(async () => {
    keycloak = await startKeycloak();
    component = await startMockComponent(keycloak.issuer, CLIENT_ID);
  });

  after(async () => {
    await component?.close();
    keycloak?.stop();
  });

  interface Run {
    ctx: AuthContext;
    opened: URL[];
    result: LoginResult;
  }

  /**
   * Log in, with the browser step done by `signIn`. A failure of that step ends the login at once,
   * and the test fails with that failure, not with a timeout.
   *
   * @param browserStatus the status that the loopback page must answer: 200 after a good login.
   */
  async function login(
    input: LoginInput,
    expected: { browserStatus: number; tokenDir?: string } = {
      browserStatus: 200,
    },
  ): Promise<Run> {
    const controller = new AbortController();
    const opened: URL[] = [];
    let browser: Promise<number | undefined> = Promise.resolve(undefined);
    let failure: unknown;
    const ctx: AuthContext = {
      tokenDir: expected.tokenDir ?? freshTokenDir(),
      signal: controller.signal,
      // The login fails closed without a host list. The mock component and the target of the
      // tests run on the loopback host.
      allowedHosts: { [keycloak.issuer]: ["127.0.0.1", "localhost"] },
      openUrl: (url) => {
        opened.push(new URL(url));
        // The status is checked below, outside of any handler that could swallow a failure.
        browser = signIn(url).catch((error: unknown) => {
          failure = error;
          controller.abort();
          return undefined;
        });
      },
    };
    let result: LoginResult;
    try {
      result = await loginWith(input, ctx, TEST_PORTS);
    } catch (error) {
      const status = await browser;
      if (failure !== undefined) {
        throw failure;
      }
      // The check comes first, so a wrong browser status is never hidden by the login error.
      assert.strictEqual(status, expected.browserStatus);
      throw error;
    }
    assert.strictEqual(await browser, expected.browserStatus);
    return { ctx, opened, result };
  }

  const callApi = async (accessToken: string) =>
    fetch(`${component.url}/api`, {
      headers: { authorization: `Bearer ${accessToken}` },
    });

  test("logs in with only the advertised values, and the component accepts the token", async () => {
    const { ctx, opened, result } = await login({
      url: component.url,
      key: "kc",
    });

    assert.strictEqual(result.key, "kc");
    assert.strictEqual(result.identity.username, "alice");
    assert.strictEqual(result.identity.issuer, keycloak.issuer);
    const query = opened[0]?.searchParams;
    assert.strictEqual(query?.get("clusterid"), "cluster-7");
    assert.strictEqual(query?.get("scope"), "openid profile email camunda-api");
    assert.strictEqual(query?.get("code_challenge_method"), "S256");
    const stored = readLogin(ctx, ownerOf("kc").hash);
    assert.ok(
      stored.kind === "ok" && stored.file.tokens.refreshToken !== undefined,
    );
    if (stored.kind === "ok") {
      const { accessToken } = stored.file.tokens;
      assert.strictEqual((await callApi(accessToken)).status, 200);
      // The mock component checks the signature: a changed token is refused.
      const [head, body, signature = ""] = accessToken.split(".");
      const forged = `${head}.${body}.${signature.slice(0, -4)}AAAA`;
      assert.strictEqual((await callApi(forged)).status, 401);
    }
  });

  test("the refresh at Keycloak, with no request parameters, gives a token that the component accepts", async () => {
    const { ctx } = await login({ url: component.url, key: "kc-refresh" });
    const before = readLogin(ctx, ownerOf("kc-refresh").hash);
    assert.ok(before.kind === "ok");
    // A clock ten minutes ahead makes the stored token expired. The token itself stays valid.
    const refreshed = await getAccessTokenCore(
      { key: "kc-refresh", targetUrl: "http://localhost" },
      { ...ctx, now: () => Date.now() + 10 * 60_000 },
    );
    assert.notStrictEqual(
      refreshed.accessToken,
      before.kind === "ok" ? before.file.tokens.accessToken : "",
    );
    assert.strictEqual((await callApi(refreshed.accessToken)).status, 200);
  });

  test("a scope without the API audience gives token-mismatch audience-mismatch", async () => {
    const saved = component.authorizationRequest;
    component.authorizationRequest = { scope: "openid profile email" };
    const tokenDir = freshTokenDir();
    try {
      await assert.rejects(
        login(
          { url: component.url, key: "kc-bad" },
          // The login failed, so the browser gets the error page.
          { browserStatus: 400, tokenDir },
        ),
        (error) => {
          assert.ok(isAuthError(error) && error.code === "token-mismatch");
          assert.strictEqual(error.details.reason, "audience-mismatch");
          return true;
        },
      );
      assert.strictEqual(
        readLogin({ tokenDir }, ownerOf("kc-bad").hash).kind,
        "missing",
      );
    } finally {
      component.authorizationRequest = saved;
    }
  });
});

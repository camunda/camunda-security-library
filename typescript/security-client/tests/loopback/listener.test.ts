import assert from "node:assert";
import { createServer, request, type Server } from "node:http";
import { connect } from "node:net";
import { describe, test } from "node:test";
import { isAuthError } from "../../src/errors.ts";
import { startListener } from "../../src/loopback/listener.ts";
import { CONTENT_SECURITY_POLICY } from "../../src/loopback/pages.ts";

const STATE = "state-1";

/** Send a raw request line, so that a request target is not changed by an HTTP client. */
function rawRequest(port: number, target: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = connect(port, "127.0.0.1", () => {
      socket.write(`GET ${target} HTTP/1.1\r\nhost: 127.0.0.1\r\n\r\n`);
    });
    let text = "";
    socket.on("data", (chunk) => {
      text += chunk.toString("utf8");
    });
    socket.on("close", () => resolve(text));
    socket.on("error", reject);
  });
}

describe("loopback listener", { timeout: 10_000 }, () => {
  test("a server error after the bind rejects failure, closes the server and does not throw", async () => {
    let server: Server | undefined;
    const listener = await startListener([0], STATE, (handler) => {
      server = createServer(handler);
      return server;
    });
    assert.ok(listener && server);
    const uncaught: unknown[] = [];
    const record = (e: unknown) => uncaught.push(e);
    process.on("uncaughtException", record);
    try {
      server.emit("error", new Error("accept failed"));
      await assert.rejects(listener.failure, { code: "port-unavailable" });
      assert.strictEqual(server.listening, false);
      assert.deepStrictEqual(uncaught, []);
    } finally {
      process.off("uncaughtException", record);
      await listener.close();
    }
  });

  test("a server error after the bind is the cause of the failure, without its message", async () => {
    let server: Server | undefined;
    const listener = await startListener([0], STATE, (handler) => {
      server = createServer(handler);
      return server;
    });
    assert.ok(listener && server);
    try {
      const error = Object.assign(new Error("secret text"), {
        code: "ECONNRESET",
      });
      server.emit("error", error);
      await assert.rejects(listener.failure, (e) => {
        assert.ok(isAuthError(e));
        assert.ok(e.cause instanceof Error);
        assert.strictEqual(e.cause.message, "Error ECONNRESET");
        return true;
      });
    } finally {
      await listener.close();
    }
  });

  test("a request target that is not a URL gets 404 and the login goes on", async () => {
    const listener = await startListener([0], STATE);
    assert.ok(listener);
    try {
      for (const target of ["//", "//x:y@", "http://"]) {
        const text = await rawRequest(listener.port, target);
        assert.match(text, /^HTTP\/1\.1 404 /, target);
      }
      // The accepted callback is held until the login knows the outcome.
      const held = request({
        host: "127.0.0.1",
        port: listener.port,
        path: `/callback?state=${STATE}&code=abc`,
      });
      held.on("error", () => undefined);
      held.end();
      assert.deepStrictEqual(await listener.result, {
        kind: "code",
        code: "abc",
      });
    } finally {
      await listener.close();
    }
  });

  test("respond settles when the browser closed the held connection", async () => {
    const listener = await startListener([0], STATE);
    assert.ok(listener);
    try {
      const client = request({
        host: "127.0.0.1",
        port: listener.port,
        path: `/callback?state=${STATE}&code=abc`,
      });
      client.on("error", () => undefined);
      client.end();
      await listener.result;
      const closed = new Promise((resolve) => client.once("close", resolve));
      client.destroy();
      await closed;
      // A round trip after the close: the server has handled the close of the first connection.
      assert.match(
        await rawRequest(listener.port, "/callback"),
        /^HTTP\/1\.1 410 /,
      );
      await listener.respond({ ok: true });
    } finally {
      await listener.close();
    }
  });

  const HOSTILE = "<script>alert(1)</script><img src=x onerror=alert(1)>";

  /** Start a listener, run `body`, and close the listener. */
  async function withListener(
    body: (
      listener: NonNullable<Awaited<ReturnType<typeof startListener>>>,
      url: (query: string) => string,
    ) => Promise<void>,
  ): Promise<void> {
    const listener = await startListener([0], STATE);
    assert.ok(listener);
    try {
      await body(
        listener,
        (query) => `http://127.0.0.1:${listener.port}/callback?${query}`,
      );
    } finally {
      await listener.close();
    }
  }

  /** True if the promise has not settled yet. It also sees a promise that settled before. */
  const pending = async (promise: Promise<unknown>): Promise<boolean> => {
    const marker = Symbol("pending");
    return (await Promise.race([promise, Promise.resolve(marker)])) === marker;
  };

  const assertSafeHeaders = (response: Response): void => {
    assert.strictEqual(
      response.headers.get("content-security-policy"),
      CONTENT_SECURITY_POLICY,
    );
    assert.strictEqual(
      response.headers.get("x-content-type-options"),
      "nosniff",
    );
    assert.strictEqual(response.headers.get("x-frame-options"), "DENY");
  };

  test("HTML in error_description with the right state is shown escaped", async () => {
    await withListener(async (listener, url) => {
      const response = await fetch(
        url(
          `state=${STATE}&error=server_error&error_description=${encodeURIComponent(HOSTILE)}`,
        ),
      );
      const body = await response.text();
      assert.strictEqual(response.status, 400);
      assert.ok(body.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));
      assert.ok(body.includes("Reason"));
      assert.doesNotMatch(body, /<script|<img/i);
      assertSafeHeaders(response);
      assert.strictEqual((await listener.result).kind, "error");
    });
  });

  test("a wrong or missing state gets the generic page, with no text of the IdP, and the login goes on", async () => {
    await withListener(async (listener, url) => {
      for (const query of [
        `state=wrong&error=server_error&error_description=${encodeURIComponent(HOSTILE)}`,
        `error=server_error&error_description=secret-text`,
        `state=wrong&code=abc`,
      ]) {
        const response = await fetch(url(query));
        const body = await response.text();
        assert.strictEqual(response.status, 400, query);
        assert.ok(body.includes("Login failed"));
        assert.doesNotMatch(body, /Message from the identity provider|Reason/);
        assert.doesNotMatch(body, /alert|secret-text|server_error/);
        assertSafeHeaders(response);
      }
      assert.ok(await pending(listener.result), "the listener did not settle");
      const held = fetch(url(`state=${STATE}&code=abc`));
      assert.deepStrictEqual(await listener.result, {
        kind: "code",
        code: "abc",
      });
      await listener.respond({ ok: true });
      assert.strictEqual((await held).status, 200);
    });
  });

  test("access_denied with the right state gets the cancel page", async () => {
    await withListener(async (listener, url) => {
      const response = await fetch(
        url(`state=${STATE}&error=access_denied&error_description=no`),
      );
      const body = await response.text();
      assert.strictEqual(response.status, 400);
      assert.ok(body.includes("Login cancelled"));
      assert.doesNotMatch(body, /Message from the identity provider/);
      assertSafeHeaders(response);
      assert.strictEqual((await listener.result).kind, "error");
    });
  });

  test("another path gets 404 with the not-found page, and the login goes on", async () => {
    await withListener(async (listener) => {
      for (const path of ["/", "/favicon.ico", "/other?state=state-1&code=x"]) {
        const response = await fetch(
          `http://127.0.0.1:${listener.port}${path}`,
        );
        assert.strictEqual(response.status, 404, path);
        assert.ok((await response.text()).includes("Not found"));
        assertSafeHeaders(response);
      }
      assert.ok(await pending(listener.result));
    });
  });

  test("a callback after the accepted one gets 410 with a neutral page, not a failure", async () => {
    await withListener(async (listener, url) => {
      const held = fetch(url(`state=${STATE}&code=abc`));
      await listener.result;
      const second = await fetch(url(`state=${STATE}&code=abc`));
      const body = await second.text();
      assert.strictEqual(second.status, 410);
      assert.ok(body.includes("Login already handled"));
      assert.doesNotMatch(body, /Login failed/);
      assertSafeHeaders(second);
      await listener.respond({ ok: true });
      await held;
    });
  });

  test("a callback with the right state and no code says that the code is missing", async () => {
    await withListener(async (listener, url) => {
      const response = await fetch(url(`state=${STATE}`));
      const body = await response.text();
      assert.strictEqual(response.status, 400);
      assert.ok(body.includes("had no authorization code"));
      assert.doesNotMatch(body, /refused/);
      assert.deepStrictEqual(await listener.result, {
        kind: "error",
        error: "invalid_request",
      });
    });
  });

  test("format characters such as a bidi override are removed from the IdP text", async () => {
    await withListener(async (listener, url) => {
      const text = "ab\u202Ecd\u200Bef\u0007gh";
      const response = await fetch(
        url(
          `state=${STATE}&error=server_error&error_description=${encodeURIComponent(text)}`,
        ),
      );
      assert.ok((await response.text()).includes("abcdefgh"));
      assert.deepStrictEqual(await listener.result, {
        kind: "error",
        error: "server_error",
        errorDescription: "abcdefgh",
      });
    });
  });

  test("respond gives the success page with the details, escaped", async () => {
    await withListener(async (listener, url) => {
      const held = fetch(url(`state=${STATE}&code=abc`));
      await listener.result;
      await listener.respond({
        ok: true,
        component: "https://oc.example.com",
        user: HOSTILE,
      });
      const response = await held;
      const body = await response.text();
      assert.strictEqual(response.status, 200);
      assert.ok(body.includes("https://oc.example.com"));
      assert.ok(body.includes("&lt;script&gt;"));
      assert.doesNotMatch(body, /<script|<img/i);
      assertSafeHeaders(response);
    });
  });

  test("respond gives the failure page with the reason", async () => {
    await withListener(async (listener, url) => {
      const held = fetch(url(`state=${STATE}&code=abc`));
      await listener.result;
      await listener.respond({ ok: false, reason: "The token is not valid." });
      const response = await held;
      assert.strictEqual(response.status, 400);
      assert.ok((await response.text()).includes("The token is not valid."));
    });
  });

  test("close gives a held answer the failure page", async () => {
    const listener = await startListener([0], STATE);
    assert.ok(listener);
    const held = fetch(
      `http://127.0.0.1:${listener.port}/callback?state=${STATE}&code=abc`,
    );
    await listener.result;
    await listener.close();
    const response = await held;
    assert.strictEqual(response.status, 400);
    assert.ok((await response.text()).includes("Login failed"));
  });
});

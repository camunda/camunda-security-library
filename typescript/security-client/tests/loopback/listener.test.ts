import assert from "node:assert";
import { createServer, request, type Server } from "node:http";
import { connect } from "node:net";
import { describe, test } from "node:test";
import { isAuthError } from "../../src/errors.ts";
import { startListener } from "../../src/loopback/listener.ts";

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
      await listener.respond(true);
    } finally {
      await listener.close();
    }
  });
});

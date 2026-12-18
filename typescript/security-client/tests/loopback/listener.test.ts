import assert from "node:assert";
import { request } from "node:http";
import { connect } from "node:net";
import { describe, test } from "node:test";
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
});

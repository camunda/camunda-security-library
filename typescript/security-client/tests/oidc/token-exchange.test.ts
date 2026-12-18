import assert from "node:assert";
import { describe, test } from "node:test";
import { isAuthError } from "../../src/errors.ts";
import { exchangeCode } from "../../src/oidc/token-exchange.ts";

const EXCHANGE = {
  tokenEndpoint: "https://idp.example/token",
  clientId: "c",
  code: "code",
  verifier: "v",
  redirectUri: "http://127.0.0.1:1/callback",
};

/** Headers arrive at once. The body never ends. */
const stalled = (status: number) =>
  (() =>
    Promise.resolve(
      new Response(new ReadableStream({ start: () => undefined }), { status }),
    )) as typeof fetch;

describe("exchangeCode: cancel during the body read", () => {
  for (const status of [200, 400]) {
    test(`a stalled body with the status ${status} ends with aborted when the host cancels`, async () => {
      const controller = new AbortController();
      const pending = exchangeCode(
        EXCHANGE,
        { fetch: stalled(status), signal: controller.signal },
        60_000,
      );
      // The headers have arrived when the macrotask runs, so the cancel comes during the read.
      await new Promise((resolve) => setImmediate(resolve));
      controller.abort();
      await assert.rejects(
        pending,
        (error) => isAuthError(error) && error.code === "aborted",
      );
    });
  }

  for (const status of [500, 503, 429]) {
    test(`a cancel as an answer with the status ${status} arrives gives aborted`, async () => {
      const controller = new AbortController();
      const cancelling = (() => {
        controller.abort();
        return Promise.resolve(new Response("", { status }));
      }) as typeof fetch;
      await assert.rejects(
        exchangeCode(
          EXCHANGE,
          { fetch: cancelling, signal: controller.signal },
          60_000,
        ),
        (error) => isAuthError(error) && error.code === "aborted",
      );
    });
  }
});

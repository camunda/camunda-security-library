import assert from "node:assert";
import { describe, test } from "node:test";
import { isAuthError } from "../../src/errors.ts";
import { MAX_BODY_BYTES } from "../../src/internal/http.ts";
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

describe("exchangeCode: cancel and an oversized answer", () => {
  for (const [name, make] of [
    [
      "a declared content-length",
      (): Response =>
        new Response("{}", {
          status: 200,
          headers: { "content-length": String(1024 * 1024 + 1) },
        }),
    ],
    [
      "a stream",
      (): Response =>
        new Response(new Uint8Array(1024 * 1024 + 1), { status: 200 }),
    ],
  ] as const) {
    test(`a cancel wins over the size error of ${name}`, async () => {
      const controller = new AbortController();
      const oversized = (() => {
        // The host cancels while the answer arrives.
        controller.abort();
        return Promise.resolve(make());
      }) as typeof fetch;
      await assert.rejects(
        exchangeCode(
          EXCHANGE,
          { fetch: oversized, signal: controller.signal },
          60_000,
        ),
        (error) => isAuthError(error) && error.code === "aborted",
      );
    });
  }

  test("an oversized answer with no cancel gives idp-request-failed", async () => {
    const oversized = (() =>
      Promise.resolve(
        new Response(new Uint8Array(1024 * 1024 + 1), { status: 200 }),
      )) as typeof fetch;
    await assert.rejects(
      exchangeCode(EXCHANGE, { fetch: oversized }, 60_000),
      (error) => isAuthError(error) && error.code === "idp-request-failed",
    );
  });
});

describe("exchangeCode: the time of issue", () => {
  test("a slow answer does not make the token live longer: the time is read before the request", async () => {
    let now = 1_000_000;
    const slow = (() => {
      // The endpoint needs 30 s to answer.
      now += 30_000;
      return Promise.resolve(
        Response.json({
          access_token: "a",
          token_type: "Bearer",
          expires_in: 60,
        }),
      );
    }) as typeof fetch;
    const tokens = await exchangeCode(
      EXCHANGE,
      { fetch: slow, now: () => now },
      60_000,
    );
    assert.strictEqual(tokens.obtainedAt, 1_000_000);
    assert.strictEqual(tokens.expiresAt, 1_000_000 + 60_000);
  });
});

describe("exchangeCode: a body that is not usable", () => {
  for (const status of [200, 400]) {
    test(`a body that cannot be read, with the status ${status}, gives idp-request-failed with a safe cause`, async () => {
      const broken = (() =>
        Promise.resolve(
          new Response(
            new ReadableStream({
              start: (c) => c.error(new Error("secret-body-text")),
            }),
            { status },
          ),
        )) as typeof fetch;
      await assert.rejects(
        exchangeCode(EXCHANGE, { fetch: broken }, 1000),
        (error) => {
          assert.ok(isAuthError(error) && error.code === "idp-request-failed");
          assert.strictEqual(error.details.status, status);
          assert.match(error.message, /cannot be read/);
          assert.doesNotMatch(String(error.cause), /secret/);
          return true;
        },
      );
    });

    test(`a body that is too large, with the status ${status}, gives idp-request-failed`, async () => {
      const large = (() =>
        Promise.resolve(
          new Response("x".repeat(MAX_BODY_BYTES + 1), { status }),
        )) as typeof fetch;
      await assert.rejects(
        exchangeCode(EXCHANGE, { fetch: large }, 1000),
        (error) => {
          assert.ok(isAuthError(error) && error.code === "idp-request-failed");
          assert.match(error.message, /too large/);
          assert.strictEqual(error.details.status, status);
          return true;
        },
      );
    });
  }
});

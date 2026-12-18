import assert from "node:assert";
import { describe, test } from "node:test";
import { isAuthError } from "../../src/errors.ts";
import {
  getJson,
  type JsonFailure,
  MAX_BODY_BYTES,
} from "../../src/internal/http.ts";
import { jsonResponse } from "../helpers/fake-fetch.ts";

const URL_OF_DOCUMENT = "https://idp.example/doc";
/** A `fetch` that ignores its signal and never answers. */
const hanging = (() => new Promise<Response>(() => undefined)) as typeof fetch;
/** Headers arrive at once. The body never ends. */
const stalledBody = (() =>
  Promise.resolve(
    new Response(new ReadableStream({ start: () => undefined })),
  )) as typeof fetch;

class Failed extends Error {
  failure: JsonFailure;
  constructor(failure: JsonFailure) {
    super("failed");
    this.failure = failure;
  }
}
const fail = (failure: JsonFailure): Error => new Failed(failure);

async function outcome(
  fetchFn: typeof fetch,
  extra: { signal?: AbortSignal; timeoutMs?: number } = {},
): Promise<unknown> {
  try {
    const { body } = await getJson(
      URL_OF_DOCUMENT,
      { fetch: fetchFn, ...(extra.signal ? { signal: extra.signal } : {}) },
      extra.timeoutMs ?? 1000,
      fail,
    );
    return body;
  } catch (error) {
    if (error instanceof Failed) {
      return error.failure;
    }
    assert.ok(isAuthError(error), String(error));
    return error.code;
  }
}

describe("getJson", () => {
  test("gives the parsed document and sends no redirect and no Authorization", async () => {
    let init: RequestInit | undefined;
    const fetchFn = ((_: unknown, i?: RequestInit) => {
      init = i;
      return Promise.resolve(jsonResponse({ a: 1 }));
    }) as typeof fetch;
    assert.deepStrictEqual(await outcome(fetchFn), { a: 1 });
    assert.strictEqual(init?.redirect, "error");
    assert.deepStrictEqual(init?.headers, { accept: "application/json" });
  });

  test("a failed request gives kind request with a safe cause", async () => {
    const result = (await outcome((() =>
      Promise.reject(
        new TypeError("secret-request-data"),
      )) as typeof fetch)) as JsonFailure;
    assert.strictEqual(result.kind, "request");
    assert.ok(result.kind === "request");
    assert.doesNotMatch(String(result.cause), /secret/);
  });

  test("a status that is not 2xx gives kind status", async () => {
    for (const status of [404, 500, 302]) {
      assert.deepStrictEqual(
        await outcome((() =>
          Promise.resolve(new Response("", { status }))) as typeof fetch),
        { kind: "status", status },
      );
    }
  });

  test("a body that cannot be read gives kind unreadable with a safe cause", async () => {
    const broken = (() =>
      Promise.resolve(
        new Response(
          new ReadableStream({
            start: (c) => c.error(new Error("secret-body-text")),
          }),
        ),
      )) as typeof fetch;
    const result = (await outcome(broken)) as JsonFailure;
    assert.ok(result.kind === "unreadable");
    assert.strictEqual(result.status, 200);
    assert.doesNotMatch(String(result.cause), /secret/);
  });

  test("a body over the limit gives kind too-large", async () => {
    assert.deepStrictEqual(
      await outcome((() =>
        Promise.resolve(
          new Response("x".repeat(MAX_BODY_BYTES + 1)),
        )) as typeof fetch),
      { kind: "too-large", status: 200 },
    );
  });

  test("a body that is not JSON gives kind not-json and holds no text", async () => {
    const result = await outcome((() =>
      Promise.resolve(new Response("secret-text"))) as typeof fetch);
    assert.deepStrictEqual(result, { kind: "not-json", status: 200 });
  });

  test("a fetch that ignores the signal ends with kind request at the time limit", async () => {
    const result = (await outcome(hanging, { timeoutMs: 20 })) as JsonFailure;
    assert.strictEqual(result.kind, "request");
  });

  test("a fetch that ignores the signal ends with aborted when the host cancels", async () => {
    const controller = new AbortController();
    const pending = outcome(hanging, {
      signal: controller.signal,
      timeoutMs: 60_000,
    });
    controller.abort();
    assert.strictEqual(await pending, "aborted");
  });

  test("a stalled body ends with kind unreadable at the time limit", async () => {
    const result = (await outcome(stalledBody, {
      timeoutMs: 20,
    })) as JsonFailure;
    assert.strictEqual(result.kind, "unreadable");
  });

  test("a stalled body ends with aborted when the host cancels", async () => {
    const controller = new AbortController();
    const pending = outcome(stalledBody, {
      signal: controller.signal,
      timeoutMs: 60_000,
    });
    queueMicrotask(() => controller.abort());
    assert.strictEqual(await pending, "aborted");
  });

  test("a cancel between the body read and the parse gives aborted, not not-json", async () => {
    const controller = new AbortController();
    const host = controller.signal;
    // The cancel fires on the first read of `host.aborted` after the last chunk is pulled. That
    // read is the check at the end of the body read, so the cancel lands in the gap before
    // `getJson` resumes. No count of reads is used, because it differs between Node versions.
    let bodyDone = false;
    let cancelQueued = false;
    let pulls = 0;
    const realAborted = Object.getOwnPropertyDescriptor(
      AbortSignal.prototype,
      "aborted",
    )?.get;
    Object.defineProperty(host, "aborted", {
      get() {
        const value = realAborted?.call(host) as boolean;
        if (bodyDone && !cancelQueued) {
          cancelQueued = true;
          queueMicrotask(() => controller.abort());
        }
        return value;
      },
    });
    const fetchFn = (() =>
      Promise.resolve(
        new Response(
          new ReadableStream({
            // The 1st pull gives the chunk. The 2nd pull comes when the reader took it and
            // asks for more: the stream ends there.
            pull(c) {
              if (pulls === 0) {
                c.enqueue(new TextEncoder().encode("{not json"));
              } else {
                c.close();
                bodyDone = true;
              }
              pulls += 1;
            },
          }),
        ),
      )) as typeof fetch;
    assert.strictEqual(await outcome(fetchFn, { signal: host }), "aborted");
    assert.ok(cancelQueued);
  });

  test("a cancel before the call gives aborted and sends no request", async () => {
    const controller = new AbortController();
    controller.abort();
    let calls = 0;
    const counting = (() => {
      calls += 1;
      return Promise.resolve(jsonResponse({}));
    }) as typeof fetch;
    assert.strictEqual(
      await outcome(counting, { signal: controller.signal }),
      "aborted",
    );
    assert.strictEqual(calls, 0);
  });

  test("a cancel that comes with an error status wins over the status", async () => {
    const controller = new AbortController();
    const cancelling = (() => {
      controller.abort();
      return Promise.resolve(new Response("", { status: 500 }));
    }) as typeof fetch;
    assert.strictEqual(
      await outcome(cancelling, { signal: controller.signal }),
      "aborted",
    );
  });
});

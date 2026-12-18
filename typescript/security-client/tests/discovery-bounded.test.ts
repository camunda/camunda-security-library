import assert from "node:assert";
import { describe, mock, test } from "node:test";
import { discoverClient } from "../src/discovery/index.ts";
import { isAuthError } from "../src/errors.ts";

const URL_OF_COMPONENT = "https://oc.example.com";
const hanging = (() => new Promise<Response>(() => undefined)) as typeof fetch;
/** Headers arrive at once. The body never ends. */
const stalledBody = (() =>
  Promise.resolve(
    new Response(new ReadableStream({ start: () => undefined }), {
      status: 200,
    }),
  )) as typeof fetch;

const codeOf = async (promise: Promise<unknown>) => {
  try {
    await promise;
  } catch (error) {
    assert.ok(isAuthError(error));
    return error.code;
  }
  return "resolved";
};

describe("discoverClient: time and cancel", () => {
  test("a fetch that ignores the signal ends with discovery-failed at the time limit", async () => {
    const promise = discoverClient(
      { url: URL_OF_COMPONENT },
      { fetch: hanging, timeoutMs: 20 },
    );
    assert.strictEqual(await codeOf(promise), "discovery-failed");
  });

  test("a stalled body ends with discovery-failed at the time limit", async () => {
    const promise = discoverClient(
      { url: URL_OF_COMPONENT },
      { fetch: stalledBody, timeoutMs: 20 },
    );
    assert.strictEqual(await codeOf(promise), "discovery-failed");
  });

  test("a cancel right after the body is parsed gives aborted, not discovery-failed", async () => {
    const controller = new AbortController();
    const realParse = JSON.parse;
    // The cancel comes in the step between the read of the body and the check of the document.
    const parse = mock.method(JSON, "parse", (text: string) => {
      const value = realParse(text);
      controller.abort();
      return value;
    });
    try {
      const promise = discoverClient(
        { url: URL_OF_COMPONENT },
        {
          fetch: (() =>
            Promise.resolve(
              new Response('{"version":1,"clients":"nope"}'),
            )) as typeof fetch,
          signal: controller.signal,
        },
      );
      assert.strictEqual(await codeOf(promise), "aborted");
    } finally {
      parse.mock.restore();
    }
  });
});

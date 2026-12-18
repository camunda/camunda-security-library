import assert from "node:assert";
import { describe, test } from "node:test";
import {
  discard,
  MAX_BODY_BYTES,
  postForm,
  readLimitedText,
} from "../src/internal/http.ts";
import { deferred } from "./helpers/deferred.ts";

/** One branch of a tee. Its cancel does not settle until the other branch is cancelled too. */
const teeBranch = (source: ReadableStream<Uint8Array>) => source.tee()[0];

/** Resolves with the value of the promise, or fails if the promise needs more than a few turns. */
async function settles<T>(promise: Promise<T>): Promise<T> {
  const hung = Symbol("hung");
  const turns = (async () => {
    for (let i = 0; i < 20; i++) {
      await new Promise<void>((resolve) => setImmediate(resolve));
    }
    return hung;
  })();
  const result = await Promise.race([promise, turns]);
  assert.notStrictEqual(result, hung, "the call did not settle");
  return result as T;
}

describe("http: a body that is one branch of a tee", () => {
  const open = () => new ReadableStream<Uint8Array>({});

  test("discard does not wait for the cancel", () => {
    discard(new Response(teeBranch(open())));
  });

  test("a declared size over the limit ends at once", async () => {
    const response = new Response(teeBranch(open()), {
      headers: { "content-length": String(MAX_BODY_BYTES + 1) },
    });
    assert.strictEqual(
      await settles(readLimitedText(response, undefined)),
      undefined,
    );
  });

  test("a body over the limit ends at once", async () => {
    const big = new ReadableStream<Uint8Array>({
      pull(stream) {
        stream.enqueue(new Uint8Array(MAX_BODY_BYTES + 1));
      },
    });
    const response = new Response(teeBranch(big));
    assert.strictEqual(
      await settles(readLimitedText(response, undefined)),
      undefined,
    );
  });

  test("a read of a body ends when the signal fires", async () => {
    const controller = new AbortController();
    const reading = readLimitedText(new Response(open()), controller.signal);
    controller.abort();
    await settles(reading.catch(() => "ended"));
  });
});

describe("http: postForm", () => {
  test("a fetch that ignores the signal ends at the time limit", async () => {
    const never = (() =>
      new Promise<Response>(() => undefined)) as typeof fetch;
    await assert.rejects(
      postForm("https://x.example/token", {}, { fetch: never }, 20),
    );
  });

  test("a late answer is dropped", async () => {
    const cancelled = deferred();
    const body = new ReadableStream<Uint8Array>({
      cancel() {
        cancelled.resolve();
      },
    });
    const late = (() =>
      new Promise<Response>((resolve) =>
        setTimeout(() => resolve(new Response(body)), 40),
      )) as typeof fetch;
    await assert.rejects(
      postForm("https://x.example/token", {}, { fetch: late }, 10),
    );
    await cancelled.promise;
  });
});

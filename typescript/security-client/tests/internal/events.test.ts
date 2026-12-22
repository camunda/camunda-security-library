import assert from "node:assert";
import { describe, test } from "node:test";
import type { AuthEvent } from "../../src/context.ts";
import { emit } from "../../src/internal/events.ts";

const EVENT = { type: "refresh-started" } as unknown as AuthEvent;

/** Run `fn` and give back the unhandled rejections that Node reports while it runs. */
async function unhandledDuring(fn: () => void): Promise<unknown[]> {
  const seen: unknown[] = [];
  const listener = (reason: unknown) => seen.push(reason);
  process.on("unhandledRejection", listener);
  try {
    fn();
    for (let turn = 0; turn < 3; turn++) {
      await new Promise((resolve) => setImmediate(resolve));
    }
  } finally {
    process.off("unhandledRejection", listener);
  }
  return seen;
}

describe("emit", () => {
  test("a callback that throws does not break the call", () => {
    assert.doesNotThrow(() =>
      emit(
        {
          onEvent: () => {
            throw new Error("host failure");
          },
        },
        EVENT,
      ),
    );
  });

  test("an async callback that rejects causes no unhandled rejection", async () => {
    const seen = await unhandledDuring(() =>
      emit(
        {
          onEvent: (async () => {
            throw new Error("host failure");
          }) as (event: AuthEvent) => void,
        },
        EVENT,
      ),
    );
    assert.deepStrictEqual(seen, []);
  });

  test("a thenable whose then throws does not break the call", () => {
    const thenable = {
      // biome-ignore lint/suspicious/noThenProperty: the test needs a thenable on purpose
      then() {
        throw new Error("host failure");
      },
    };
    assert.doesNotThrow(() =>
      emit({ onEvent: (() => thenable) as (event: AuthEvent) => void }, EVENT),
    );
  });

  test("the callback gets the event", () => {
    const got: AuthEvent[] = [];
    emit({ onEvent: (e) => void got.push(e) }, EVENT);
    assert.deepStrictEqual(got, [EVENT]);
  });
});

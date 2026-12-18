import assert from "node:assert";
import { createHash } from "node:crypto";
import { describe, test } from "node:test";
import { defaultKey, fileHashOf } from "../../src/store/key.ts";

describe("store key", () => {
  test("the file hash is the SHA-256 of the key, in hex", () => {
    assert.strictEqual(
      fileHashOf("profile-1"),
      createHash("sha256").update("profile-1").digest("hex"),
    );
  });

  test("a well-formed key, also with a surrogate pair, hashes its UTF-8 bytes", () => {
    assert.strictEqual(
      fileHashOf("a\u{1F600}"),
      createHash("sha256")
        .update(Buffer.from("a\u{1F600}", "utf8"))
        .digest("hex"),
    );
  });

  test("keys with an unpaired surrogate and with U+FFFD have different hashes", () => {
    assert.notStrictEqual(fileHashOf("\uD800"), fileHashOf("\uFFFD"));
    assert.notStrictEqual(fileHashOf("a\uDC00"), fileHashOf("a\uFFFD"));
    assert.notStrictEqual(fileHashOf("\uD800"), fileHashOf("\uDC00"));
  });

  test("the hash input of a key that is not well-formed starts with 0xFF, which UTF-8 never gives", () => {
    assert.strictEqual(
      fileHashOf("\uD800"),
      createHash("sha256")
        .update(
          Buffer.concat([
            Buffer.from([0xff]),
            Buffer.from("\uD800", "utf16le"),
          ]),
        )
        .digest("hex"),
    );
  });

  const base = { issuer: "https://idp", clientId: "c" };

  test("the default key does not depend on the order of parameters or values", () => {
    const a = defaultKey({
      ...base,
      requestParameters: { b: ["2", "1"], a: "x" },
    });
    const b = defaultKey({
      ...base,
      requestParameters: { a: "x", b: ["1", "2"] },
    });
    assert.strictEqual(a, b);
  });

  test("the default key changes with issuer, client ID and each parameter", () => {
    const keys = new Set([
      defaultKey({ ...base, requestParameters: {} }),
      defaultKey({ ...base, issuer: "https://other", requestParameters: {} }),
      defaultKey({ ...base, clientId: "d", requestParameters: {} }),
      defaultKey({ ...base, requestParameters: { audience: "x" } }),
      defaultKey({ ...base, requestParameters: { audience: "y" } }),
    ]);
    assert.strictEqual(keys.size, 5);
  });

  test("two inputs with a delimiter in a value do not give the same key", () => {
    const a = defaultKey({
      issuer: "a|b",
      clientId: "c",
      requestParameters: {},
    });
    const b = defaultKey({
      issuer: "a",
      clientId: "b|c",
      requestParameters: {},
    });
    assert.notStrictEqual(a, b);
  });
});

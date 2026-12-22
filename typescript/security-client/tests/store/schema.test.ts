import assert from "node:assert";
import { describe, test } from "node:test";
import { parseTokenFile } from "../../src/store/schema.ts";
import { loginFile } from "../helpers/store.ts";

describe("parseTokenFile: unknown fields", () => {
  test("an extra top-level key reaches no reader", () => {
    const text = JSON.stringify({
      ...loginFile("k"),
      secretExtra: "leak",
      nested: { secretExtra: "leak" },
    });
    const parsed = parseTokenFile(text);
    assert.strictEqual(parsed.kind, "ok");
    assert.ok(parsed.kind === "ok");
    assert.ok(!("secretExtra" in parsed.file));
    assert.ok(!("nested" in parsed.file));
    assert.deepStrictEqual(parsed.file, loginFile("k"));
  });

  test("an extra key of the identity is dropped", () => {
    const base = loginFile("k");
    const parsed = parseTokenFile(
      JSON.stringify({
        ...base,
        identity: { ...base.identity, secretExtra: "leak" },
      }),
    );
    assert.ok(parsed.kind === "ok");
    assert.deepStrictEqual(parsed.file.identity, base.identity);
  });

  test("each optional known field is kept", () => {
    const base = loginFile("k");
    const file = {
      ...base,
      issParameterSupported: true,
      port: 8765,
      identity: { ...base.identity, username: "ann" },
      tokens: { ...base.tokens, obtainedAt: 1_000, idToken: "id-1" },
    };
    const parsed = parseTokenFile(JSON.stringify(file));
    assert.ok(parsed.kind === "ok");
    assert.deepStrictEqual(parsed.file, file);
  });
});

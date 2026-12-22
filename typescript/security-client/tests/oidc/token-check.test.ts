import assert from "node:assert";
import { describe, test } from "node:test";
import { isAuthError } from "../../src/errors.ts";
import { checkAccessToken, jwtPayload } from "../../src/oidc/token-check.ts";

const ISSUER = "https://idp.example";
const part = (value: unknown) =>
  Buffer.from(JSON.stringify(value)).toString("base64url");
const HEAD = part({ alg: "RS256" });
const BODY = part({ iss: ISSUER, aud: "api", sub: "u" });

describe("token check: the form of a JWT", () => {
  test("a well-formed token passes", () => {
    assert.strictEqual(
      checkAccessToken(`${HEAD}.${BODY}.c2ln`, ISSUER, ["api"]).sub,
      "u",
    );
  });

  for (const header of [{}, { alg: 123 }, { alg: "" }, { typ: "JWT" }, []]) {
    test(`a header ${JSON.stringify(header)} gives token-mismatch not-a-jwt`, () => {
      const token = `${part(header)}.${BODY}.c2ln`;
      assert.strictEqual(jwtPayload(token), undefined);
      assert.throws(
        () => checkAccessToken(token, ISSUER, ["api"]),
        (error) =>
          isAuthError(error) &&
          error.code === "token-mismatch" &&
          error.details.reason === "not-a-jwt",
      );
    });
  }

  for (const [name, token] of [
    [
      "a signature with characters that are not base64url",
      `${HEAD}.${BODY}.!!!`,
    ],
    ["a signature with a space", `${HEAD}.${BODY}.ab cd`],
    ["a signature of one character", `${HEAD}.${BODY}.a`],
    ["a signature of five characters", `${HEAD}.${BODY}.abcde`],
    ["a payload of a length of 1 mod 4", `${HEAD}.${BODY}a.c2ln`],
    ["an empty signature", `${HEAD}.${BODY}.`],
    ["a payload with a padding character", `${HEAD}.${BODY}=.c2ln`],
  ] as const) {
    test(`${name} gives token-mismatch not-a-jwt`, () => {
      assert.strictEqual(jwtPayload(token), undefined);
      assert.throws(
        () => checkAccessToken(token, ISSUER, ["api"]),
        (error) =>
          isAuthError(error) &&
          error.code === "token-mismatch" &&
          error.details.reason === "not-a-jwt",
      );
    });
  }
});

describe("token check: the claim rules", () => {
  const tokenWith = (claims: unknown) => `${HEAD}.${part(claims)}.c2ln`;
  const mismatch = (token: string, accepted: string[]) => {
    try {
      checkAccessToken(token, ISSUER, accepted);
    } catch (error) {
      if (isAuthError(error)) {
        assert.strictEqual(error.code, "token-mismatch");
        return error.details;
      }
    }
    throw new Error("no AuthError");
  };

  test("a valid token returns its payload", () => {
    const claims = { iss: ISSUER, aud: "api", sub: "u", extra: 1 };
    assert.deepStrictEqual(
      checkAccessToken(tokenWith(claims), ISSUER, ["api"]),
      claims,
    );
  });

  test("a wrong issuer gives issuer-mismatch with the expected and actual issuer", () => {
    assert.deepStrictEqual(
      mismatch(tokenWith({ iss: "https://other.example", aud: "api" }), [
        "api",
      ]),
      {
        reason: "issuer-mismatch",
        expected: ISSUER,
        actual: "https://other.example",
      },
    );
  });

  test("a missing issuer gives issuer-mismatch", () => {
    assert.strictEqual(
      mismatch(tokenWith({ aud: "api" }), ["api"]).reason,
      "issuer-mismatch",
    );
  });

  test("an audience with no accepted value gives audience-mismatch with the accepted and actual audiences", () => {
    assert.deepStrictEqual(
      mismatch(tokenWith({ iss: ISSUER, aud: ["account"] }), ["api"]),
      { reason: "audience-mismatch", accepted: ["api"], actual: ["account"] },
    );
  });

  test("a token with no aud gives audience-mismatch", () => {
    assert.deepStrictEqual(mismatch(tokenWith({ iss: ISSUER }), ["api"]), {
      reason: "audience-mismatch",
      accepted: ["api"],
      actual: [],
    });
  });

  test("one accepted value among others is enough", () => {
    assert.doesNotThrow(() =>
      checkAccessToken(
        tokenWith({ iss: ISSUER, aud: ["account", "api"] }),
        ISSUER,
        ["other", "api"],
      ),
    );
  });

  test("aud as a string passes when it is accepted", () => {
    assert.doesNotThrow(() =>
      checkAccessToken(tokenWith({ iss: ISSUER, aud: "api" }), ISSUER, ["api"]),
    );
  });

  test("an empty list of accepted audiences sets no audience rule", () => {
    for (const aud of ["anything", ["a", "b"], undefined]) {
      assert.doesNotThrow(() =>
        checkAccessToken(tokenWith({ iss: ISSUER, aud }), ISSUER, []),
      );
    }
  });

  test("a token with three parts but no JSON payload is not a JWT", () => {
    const notJson = Buffer.from("not json").toString("base64url");
    for (const token of ["a.b.c", `${HEAD}.${notJson}.c2ln`]) {
      assert.deepStrictEqual(mismatch(token, ["api"]), {
        reason: "not-a-jwt",
      });
    }
  });
});

describe("token check: the claims in the error are for display", () => {
  const DIRTY = `evil\r\n\u001b[31mred${"a".repeat(500)}`;
  const details = (claims: unknown, accepted: string[]) => {
    const token = `${HEAD}.${part(claims)}.c2ln`;
    try {
      checkAccessToken(token, ISSUER, accepted);
    } catch (error) {
      if (isAuthError(error)) {
        return {
          details: error.details as Record<string, unknown>,
          message: error.message,
        };
      }
    }
    throw new Error("no AuthError");
  };

  test("an issuer with control characters and a long value is cleaned and bounded", () => {
    const { details: d, message } = details({ iss: DIRTY, aud: "api" }, [
      "api",
    ]);
    const actual = (d as { actual: string }).actual;
    assert.strictEqual(d.reason, "issuer-mismatch");
    assert.ok(!/\p{Cc}/u.test(actual));
    assert.ok(actual.length <= 200);
    assert.ok(actual.startsWith("evil[31mred"));
    assert.ok(!/\p{Cc}/u.test(message));
  });

  test("each audience value is cleaned and bounded", () => {
    const { details: d } = details({ iss: ISSUER, aud: [DIRTY, "x\ny"] }, [
      "api",
    ]);
    const actual = (d as { actual: string[] }).actual;
    assert.strictEqual(d.reason, "audience-mismatch");
    assert.strictEqual(actual.length, 2);
    for (const value of actual) {
      assert.ok(!/\p{Cc}/u.test(value));
      assert.ok(value.length <= 200);
    }
    assert.strictEqual(actual[1], "xy");
  });

  test("each accepted audience is cleaned and bounded in the details", () => {
    const { details: d } = details({ iss: ISSUER, aud: "other" }, [
      DIRTY,
      "ap\ni\u001b[31m",
    ]);
    const accepted = (d as { accepted: string[] }).accepted;
    assert.strictEqual(d.reason, "audience-mismatch");
    assert.strictEqual(accepted.length, 2);
    for (const value of accepted) {
      assert.ok(!/\p{Cc}/u.test(value));
      assert.ok(value.length <= 200);
    }
    assert.strictEqual(accepted[1], "api[31m");
  });

  test("an accepted audience with a control character still matches the token by its original value", () => {
    assert.doesNotThrow(() =>
      checkAccessToken(
        `${HEAD}.${part({ iss: ISSUER, aud: "ap\ni" })}.c2ln`,
        ISSUER,
        ["ap\ni"],
      ),
    );
  });

  test("an audience that is accepted still matches when it has no control characters", () => {
    assert.doesNotThrow(() =>
      checkAccessToken(`${HEAD}.${BODY}.c2ln`, ISSUER, ["api"]),
    );
  });

  test("the comparison uses the original value, not the cleaned one", () => {
    // After the clean, this issuer would equal the expected one.
    assert.throws(
      () =>
        checkAccessToken(
          `${HEAD}.${part({ iss: `${ISSUER}\n`, aud: "api" })}.c2ln`,
          ISSUER,
          ["api"],
        ),
      (e) =>
        isAuthError(e) &&
        e.code === "token-mismatch" &&
        e.details.reason === "issuer-mismatch",
    );
    assert.throws(
      () =>
        checkAccessToken(
          `${HEAD}.${part({ iss: ISSUER, aud: "ap\ni" })}.c2ln`,
          ISSUER,
          ["api"],
        ),
      (e) =>
        isAuthError(e) &&
        e.code === "token-mismatch" &&
        e.details.reason === "audience-mismatch",
    );
  });
});

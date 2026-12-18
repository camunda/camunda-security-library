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

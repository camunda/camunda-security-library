import assert from "node:assert";
import { describe, test } from "node:test";
import { DEFAULT_LIFETIME_MS } from "../../src/oidc/expiry.ts";
import { parseTokenResponse } from "../../src/oidc/token-response.ts";

const NOW = 1_000_000;

describe("parseTokenResponse", () => {
  test("reads the access token, the expiry, the time of the answer and the optional tokens", () => {
    assert.deepStrictEqual(
      parseTokenResponse(
        {
          access_token: "a",
          token_type: "Bearer",
          expires_in: 60,
          refresh_token: "r",
          id_token: "i",
        },
        NOW,
      ),
      {
        accessToken: "a",
        expiresAt: NOW + 60_000,
        obtainedAt: NOW,
        refreshToken: "r",
        idToken: "i",
      },
    );
  });

  test("uses the default lifetime when there is no expires_in and no exp claim", () => {
    assert.strictEqual(
      parseTokenResponse({ access_token: "a" }, NOW)?.expiresAt,
      NOW + DEFAULT_LIFETIME_MS,
    );
  });

  test("accepts token_type Bearer in any letter case", () => {
    for (const type of ["bearer", "BEARER", "Bearer"]) {
      assert.ok(
        parseTokenResponse({ access_token: "a", token_type: type }, NOW),
      );
    }
  });

  test("an empty refresh token or ID token counts as absent", () => {
    assert.deepStrictEqual(
      parseTokenResponse(
        { access_token: "a", expires_in: 1, refresh_token: "", id_token: "" },
        NOW,
      ),
      { accessToken: "a", expiresAt: NOW + 1000, obtainedAt: NOW },
    );
  });

  const invalid: Array<[string, unknown]> = [
    ["a body that is not an object", "text"],
    ["null", null],
    ["an array", []],
    ["no access token", { expires_in: 1 }],
    ["an empty access token", { access_token: "" }],
    ["an access token that is not text", { access_token: 1 }],
    [
      "a token type other than Bearer",
      { access_token: "a", token_type: "mac" },
    ],
    ["a token type that is not text", { access_token: "a", token_type: 1 }],
    ["an unusable expires_in", { access_token: "a", expires_in: -1 }],
    [
      "a refresh token that is not text",
      { access_token: "a", refresh_token: 1 },
    ],
    ["an ID token that is not text", { access_token: "a", id_token: {} }],
  ];
  for (const [name, body] of invalid) {
    test(`gives undefined for ${name}`, () => {
      assert.strictEqual(parseTokenResponse(body, NOW), undefined);
    });
  }
});

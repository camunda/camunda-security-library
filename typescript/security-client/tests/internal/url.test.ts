import assert from "node:assert";
import { describe, test } from "node:test";
import { isPlainHttpUrl } from "../../src/internal/url.ts";

describe("isPlainHttpUrl", () => {
  const accepted = [
    "https://host/realms/x",
    "https://tenant.auth0.com/",
    "https://tenant.auth0.com",
    "https://login.microsoftonline.com/0f0b8d1e-3c1a-4d5b-9a6e-1c2d3e4f5a6b/v2.0",
    "https://sts.windows.net/0f0b8d1e-3c1a-4d5b-9a6e-1c2d3e4f5a6b/",
    "https://x.okta.com/oauth2/default",
    "https://cognito-idp.eu-west-1.amazonaws.com/eu-west-1_abc",
    "https://accounts.google.com",
    "http://localhost:8080/realms/x",
    "http://[::1]:8080/x",
    "https://idp.example.com/realms/My%20Realm",
  ];
  for (const value of accepted) {
    test(`accepts ${value}`, () => {
      assert.strictEqual(isPlainHttpUrl(value), true);
    });
  }

  const refused: [string, unknown][] = [
    ["a value that is not a string", 1],
    ["text that is not a URL", "idp"],
    ["another scheme", "ftp://idp.example.com"],
    ["a user name", "https://user@idp.example.com"],
    ["a password", "https://:secret@idp.example.com"],
    ["a query", "https://idp.example.com/?a=b"],
    ["a bare question mark", "https://idp.example.com/?"],
    ["a fragment", "https://idp.example.com/#f"],
    ["a bare number sign", "https://idp.example.com/#"],
    ["a backslash", "https://idp.example.com\\realm"],
    ["a backslash before an at sign", "https://evil.com\\@idp.example.com"],
    ["an uppercase host", "https://IDP.example.com/x"],
    ["an uppercase scheme", "HTTPS://idp.example.com/x"],
    ["the default https port", "https://idp.example.com:443/x"],
    ["the default http port", "http://idp.example.com:80/x"],
    ["dot segments", "https://idp.example.com/a/../b"],
    ["a Unicode host", "https://bücher.example/x"],
    ["a space", "https://idp.example.com/a b"],
    ["a trailing space", "https://idp.example.com/ "],
    ["a tab inside", "https://idp.\texample.com"],
    ["a CR and LF", "https://idp.example.com/\r\n"],
    ["a NUL", "https://idp.example.com/\u0000"],
    ["a C1 control", "https://idp.example.com/\u0085"],
    ["a zero width character", "https://idp.example.com/​"],
    ["a bidirectional override", "https://idp.example.com/‮"],
  ];
  for (const [name, value] of refused) {
    test(`refuses ${name}`, () => {
      assert.strictEqual(isPlainHttpUrl(value), false);
    });
  }
});

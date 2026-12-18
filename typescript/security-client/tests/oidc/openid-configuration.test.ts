import assert from "node:assert";
import { describe, mock, test } from "node:test";
import { isAuthError } from "../../src/errors.ts";
import { MAX_BODY_BYTES } from "../../src/internal/http.ts";
import { readOpenIdConfiguration } from "../../src/oidc/openid-configuration.ts";
import { jsonResponse } from "../helpers/fake-fetch.ts";

const ISSUER = "https://idp.example/realm";
/** A `fetch` that ignores its signal and never answers. */
const hanging = (() => new Promise<Response>(() => undefined)) as typeof fetch;

describe("readOpenIdConfiguration", () => {
  test("a fetch that ignores the signal cannot outlive the time limit", async () => {
    await assert.rejects(
      readOpenIdConfiguration(ISSUER, false, { fetch: hanging }, 20),
      (error) => {
        assert.ok(isAuthError(error) && error.code === "idp-request-failed");
        assert.strictEqual(error.details.step, "openid-configuration");
        return true;
      },
    );
  });

  test("an issuer that is not in its normalized URL form is refused before any request", async () => {
    for (const issuer of [
      "https://user:secret@idp.example/realm",
      "https://idp.example/realm?token=secret",
      "https://idp.example/realm#secret",
      "https://idp.example\\realm",
      "https://IDP.example/realm",
      "https://idp.example:443/realm",
    ]) {
      let requests = 0;
      const counting = (() => {
        requests += 1;
        return Promise.reject(new Error("no request expected"));
      }) as typeof fetch;
      await assert.rejects(
        readOpenIdConfiguration(issuer, false, { fetch: counting }, 1000),
        (error) => {
          assert.ok(isAuthError(error) && error.code === "discovery-failed");
          assert.strictEqual(error.details.url, "(invalid URL)");
          assert.doesNotMatch(
            `${error.message} ${JSON.stringify(error.details)}`,
            /secret/,
          );
          return true;
        },
        issuer,
      );
      assert.strictEqual(requests, 0, issuer);
    }
  });

  test("a body that cannot be read gives idp-request-failed with a safe cause", async () => {
    const broken = (() =>
      Promise.resolve(
        new Response(
          new ReadableStream({
            start: (c) => c.error(new Error("secret-body-text")),
          }),
        ),
      )) as typeof fetch;
    await assert.rejects(
      readOpenIdConfiguration(ISSUER, false, { fetch: broken }, 1000),
      (error) => {
        assert.ok(isAuthError(error) && error.code === "idp-request-failed");
        assert.strictEqual(error.details.status, 200);
        assert.doesNotMatch(String(error.cause), /secret/);
        return true;
      },
    );
  });

  test("a body that is too large gives idp-request-failed", async () => {
    const large = (() =>
      Promise.resolve(
        new Response("x".repeat(MAX_BODY_BYTES + 1)),
      )) as typeof fetch;
    await assert.rejects(
      readOpenIdConfiguration(ISSUER, false, { fetch: large }, 1000),
      (error) => {
        assert.ok(isAuthError(error) && error.code === "idp-request-failed");
        assert.match(error.message, /too large/);
        assert.strictEqual(error.details.status, 200);
        return true;
      },
    );
  });

  test("a revocation endpoint with http is dropped, because it gets the refresh token", async () => {
    const answer = (revocation: string) =>
      (() =>
        Promise.resolve(
          jsonResponse({
            issuer: ISSUER,
            authorization_endpoint: `${ISSUER}/auth`,
            token_endpoint: `${ISSUER}/token`,
            revocation_endpoint: revocation,
          }),
        )) as typeof fetch;
    const http = await readOpenIdConfiguration(
      ISSUER,
      false,
      { fetch: answer("http://idp.example/revoke") },
      1000,
    );
    assert.strictEqual(http.revocationEndpoint, undefined);
    const https = await readOpenIdConfiguration(
      ISSUER,
      false,
      { fetch: answer(`${ISSUER}/revoke`) },
      1000,
    );
    assert.strictEqual(https.revocationEndpoint, `${ISSUER}/revoke`);
  });

  test("a cancel right after the body is parsed gives aborted, not idp-request-failed", async () => {
    const controller = new AbortController();
    const realParse = JSON.parse;
    const parse = mock.method(JSON, "parse", (text: string) => {
      const value = realParse(text);
      controller.abort();
      return value;
    });
    try {
      await assert.rejects(
        readOpenIdConfiguration(
          ISSUER,
          false,
          {
            fetch: (() => Promise.resolve(jsonResponse({}))) as typeof fetch,
            signal: controller.signal,
          },
          1000,
        ),
        (error) => isAuthError(error) && error.code === "aborted",
      );
    } finally {
      parse.mock.restore();
    }
  });

  test("the status of the answer goes into the error of a document that does not fit", async () => {
    const odd = (() =>
      Promise.resolve(new Response("{}", { status: 203 }))) as typeof fetch;
    await assert.rejects(
      readOpenIdConfiguration(ISSUER, false, { fetch: odd }, 1000),
      (error) => {
        assert.ok(isAuthError(error) && error.code === "idp-request-failed");
        assert.strictEqual(error.details.status, 203);
        return true;
      },
    );
  });
});

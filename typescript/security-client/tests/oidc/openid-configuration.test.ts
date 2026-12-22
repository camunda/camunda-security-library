import assert from "node:assert";
import { describe, test } from "node:test";
import { isAuthError } from "../../src/errors.ts";
import { readOpenIdConfiguration } from "../../src/oidc/openid-configuration.ts";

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

  test("a fetch that ignores the signal cannot outlive a cancel by the host", async () => {
    const controller = new AbortController();
    const pending = readOpenIdConfiguration(
      ISSUER,
      false,
      { fetch: hanging, signal: controller.signal },
      60_000,
    );
    controller.abort();
    await assert.rejects(
      pending,
      (error) => isAuthError(error) && error.code === "aborted",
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
});

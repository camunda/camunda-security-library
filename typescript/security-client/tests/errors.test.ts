import assert from "node:assert";
import { describe, test } from "node:test";
import {
  type AnyAuthError,
  AUTH_ERROR_CODES,
  AuthError,
  type AuthErrorCode,
  type AuthErrorData,
  isAuthError,
  toAuthErrorData,
} from "../src/errors.ts";

const BRAND = Symbol.for("@camunda8/security-client/AuthError");

describe("AuthError", () => {
  test("keeps code, message, details and cause", () => {
    const cause = new Error("network down");
    const error = new AuthError(
      "discovery-failed",
      "failed",
      { url: "https://x" },
      { cause },
    );
    assert.ok(error instanceof Error);
    assert.strictEqual(error.name, "AuthError");
    assert.strictEqual(error.code, "discovery-failed");
    assert.strictEqual(error.message, "failed");
    assert.deepStrictEqual(error.details, { url: "https://x" });
    assert.strictEqual(error.cause, cause);
  });

  test("sets the global brand", () => {
    const error = new AuthError("aborted", "stopped", {});
    assert.strictEqual(
      (error as unknown as Record<symbol, unknown>)[BRAND],
      true,
    );
  });

  test("the brand is not enumerable, so a copy is not an AuthError", () => {
    const error = new AuthError("aborted", "stopped", {});
    assert.deepStrictEqual(Object.getOwnPropertySymbols({ ...error }), []);
    assert.strictEqual(isAuthError({ ...error }), false);
    assert.strictEqual(
      isAuthError({ ...error, code: "aborted", message: "x", details: {} }),
      false,
    );
    assert.ok(isAuthError(error));
  });

  test("lists each code once", () => {
    assert.strictEqual(new Set(AUTH_ERROR_CODES).size, AUTH_ERROR_CODES.length);
    assert.strictEqual(AUTH_ERROR_CODES.length, 19);
  });
});

describe("isAuthError", () => {
  test("accepts an error of this copy", () => {
    assert.ok(isAuthError(new AuthError("aborted", "stopped", {})));
  });

  test("accepts an error of a second copy of the class, found by the brand", () => {
    // A second copy of the package has its own class. It shares only the global symbol.
    class OtherCopy extends Error {
      readonly code = "aborted";
      readonly details = {};
      readonly [BRAND] = true;
    }
    const foreign = new OtherCopy("stopped");
    assert.ok(!(foreign instanceof AuthError));
    assert.ok(isAuthError(foreign));
  });

  test("rejects look-alikes", () => {
    const lookAlikes: unknown[] = [
      undefined,
      null,
      "aborted",
      42,
      {},
      { code: "aborted", message: "x", details: {} },
      Object.assign(new Error("x"), { code: "aborted", details: {} }),
      { [BRAND]: false, code: "aborted" },
      { [BRAND]: true },
      { [BRAND]: true, code: "unknown-code" },
      { [BRAND]: true, code: 1 },
    ];
    for (const value of lookAlikes) {
      assert.strictEqual(isAuthError(value), false, String(value));
    }
  });
});

describe("toAuthErrorData", () => {
  test("gives the plain form", () => {
    const error = new AuthError(
      "client-not-found",
      "no such client",
      { discoveryClientId: "a", available: ["b"] },
      { cause: new Error("hidden") },
    );
    const data = toAuthErrorData(error);
    assert.deepStrictEqual(data, {
      code: "client-not-found",
      message: "no such client",
      details: { discoveryClientId: "a", available: ["b"] },
    });
    assert.deepStrictEqual(JSON.parse(JSON.stringify(data)), data);
  });
});

describe("narrowing", () => {
  // The checks of these tests run in `tsc -p tsconfig.tests.json` (npm run lint).
  test("a check of code narrows details", () => {
    const firstId = (error: AnyAuthError): string | undefined => {
      if (error.code === "multiple-clients") {
        return error.details.clients[0]?.discoveryClientId;
      }
      if (error.code === "client-not-found") {
        return error.details.available[0];
      }
      return undefined;
    };
    const many = new AuthError("multiple-clients", "many", {
      clients: [{ discoveryClientId: "a", issuer: "https://i", clientId: "c" }],
    });
    assert.strictEqual(firstId(many), "a");
  });

  test("a check of code narrows AuthErrorData", () => {
    const data: AuthErrorData = {
      code: "token-mismatch",
      message: "m",
      details: { reason: "issuer-mismatch", expected: "a", actual: "b" },
    };
    if (
      data.code === "token-mismatch" &&
      data.details.reason === "issuer-mismatch"
    ) {
      assert.strictEqual(data.details.expected, "a");
    }
  });

  test("a wrong details type does not compile", () => {
    new AuthError("client-not-found", "m", {
      discoveryClientId: "a",
      // @ts-expect-error `available` must be an array of strings.
      available: "b",
    });
    // @ts-expect-error `url` is missing.
    new AuthError("no-clients", "m", {});
    const code: AuthErrorCode = "aborted";
    assert.ok(code);
  });
});

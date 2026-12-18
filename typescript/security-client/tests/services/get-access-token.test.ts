import assert from "node:assert";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, test } from "node:test";
import type { AuthEvent } from "../../src/context.ts";
import {
  type AnyAuthError,
  type AuthErrorCode,
  isAuthError,
} from "../../src/errors.ts";
import { DEFAULT_LIFETIME_MS, MAX_LIFETIME_MS } from "../../src/oidc/expiry.ts";
import {
  EXPIRY_MARGIN_MS,
  getAccessTokenCore,
} from "../../src/services/get-access-token.ts";
import {
  ownerOf,
  readLogin,
  type StoreInternals,
  saveLogin,
  withLoginLock,
  writeLogin,
} from "../../src/store/index.ts";
import { MAX_FILE_BYTES } from "../../src/store/safe-fs.ts";
import { deferred } from "../helpers/deferred.ts";
import { chainDump } from "../helpers/dump.ts";
import {
  fakeFetch,
  jsonResponse,
  type Responder,
} from "../helpers/fake-fetch.ts";
import { makeJwt } from "../helpers/fake-idp.ts";
import {
  freshTokenDir,
  heldStub,
  loginFile,
  NOW,
  STORED_ALLOWED_HOSTS,
  tokenFileNameOf,
  writeRaw,
} from "../helpers/store.ts";

const KEY = "profile-1";
const ISSUER = "https://idp.example.com";
const AUDIENCE = "aud";
/** An access token that the check of the login accepts for the file of `loginFile`. */
const jwt = (claims: object = {}) =>
  makeJwt({ iss: ISSUER, aud: [AUDIENCE], ...claims });
const ACCESS_NEW = jwt({ sub: "new" });
const FAST: StoreInternals = { lockPollMs: 2, lockTimeoutMs: 5000 };
const expired = (extra = {}) =>
  loginFile(KEY, {
    tokens: {
      accessToken: "access-old",
      expiresAt: NOW - 1000,
      refreshToken: "refresh-old",
      idToken: "id-old",
    },
    ...extra,
  });

async function setup(file = expired()) {
  const tokenDir = freshTokenDir();
  await saveLogin({ tokenDir }, file);
  return tokenDir;
}

async function call(
  tokenDir: string,
  responder: Responder = () => jsonResponse({}),
  extra: object = {},
  internals: StoreInternals = FAST,
) {
  const fake = fakeFetch(responder);
  const events: AuthEvent[] = [];
  const ctx = {
    tokenDir,
    fetch: fake.fetch,
    now: () => NOW,
    onEvent: (e: AuthEvent) => events.push(e),
    allowedHosts: STORED_ALLOWED_HOSTS,
    ...extra,
  };
  const run = () =>
    getAccessTokenCore(
      { key: KEY, targetUrl: "http://localhost" },
      ctx,
      internals,
    );
  return { fake, events, run };
}

async function failure(promise: Promise<unknown>): Promise<AnyAuthError> {
  try {
    await promise;
  } catch (error) {
    assert.ok(isAuthError(error), `not an AuthError: ${String(error)}`);
    return error;
  }
  throw new assert.AssertionError({ message: "The call did not fail." });
}

const ok = (extra = {}) =>
  jsonResponse({
    access_token: ACCESS_NEW,
    token_type: "Bearer",
    expires_in: 300,
    ...extra,
  });
const storedTokens = (tokenDir: string) => {
  const read = readLogin({ tokenDir }, ownerOf(KEY).hash);
  assert.strictEqual(read.kind, "ok");
  return read.kind === "ok" ? read.file.tokens : undefined;
};

describe("getAccessToken: stored data", () => {
  test("an extra top-level key of the file is not returned and not written back", async () => {
    const tokenDir = freshTokenDir();
    const file = writeRaw(
      tokenDir,
      KEY,
      JSON.stringify({ ...expired(), secretExtra: "leak" }),
    );
    const { run } = await call(tokenDir, () => ok());
    assert.ok(!JSON.stringify(await run()).includes("leak"));
    assert.ok(!readFileSync(file, "utf8").includes("secretExtra"));
  });

  test("a valid token is returned and no request is sent", async () => {
    const tokenDir = await setup(loginFile(KEY));
    const { fake, run } = await call(tokenDir);
    assert.deepStrictEqual(await run(), {
      accessToken: "access-old",
      expiresAt: NOW + 3_600_000,
    });
    assert.strictEqual(fake.calls.length, 0);
  });

  test("a token that expires inside the margin is refreshed", async () => {
    const tokenDir = await setup(
      loginFile(KEY, {
        tokens: {
          accessToken: "a",
          expiresAt: NOW + EXPIRY_MARGIN_MS,
          refreshToken: "r",
        },
      }),
    );
    const { fake, run } = await call(tokenDir, () => ok());
    assert.strictEqual((await run()).accessToken, ACCESS_NEW);
    assert.strictEqual(fake.calls.length, 1);
  });

  test("a token that expires after the margin is used", async () => {
    const tokenDir = await setup(
      loginFile(KEY, {
        tokens: {
          accessToken: "a",
          expiresAt: NOW + EXPIRY_MARGIN_MS + 1,
          refreshToken: "r",
        },
      }),
    );
    const { fake, run } = await call(tokenDir);
    assert.strictEqual((await run()).accessToken, "a");
    assert.strictEqual(fake.calls.length, 0);
  });

  test("an unknown key gives login-required", async () => {
    const { run } = await call(freshTokenDir());
    const error = await failure(run());
    assert.deepStrictEqual(
      [error.code, error.details],
      ["login-required", { key: KEY, reason: "no-stored-data" }],
    );
  });

  test("a file of another key gives login-required no-stored-data, sends no request and stays", async () => {
    const tokenDir = freshTokenDir();
    const content = JSON.stringify(loginFile("another-key"));
    const file = writeRaw(tokenDir, KEY, content);
    const { fake, run } = await call(tokenDir);
    const error = await failure(run());
    assert.deepStrictEqual(
      [error.code, error.details],
      ["login-required", { key: KEY, reason: "no-stored-data" }],
    );
    assert.strictEqual(fake.calls.length, 0);
    assert.strictEqual(readFileSync(file, "utf8"), content);
  });

  test("a newer file of another key gives login-required no-stored-data, sends no request and stays", async () => {
    const tokenDir = freshTokenDir();
    const content = JSON.stringify({ version: 7, key: "another-key" });
    const file = writeRaw(tokenDir, KEY, content);
    const { fake, run } = await call(tokenDir);
    const error = await failure(run());
    assert.deepStrictEqual(
      [error.code, error.details],
      ["login-required", { key: KEY, reason: "no-stored-data" }],
    );
    assert.strictEqual(fake.calls.length, 0);
    assert.strictEqual(readFileSync(file, "utf8"), content);
  });

  test("a corrupt file of another key gives login-required no-stored-data and stays", async () => {
    const tokenDir = freshTokenDir();
    const content = JSON.stringify({ version: 1, key: "another-key" });
    const file = writeRaw(tokenDir, KEY, content);
    const { fake, run } = await call(tokenDir);
    const error = await failure(run());
    assert.deepStrictEqual(
      [error.code, error.details],
      ["login-required", { key: KEY, reason: "no-stored-data" }],
    );
    assert.strictEqual(fake.calls.length, 0);
    assert.strictEqual(readFileSync(file, "utf8"), content);
  });

  test("a corrupt file gives login-required and stays", async () => {
    const tokenDir = freshTokenDir();
    const file = writeRaw(tokenDir, KEY, "{oops");
    const { run } = await call(tokenDir);
    assert.strictEqual((await failure(run())).code, "login-required");
    assert.strictEqual(readFileSync(file, "utf8"), "{oops");
  });

  test("a file with an issuer that is not in its normalized form gives login-required", async () => {
    const tokenDir = freshTokenDir();
    const issuer = "https://IDP.example.com\\realm";
    const content = JSON.stringify(loginFile(KEY, { issuer }));
    const file = writeRaw(tokenDir, KEY, content);
    const { fake, run } = await call(tokenDir);
    const error = await failure(run());
    assert.deepStrictEqual(
      [error.code, error.details],
      ["login-required", { key: KEY, reason: "no-stored-data" }],
    );
    assert.strictEqual(fake.calls.length, 0);
    assert.strictEqual(readFileSync(file, "utf8"), content);
  });

  test("a file with a newer version gives unsupported-version and stays", async () => {
    const tokenDir = freshTokenDir();
    const content = JSON.stringify({ version: 7, key: KEY });
    const file = writeRaw(tokenDir, KEY, content);
    const { run } = await call(tokenDir);
    const error = await failure(run());
    assert.deepStrictEqual(
      [error.code, error.details],
      ["unsupported-version", { source: "token-file", found: 7, supported: 1 }],
    );
    assert.strictEqual(readFileSync(file, "utf8"), content);
  });

  test("an expired token with no refresh token gives login-required", async () => {
    const tokenDir = await setup(
      loginFile(KEY, { tokens: { accessToken: "a", expiresAt: NOW - 1 } }),
    );
    const { fake, run } = await call(tokenDir);
    const error = await failure(run());
    assert.deepStrictEqual(
      [error.code, error.details],
      ["login-required", { key: KEY, reason: "no-refresh-token" }],
    );
    assert.strictEqual(fake.calls.length, 0);
  });

  test("a cancel before the call gives aborted", async () => {
    const tokenDir = await setup(loginFile(KEY));
    const { run } = await call(tokenDir, undefined, {
      signal: AbortSignal.abort(),
    });
    assert.strictEqual((await failure(run())).code, "aborted");
  });
});

describe("getAccessToken: refresh", () => {
  test("it posts the refresh token as a form to the stored token endpoint", async () => {
    const tokenDir = await setup();
    const { fake, events, run } = await call(tokenDir, () => ok());
    assert.deepStrictEqual(await run(), {
      accessToken: ACCESS_NEW,
      expiresAt: NOW + 300_000,
    });
    assert.strictEqual(fake.calls.length, 1);
    const [request] = fake.calls;
    assert.strictEqual(request?.url, "https://idp.example.com/token");
    assert.strictEqual(request?.init?.method, "POST");
    const headers = request?.init?.headers as Record<string, string>;
    assert.strictEqual(
      headers["content-type"],
      "application/x-www-form-urlencoded",
    );
    assert.strictEqual(headers.authorization, undefined);
    assert.deepStrictEqual(
      Object.fromEntries(new URLSearchParams(String(request?.init?.body))),
      {
        grant_type: "refresh_token",
        refresh_token: "refresh-old",
        client_id: "cli",
      },
    );
    assert.strictEqual(request?.init?.redirect, "error");
    assert.deepStrictEqual(events, [{ type: "progress", phase: "refresh" }]);
  });

  test("a refresh keeps the flag that says the IdP sends iss", async () => {
    const tokenDir = await setup(expired({ issParameterSupported: true }));
    await (await call(tokenDir, () => ok())).run();
    const read = readLogin({ tokenDir }, ownerOf(KEY).hash);
    assert.ok(read.kind === "ok" && read.file.issParameterSupported === true);
  });

  test("the file gets the new access token and keeps the other tokens", async () => {
    const tokenDir = await setup();
    await (await call(tokenDir, () => ok())).run();
    assert.deepStrictEqual(storedTokens(tokenDir), {
      accessToken: ACCESS_NEW,
      expiresAt: NOW + 300_000,
      obtainedAt: NOW,
      refreshToken: "refresh-old",
      idToken: "id-old",
    });
  });

  test("a rotated refresh token and a new ID token are stored", async () => {
    const tokenDir = await setup();
    await (
      await call(tokenDir, () =>
        ok({ refresh_token: "refresh-new", id_token: "id-new" }),
      )
    ).run();
    assert.deepStrictEqual(storedTokens(tokenDir), {
      accessToken: ACCESS_NEW,
      expiresAt: NOW + 300_000,
      obtainedAt: NOW,
      refreshToken: "refresh-new",
      idToken: "id-new",
    });
  });

  test("the next call uses the stored token", async () => {
    const tokenDir = await setup();
    const first = await call(tokenDir, () => ok());
    await first.run();
    assert.strictEqual((await first.run()).accessToken, ACCESS_NEW);
    assert.strictEqual(first.fake.calls.length, 1);
  });

  test("an answer with a byte-order mark split over two chunks is stored", async () => {
    const tokenDir = await setup();
    const json = new TextEncoder().encode(
      JSON.stringify({
        access_token: ACCESS_NEW,
        token_type: "Bearer",
        expires_in: 300,
      }),
    );
    const body = new ReadableStream<Uint8Array>({
      start(stream) {
        stream.enqueue(new Uint8Array([0xef]));
        stream.enqueue(new Uint8Array([0xbb, 0xbf, ...json]));
        stream.close();
      },
    });
    const { run } = await call(tokenDir, () => new Response(body));
    assert.strictEqual((await run()).accessToken, ACCESS_NEW);
  });

  test("a refresh keeps the other data of the login", async () => {
    const tokenDir = await setup();
    await (await call(tokenDir, () => ok())).run();
    const read = readLogin({ tokenDir }, ownerOf(KEY).hash);
    assert.deepStrictEqual(
      read.kind === "ok" && { ...read.file, tokens: undefined },
      { ...expired(), tokens: undefined },
    );
  });
});

describe("getAccessToken: the answer of the IdP", () => {
  const cases: [string, Responder, AuthErrorCode, object][] = [
    [
      "400 with invalid_grant",
      () =>
        jsonResponse(
          { error: "invalid_grant", error_description: "SECRET-TEXT" },
          400,
        ),
      "login-required",
      { key: KEY, reason: "refresh-rejected", error: "invalid_grant" },
    ],
    [
      "401 with invalid_client",
      () => jsonResponse({ error: "invalid_client" }, 401),
      "login-required",
      { key: KEY, reason: "refresh-rejected", error: "invalid_client" },
    ],
    [
      "400 with unauthorized_client",
      () => jsonResponse({ error: "unauthorized_client" }, 400),
      "login-required",
      { key: KEY, reason: "refresh-rejected", error: "unauthorized_client" },
    ],
    [
      "400 with an error that is not a plain code",
      () => jsonResponse({ error: "SECRET TEXT with spaces" }, 400),
      "login-required",
      { key: KEY, reason: "refresh-rejected" },
    ],
    [
      "400 with an empty error",
      () => jsonResponse({ error: "" }, 400),
      "refresh-failed",
      { key: KEY, status: 400 },
    ],
    [
      "400 with no OAuth error",
      () => jsonResponse({ message: "SECRET-TEXT" }, 400),
      "refresh-failed",
      { key: KEY, status: 400 },
    ],
    [
      "403 with a body that is no JSON",
      () => new Response("SECRET-TEXT", { status: 403 }),
      "refresh-failed",
      { key: KEY, status: 403 },
    ],
    [
      "500 with invalid_grant",
      () => jsonResponse({ error: "invalid_grant" }, 500),
      "refresh-failed",
      { key: KEY, status: 500 },
    ],
    [
      "503",
      () => new Response("SECRET-TEXT", { status: 503 }),
      "refresh-failed",
      { key: KEY, status: 503 },
    ],
    [
      "300 with invalid_grant",
      () => jsonResponse({ error: "invalid_grant" }, 300),
      "refresh-failed",
      { key: KEY, status: 300 },
    ],
    [
      "302 with invalid_grant",
      () => jsonResponse({ error: "invalid_grant" }, 302),
      "refresh-failed",
      { key: KEY, status: 302 },
    ],
    [
      "429 with invalid_grant",
      () => jsonResponse({ error: "invalid_grant" }, 429),
      "refresh-failed",
      { key: KEY, status: 429 },
    ],
    [
      "a network error",
      () => Promise.reject(new TypeError("fetch failed")) as never,
      "refresh-failed",
      { key: KEY },
    ],
    [
      "200 with a body that is no JSON",
      () => new Response("SECRET-TEXT"),
      "refresh-failed",
      { key: KEY, status: 200 },
    ],
    [
      "200 with no access token",
      () => jsonResponse({ expires_in: 300 }),
      "refresh-failed",
      { key: KEY, status: 200 },
    ],
    [
      "200 with an empty access token",
      () => ok({ access_token: "" }),
      "refresh-failed",
      { key: KEY, status: 200 },
    ],
    [
      "200 with a text expires_in that is no number",
      () => ok({ expires_in: "soon" }),
      "refresh-failed",
      { key: KEY, status: 200 },
    ],
    [
      "200 with an expires_in of zero",
      () => ok({ expires_in: 0 }),
      "refresh-failed",
      { key: KEY, status: 200 },
    ],
    [
      "200 with another token type",
      () => ok({ token_type: "DPoP" }),
      "refresh-failed",
      { key: KEY, status: 200 },
    ],
    [
      "200 with a refresh token that is no text",
      () => ok({ refresh_token: 5 }),
      "refresh-failed",
      { key: KEY, status: 200 },
    ],
    [
      "200 with a JSON array",
      () => jsonResponse([]),
      "refresh-failed",
      { key: KEY, status: 200 },
    ],
    [
      "a redirect (the request refuses it)",
      () => Promise.reject(new TypeError("redirect")) as never,
      "refresh-failed",
      { key: KEY },
    ],
  ];
  for (const [name, responder, code, details] of cases) {
    test(`${name} gives ${code} and the stored tokens stay`, async () => {
      const tokenDir = await setup();
      const before = readFileSync(join(tokenDir, tokenFileNameOf(KEY)), "utf8");
      const { run } = await call(tokenDir, responder);
      const error = await failure(run());
      assert.strictEqual(error.code, code);
      assert.deepStrictEqual(error.details, details);
      assert.strictEqual(
        readFileSync(join(tokenDir, tokenFileNameOf(KEY)), "utf8"),
        before,
      );
    });
  }

  test("an error holds no response text and no token", async () => {
    const tokenDir = await setup();
    const answers: Responder[] = [
      () =>
        jsonResponse(
          {
            error: "invalid_grant",
            error_description: "SECRET-TEXT refresh-old",
          },
          400,
        ),
      () => new Response("SECRET-TEXT refresh-old", { status: 500 }),
      () => new Response("SECRET-TEXT refresh-old"),
      () => ok({ refresh_token: ["SECRET-TEXT"] }),
    ];
    for (const answer of answers) {
      const error = await failure((await call(tokenDir, answer)).run());
      const dump = JSON.stringify([
        error.message,
        error.details,
        String(error.cause ?? ""),
      ]);
      assert.ok(!dump.includes("SECRET-TEXT"), dump);
      assert.ok(!dump.includes("refresh-old"), dump);
    }
  });

  describe("errors of the host fetch and of the stream", () => {
    const dumpOf = (error: AnyAuthError) => {
      const seen: unknown[] = [];
      for (let e: unknown = error; e !== undefined; e = (e as Error)?.cause) {
        const own = e as Error;
        seen.push(own.name, own.message, own.stack, Object.entries(own));
        if (seen.length > 20) break;
      }
      return JSON.stringify(seen);
    };
    test("a fetch that rejects with the request data does not leak the refresh token", async () => {
      const tokenDir = await setup();
      const leaky = () =>
        Promise.reject(
          Object.assign(
            new TypeError(
              "fetch failed for grant_type=refresh_token&refresh_token=refresh-old",
            ),
            { body: "refresh_token=refresh-old", code: "ECONNRESET" },
          ),
        ) as never;
      const error = await failure((await call(tokenDir, leaky)).run());
      assert.strictEqual(error.code, "refresh-failed");
      assert.ok(!dumpOf(error).includes("refresh-old"), dumpOf(error));
      assert.ok(String((error.cause as Error)?.message).includes("TypeError"));
    });

    test("a name, a code or a nested code that holds the token is not copied", async () => {
      const shapes = [
        { code: "refresh-old" },
        { name: "refresh-old" },
        { code: "ESECRETrefresh_old", name: "refresh-old" },
        { code: "UND_ERR_refresh-old" },
        { cause: Object.assign(new Error("x"), { code: "refresh-old" }) },
        { cause: Object.assign(new Error("x"), { code: "EREFRESH_OLD" }) },
      ];
      for (const shape of shapes) {
        const tokenDir = await setup();
        const leaky = () =>
          Promise.reject(
            Object.assign(new TypeError("fetch failed"), shape),
          ) as never;
        const error = await failure((await call(tokenDir, leaky)).run());
        assert.strictEqual(error.code, "refresh-failed");
        assert.ok(
          !dumpOf(error).toLowerCase().includes("refresh-old"),
          dumpOf(error),
        );
        assert.ok(!dumpOf(error).includes("REFRESH_OLD"), dumpOf(error));
        assert.ok(!dumpOf(error).includes("refresh_old"), dumpOf(error));
      }
    });

    test("a known name and a known code are kept as labels", async () => {
      const tokenDir = await setup();
      const refused = () =>
        Promise.reject(
          Object.assign(new TypeError("fetch failed"), {
            cause: Object.assign(new Error("x"), { code: "ECONNREFUSED" }),
          }),
        ) as never;
      const error = await failure((await call(tokenDir, refused)).run());
      assert.strictEqual(
        (error.cause as Error).message,
        "TypeError ECONNREFUSED",
      );
    });

    test("a stream that fails with the request data does not leak the refresh token", async () => {
      const tokenDir = await setup();
      const leaky = () =>
        new Response(
          new ReadableStream<Uint8Array>({
            start(stream) {
              stream.error(new Error("broken while sending refresh-old"));
            },
          }),
        );
      const error = await failure((await call(tokenDir, leaky)).run());
      assert.strictEqual(error.code, "refresh-failed");
      assert.ok(!dumpOf(error).includes("refresh-old"), dumpOf(error));
    });
  });

  test("a refresh that keeps a large ID token and stores a large access token reads back", async () => {
    const big = (n: number, tag: string) => `${tag}${"a".repeat(n)}`;
    const idToken = big(1_500_000, "id-");
    const tokenDir = await setup(
      expired({
        tokens: {
          accessToken: "access-old",
          expiresAt: NOW - 1000,
          refreshToken: "refresh-old",
          idToken,
        },
      }),
    );
    const accessToken = jwt({ pad: big(675_000, "") });
    const { run } = await call(tokenDir, () =>
      ok({ access_token: accessToken, refresh_token: "refresh-new" }),
    );
    assert.strictEqual((await run()).accessToken, accessToken);
    const stored = storedTokens(tokenDir);
    assert.strictEqual(stored?.refreshToken, "refresh-new");
    assert.strictEqual(stored?.idToken, idToken);
  });

  test("an abort reason that holds the token is not copied into the cause", async () => {
    const reason = Object.assign(
      new TypeError("fetch aborted: refresh_token=refresh-old"),
      {
        body: "refresh_token=refresh-old",
        cause: new Error("refresh-old"),
      },
    );
    const controller = new AbortController();
    const tokenDir = await setup();
    const { run } = await call(tokenDir, () => ok(), {
      signal: controller.signal,
      onEvent: (event: AuthEvent) => {
        if (event.type === "progress") {
          controller.abort(reason);
        }
      },
    });
    const error = await failure(run());
    assert.strictEqual(error.code, "aborted");
    assert.ok(!chainDump(error).includes("refresh-old"), chainDump(error));
    assert.strictEqual((error.cause as Error).message, "TypeError");
  });

  test("an error label of the IdP that is not a fixed OAuth label is dropped", async () => {
    for (const label of ["refresh-old", "refresh_old"]) {
      const tokenDir = await setup();
      const { run } = await call(tokenDir, () =>
        jsonResponse({ error: label }, 400),
      );
      const error = await failure(run());
      assert.strictEqual(error.code, "login-required");
      assert.deepStrictEqual(error.details, {
        key: KEY,
        reason: "refresh-rejected",
      });
      assert.ok(!chainDump(error).includes(label), chainDump(error));
    }
  });

  test("a stored file over the read limit fails the call with EFBIG and stays", async () => {
    const tokenDir = freshTokenDir();
    const file = writeRaw(
      tokenDir,
      KEY,
      `${JSON.stringify({ version: 9, key: KEY })}${" ".repeat(MAX_FILE_BYTES)}`,
    );
    const { fake, run } = await call(tokenDir, () => ok());
    const error = await failure(run());
    assert.strictEqual(error.code, "storage-failed");
    assert.strictEqual(
      (error.details as { systemCode?: string }).systemCode,
      "EFBIG",
    );
    assert.strictEqual(fake.calls.length, 0);
    assert.ok(readFileSync(file, "utf8").length > MAX_FILE_BYTES);
  });

  test("an answer that is too large gives refresh-failed", async () => {
    const tokenDir = await setup();
    const big = () =>
      new Response(`{"access_token":"${"a".repeat(1024 * 1024 + 1)}"}`);
    assert.strictEqual(
      (await failure((await call(tokenDir, big)).run())).code,
      "refresh-failed",
    );
  });

  test("a request that exceeds the time limit gives refresh-failed", async () => {
    const tokenDir = await setup();
    const hang = ({ init }: { init: RequestInit | undefined }) =>
      new Promise<Response>((_, reject) => {
        init?.signal?.addEventListener("abort", () =>
          reject(init.signal?.reason),
        );
      });
    const { run } = await call(
      tokenDir,
      hang,
      {},
      { ...FAST, requestTimeoutMs: 20 },
    );
    assert.strictEqual((await failure(run())).code, "refresh-failed");
  });

  /** A complete token answer on a stream that never ends. `onOpen` runs when the body starts. */
  const neverEnds =
    (onOpen: () => void = () => undefined) =>
    () =>
      new Response(
        new ReadableStream<Uint8Array>({
          start(stream) {
            stream.enqueue(
              new TextEncoder().encode(
                JSON.stringify({
                  access_token: ACCESS_NEW,
                  refresh_token: "refresh-new",
                  expires_in: 3600,
                }),
              ),
            );
            onOpen();
          },
        }),
        { headers: { "content-type": "application/json" } },
      );

  test("a complete answer that never ends is stored, and the call fails at the time limit", async () => {
    const tokenDir = await setup();
    const { run } = await call(
      tokenDir,
      neverEnds(),
      {},
      { ...FAST, requestTimeoutMs: 30 },
    );
    assert.strictEqual((await failure(run())).code, "refresh-failed");
    // The answer holds a rotated refresh token, so the package keeps it.
    assert.strictEqual(storedTokens(tokenDir)?.accessToken, ACCESS_NEW);
    assert.strictEqual(storedTokens(tokenDir)?.refreshToken, "refresh-new");
  });

  test("a cancel by the host in the same turn as a ready answer still stores the tokens", async () => {
    const tokenDir = await setup();
    const controller = new AbortController();
    const ready = () => {
      queueMicrotask(() => controller.abort());
      return jsonResponse({
        access_token: ACCESS_NEW,
        refresh_token: "refresh-new",
        expires_in: 3600,
      });
    };
    const { run } = await call(tokenDir, ready, { signal: controller.signal });
    assert.strictEqual((await failure(run())).code, "aborted");
    assert.strictEqual(storedTokens(tokenDir)?.refreshToken, "refresh-new");
  });

  test("a fetch that errors the body stream at the time limit still stores the complete answer", async () => {
    const tokenDir = await setup();
    // The stream delivers a complete answer, then fails the pending read when the signal fires.
    const erroring: Responder = (call) =>
      new Response(
        new ReadableStream<Uint8Array>({
          start(stream) {
            stream.enqueue(
              new TextEncoder().encode(
                JSON.stringify({
                  access_token: ACCESS_NEW,
                  refresh_token: "refresh-new",
                  expires_in: 3600,
                }),
              ),
            );
            call.init?.signal?.addEventListener(
              "abort",
              () => stream.error(new Error("stream failed: refresh-new")),
              { once: true },
            );
          },
        }),
        { headers: { "content-type": "application/json" } },
      );
    const { run } = await call(
      tokenDir,
      erroring,
      {},
      { ...FAST, requestTimeoutMs: 30 },
    );
    const error = await failure(run());
    assert.strictEqual(error.code, "refresh-failed");
    assert.ok(!JSON.stringify(error).includes("refresh-new"));
    assert.strictEqual(storedTokens(tokenDir)?.refreshToken, "refresh-new");
  });

  test("an incomplete answer that never ends is not stored", async () => {
    const tokenDir = await setup();
    const partial = () =>
      new Response(
        new ReadableStream<Uint8Array>({
          start(stream) {
            stream.enqueue(new TextEncoder().encode('{"access_token":"a'));
          },
        }),
      );
    const { run } = await call(
      tokenDir,
      partial,
      {},
      { ...FAST, requestTimeoutMs: 30 },
    );
    assert.strictEqual((await failure(run())).code, "refresh-failed");
    assert.strictEqual(storedTokens(tokenDir)?.accessToken, "access-old");
  });

  describe("a cancel by the host while the answer is read", () => {
    /** A body that fails right after the host cancels. The transport fails with the cancel. */
    const failsAfterCancel =
      (status: number, controller: AbortController) => () =>
        new Response(
          new ReadableStream<Uint8Array>({
            start(stream) {
              setTimeout(() => {
                controller.abort();
                stream.error(new DOMException("aborted", "AbortError"));
              }, 5);
            },
          }),
          { status },
        );

    for (const status of [200, 400]) {
      test(`a body of a ${status} answer that fails after the cancel gives aborted`, async () => {
        const tokenDir = await setup();
        const controller = new AbortController();
        const { run } = await call(
          tokenDir,
          failsAfterCancel(status, controller),
          { signal: controller.signal },
          { ...FAST, requestTimeoutMs: 2000 },
        );
        assert.strictEqual((await failure(run())).code, "aborted");
        assert.strictEqual(storedTokens(tokenDir)?.accessToken, "access-old");
      });
    }

    test("a 5xx answer after the cancel gives aborted", async () => {
      const tokenDir = await setup();
      const controller = new AbortController();
      const busy = () => {
        queueMicrotask(() => controller.abort());
        return new Response("x", { status: 503 });
      };
      const { run } = await call(tokenDir, busy, { signal: controller.signal });
      assert.strictEqual((await failure(run())).code, "aborted");
    });

    test("a body that fails with no cancel is still refresh-failed", async () => {
      const tokenDir = await setup();
      const broken = () =>
        new Response(
          new ReadableStream<Uint8Array>({
            start(stream) {
              stream.error(new Error("broken"));
            },
          }),
        );
      const { run } = await call(tokenDir, broken);
      assert.strictEqual((await failure(run())).code, "refresh-failed");
    });
  });

  test("a cancel by the host during the request does not cancel it, the tokens are stored, then the call gives aborted", async () => {
    const tokenDir = await setup();
    const controller = new AbortController();
    let fetchSignal: AbortSignal | undefined;
    const answer = ({ init }: { init: RequestInit | undefined }) => {
      fetchSignal = init?.signal ?? undefined;
      // The host cancels before the headers arrive.
      controller.abort();
      return jsonResponse({
        access_token: ACCESS_NEW,
        refresh_token: "refresh-new",
        expires_in: 3600,
      });
    };
    const { run } = await call(tokenDir, answer, { signal: controller.signal });
    assert.strictEqual((await failure(run())).code, "aborted");
    assert.strictEqual(fetchSignal?.aborted, false);
    assert.strictEqual(storedTokens(tokenDir)?.refreshToken, "refresh-new");
  });

  test("a cancel by the host before the send gives aborted and sends no request", async () => {
    const tokenDir = await setup();
    const { fake, run } = await call(tokenDir, () => ok(), {
      signal: AbortSignal.abort(),
    });
    assert.strictEqual((await failure(run())).code, "aborted");
    assert.strictEqual(fake.calls.length, 0);
    assert.strictEqual(storedTokens(tokenDir)?.accessToken, "access-old");
  });
});

describe("getAccessToken: lock", () => {
  const holdLock = async (tokenDir: string, whileHeld: () => Promise<void>) => {
    const contended = deferred();
    const holder = withLoginLock(
      { tokenDir },
      ownerOf(KEY),
      async () => {
        await contended.promise;
        await whileHeld();
      },
      FAST,
    );
    return { holder, onLockContended: contended.resolve };
  };

  test("a lock that was lost before the request sends no request", async () => {
    const tokenDir = await setup();
    const { fake, run } = await call(tokenDir, () => jsonResponse({}), {
      onEvent: (event: AuthEvent) => {
        if (event.type === "progress" && event.phase === "refresh") {
          writeFileSync(
            join(tokenDir, `${ownerOf(KEY).hash}.lock`),
            "another-holder",
          );
        }
      },
    });
    assert.strictEqual((await failure(run())).code, "lock-timeout");
    assert.strictEqual(fake.calls.length, 0);
  });

  test("a call skips the refresh when another process refreshed while it waited", async () => {
    const tokenDir = await setup();
    const { holder, onLockContended } = await holdLock(tokenDir, () =>
      writeLogin(
        heldStub(tokenDir),
        loginFile(KEY, {
          tokens: {
            accessToken: "by-other",
            expiresAt: NOW + 600_000,
            refreshToken: "r2",
          },
        }),
      ),
    );
    const { fake, run } = await call(
      tokenDir,
      () => ok(),
      {},
      { ...FAST, onLockContended },
    );
    assert.strictEqual((await run()).accessToken, "by-other");
    await holder;
    assert.strictEqual(fake.calls.length, 0);
  });

  test("a call that waited for a logout gives login-required and writes no file", async () => {
    const tokenDir = await setup();
    const { removeLogin } = await import("../../src/store/index.ts");
    const { holder, onLockContended } = await holdLock(tokenDir, () =>
      removeLogin(heldStub(tokenDir), ownerOf(KEY).hash),
    );
    const { fake, run } = await call(
      tokenDir,
      () => ok(),
      {},
      { ...FAST, onLockContended },
    );
    const error = await failure(run());
    assert.deepStrictEqual(
      [error.code, error.details],
      ["login-required", { key: KEY, reason: "no-stored-data" }],
    );
    await holder;
    assert.strictEqual(fake.calls.length, 0);
    assert.strictEqual(
      readLogin({ tokenDir }, ownerOf(KEY).hash).kind,
      "missing",
    );
  });

  test("a lock that is held too long gives lock-timeout", async () => {
    const tokenDir = await setup();
    const release = deferred();
    const started = deferred();
    const holder = withLoginLock(
      { tokenDir },
      ownerOf(KEY),
      async () => {
        started.resolve();
        await release.promise;
      },
      FAST,
    );
    await started.promise;
    const { fake, run } = await call(
      tokenDir,
      () => ok(),
      {},
      { ...FAST, lockTimeoutMs: 50 },
    );
    assert.strictEqual((await failure(run())).code, "lock-timeout");
    assert.strictEqual(fake.calls.length, 0);
    release.resolve();
    await holder;
  });
});

describe("getAccessToken: the expiry in the answer", () => {
  const expiry = async (response: Response) => {
    const tokenDir = await setup();
    return (await (await call(tokenDir, () => response)).run()).expiresAt;
  };

  test("a text expires_in is a number of seconds", async () => {
    assert.strictEqual(await expiry(ok({ expires_in: "300" })), NOW + 300_000);
  });

  test("with no expires_in, the exp claim of the access token decides", async () => {
    const exp = Math.floor(NOW / 1000) + 900;
    const response = jsonResponse({ access_token: jwt({ exp }) });
    assert.strictEqual(await expiry(response), exp * 1000);
  });

  test("a huge expires_in is clamped, and the stored login stays readable", async () => {
    const tokenDir = await setup();
    const { run } = await call(tokenDir, () =>
      ok({ expires_in: 1e308, refresh_token: "refresh-new" }),
    );
    const { expiresAt } = await run();
    assert.strictEqual(expiresAt, NOW + MAX_LIFETIME_MS);
    const stored = readLogin({ tokenDir }, ownerOf(KEY).hash);
    assert.ok(stored.kind === "ok");
    assert.strictEqual(stored.file.tokens.expiresAt, expiresAt);
    assert.strictEqual(stored.file.tokens.refreshToken, "refresh-new");
  });

  test("a text expires_in that is huge is clamped too", async () => {
    assert.strictEqual(
      await expiry(ok({ expires_in: "9".repeat(400) })),
      NOW + MAX_LIFETIME_MS,
    );
  });

  test("an exp claim that overflows is ignored, and the default lifetime applies", async () => {
    const response = jsonResponse({ access_token: jwt({ exp: 1e308 }) });
    assert.strictEqual(await expiry(response), NOW + DEFAULT_LIFETIME_MS);
  });

  test("with no expires_in and no usable exp, a short default lifetime applies", async () => {
    assert.strictEqual(
      await expiry(jsonResponse({ access_token: jwt() })),
      NOW + DEFAULT_LIFETIME_MS,
    );
    assert.strictEqual(
      await expiry(jsonResponse({ access_token: jwt({ exp: "soon" }) })),
      NOW + DEFAULT_LIFETIME_MS,
    );
  });

  test("an expires_in that is not usable gives refresh-failed with no token text", async () => {
    const tokenDir = await setup();
    const response = jsonResponse({
      access_token: "SECRET-TOKEN",
      expires_in: "abc",
    });
    const error = await failure((await call(tokenDir, () => response)).run());
    assert.strictEqual(error.code, "refresh-failed");
    assert.ok(
      !JSON.stringify([error.message, error.details]).includes("SECRET-TOKEN"),
    );
  });
});

describe("getAccessToken: a cancel by the host after the answer", () => {
  /** A 2xx answer whose body stream aborts the signal in the middle of the body. */
  const abortingBody = (controller: AbortController): Response => {
    const text = JSON.stringify({
      access_token: ACCESS_NEW,
      expires_in: 300,
      refresh_token: "refresh-rotated",
    });
    const parts = [text.slice(0, 20), text.slice(20)].map((t) =>
      new TextEncoder().encode(t),
    );
    let step = 0;
    return new Response(
      new ReadableStream<Uint8Array>({
        pull(stream) {
          const part = parts[step++];
          if (step === 2) {
            controller.abort();
          }
          try {
            if (part) {
              stream.enqueue(part);
            } else {
              stream.close();
            }
          } catch {
            // A cancelled stream refuses more data.
          }
        },
      }),
      { status: 200, headers: { "content-type": "application/json" } },
    );
  };

  test("the rotated refresh token is stored, then the call gives aborted", async () => {
    const tokenDir = await setup();
    const controller = new AbortController();
    const { run } = await call(tokenDir, () => abortingBody(controller), {
      signal: controller.signal,
    });
    assert.strictEqual((await failure(run())).code, "aborted");
    assert.deepStrictEqual(storedTokens(tokenDir), {
      accessToken: ACCESS_NEW,
      expiresAt: NOW + 300_000,
      obtainedAt: NOW,
      refreshToken: "refresh-rotated",
      idToken: "id-old",
    });
  });
});

describe("getAccessToken: a fetch that ignores the signal", () => {
  const never = () => new Promise<Response>(() => undefined);

  test("the time limit ends the call with refresh-failed", async () => {
    const tokenDir = await setup();
    const { run } = await call(
      tokenDir,
      never,
      {},
      { ...FAST, requestTimeoutMs: 20 },
    );
    assert.strictEqual((await failure(run())).code, "refresh-failed");
  });

  test("a cancel by the host ends the call with aborted", async () => {
    const tokenDir = await setup();
    const controller = new AbortController();
    const { run } = await call(
      tokenDir,
      () => {
        queueMicrotask(() => controller.abort());
        return never();
      },
      { signal: controller.signal },
      // A refresh is not cancelled after the send, so the call waits for the time limit.
      { ...FAST, requestTimeoutMs: 20 },
    );
    assert.strictEqual((await failure(run())).code, "aborted");
  });
});

describe("getAccessToken: two holders of one lock", () => {
  const otherProcessStores = (
    tokenDir: string,
    file = loginFile(KEY, {
      tokens: {
        accessToken: "by-other",
        expiresAt: NOW + 600_000,
        refreshToken: "refresh-by-other",
      },
    }),
  ) => writeLogin(heldStub(tokenDir), file);

  test("a rejection after another process stored a new refresh token gives the stored token", async () => {
    const tokenDir = await setup();
    const { run } = await call(tokenDir, async () => {
      await otherProcessStores(tokenDir);
      return jsonResponse({ error: "invalid_grant" }, 400);
    });
    assert.deepStrictEqual(await run(), {
      accessToken: "by-other",
      expiresAt: NOW + 600_000,
    });
  });

  test("a rejection with the same stored refresh token gives login-required", async () => {
    const tokenDir = await setup();
    const same = loginFile(KEY, {
      tokens: {
        accessToken: "by-other",
        expiresAt: NOW + 600_000,
        refreshToken: "refresh-old",
      },
    });
    const { run } = await call(tokenDir, async () => {
      await otherProcessStores(tokenDir, same);
      return jsonResponse({ error: "invalid_grant" }, 400);
    });
    assert.strictEqual((await failure(run())).code, "login-required");
  });

  test("a rejection after another process stored an expired token gives login-required", async () => {
    const tokenDir = await setup();
    const stale = loginFile(KEY, {
      tokens: {
        accessToken: "by-other",
        expiresAt: NOW - 1,
        refreshToken: "refresh-by-other",
      },
    });
    const { run } = await call(tokenDir, async () => {
      await otherProcessStores(tokenDir, stale);
      return jsonResponse({ error: "invalid_grant" }, 400);
    });
    assert.strictEqual((await failure(run())).code, "login-required");
  });

  test("a call that lost its lock does not write the file", async () => {
    const tokenDir = await setup();
    const hash = ownerOf(KEY).hash;
    const { run } = await call(tokenDir, () => {
      writeFileSync(join(tokenDir, `${hash}.lock`), "another-holder");
      return ok({ refresh_token: "refresh-rotated" });
    });
    const error = await failure(run());
    assert.strictEqual(error.code, "lock-timeout");
    assert.strictEqual(storedTokens(tokenDir)?.accessToken, "access-old");
    assert.strictEqual(
      readFileSync(join(tokenDir, `${hash}.lock`), "utf8"),
      "another-holder",
    );
  });
});

describe("getAccessToken: forceRefresh", () => {
  const force = (tokenDir: string, extra: object = {}) => {
    const fake = fakeFetch(() => ok());
    const ctx = {
      tokenDir,
      fetch: fake.fetch,
      now: () => NOW,
      allowedHosts: STORED_ALLOWED_HOSTS,
      ...extra,
    };
    return {
      fake,
      run: (internals: StoreInternals = FAST) =>
        getAccessTokenCore(
          { key: KEY, targetUrl: "http://localhost", forceRefresh: true },
          ctx,
          internals,
        ),
    };
  };

  test("a valid token is refreshed with one request and the new tokens are stored", async () => {
    const tokenDir = await setup(loginFile(KEY));
    const { fake, run } = force(tokenDir);
    const result = await run();
    assert.strictEqual(result.accessToken, ACCESS_NEW);
    assert.strictEqual(fake.calls.length, 1);
    assert.strictEqual(storedTokens(tokenDir)?.accessToken, ACCESS_NEW);
  });

  test("without the flag, or with false, a valid token is used", async () => {
    const tokenDir = await setup(loginFile(KEY));
    const fake = fakeFetch(() => ok());
    const ctx = {
      tokenDir,
      fetch: fake.fetch,
      now: () => NOW,
      allowedHosts: STORED_ALLOWED_HOSTS,
    };
    for (const input of [
      { key: KEY, targetUrl: "http://localhost" },
      { key: KEY, targetUrl: "http://localhost", forceRefresh: false },
    ]) {
      assert.strictEqual(
        (await getAccessTokenCore(input, ctx, FAST)).accessToken,
        "access-old",
      );
    }
    assert.strictEqual(fake.calls.length, 0);
  });

  test("a valid token with no refresh token gives login-required no-refresh-token", async () => {
    const tokenDir = await setup(
      loginFile(KEY, {
        tokens: { accessToken: "a", expiresAt: NOW + 3_600_000 },
      }),
    );
    const { fake, run } = force(tokenDir);
    const error = await failure(run());
    assert.deepStrictEqual(
      [error.code, error.details],
      ["login-required", { key: KEY, reason: "no-refresh-token" }],
    );
    assert.strictEqual(fake.calls.length, 0);
  });

  test("an unknown key gives login-required no-stored-data", async () => {
    const { run } = force(freshTokenDir());
    const error = await failure(run());
    assert.deepStrictEqual(
      [error.code, error.details],
      ["login-required", { key: KEY, reason: "no-stored-data" }],
    );
  });

  test("a cancel before the call gives aborted and sends no request", async () => {
    const tokenDir = await setup(loginFile(KEY));
    const { fake, run } = force(tokenDir, { signal: AbortSignal.abort() });
    assert.strictEqual((await failure(run())).code, "aborted");
    assert.strictEqual(fake.calls.length, 0);
  });

  const holdLock = (tokenDir: string, whileHeld: () => Promise<void>) => {
    const contended = deferred();
    const holder = withLoginLock(
      { tokenDir },
      ownerOf(KEY),
      async () => {
        await contended.promise;
        await whileHeld();
      },
      FAST,
    );
    return { holder, onLockContended: contended.resolve };
  };

  test("a call that waited while another process refreshed uses that token and sends no request", async () => {
    const tokenDir = await setup(loginFile(KEY));
    const { holder, onLockContended } = holdLock(tokenDir, () =>
      writeLogin(
        heldStub(tokenDir),
        loginFile(KEY, {
          tokens: {
            accessToken: "by-other",
            expiresAt: NOW + 600_000,
            refreshToken: "r2",
          },
        }),
      ),
    );
    const { fake, run } = force(tokenDir);
    assert.strictEqual(
      (await run({ ...FAST, onLockContended })).accessToken,
      "by-other",
    );
    await holder;
    assert.strictEqual(fake.calls.length, 0);
  });

  test("a call that waited and found the same token refreshes", async () => {
    const tokenDir = await setup(loginFile(KEY));
    const { holder, onLockContended } = holdLock(tokenDir, async () => {});
    const { fake, run } = force(tokenDir);
    assert.strictEqual(
      (await run({ ...FAST, onLockContended })).accessToken,
      ACCESS_NEW,
    );
    await holder;
    assert.strictEqual(fake.calls.length, 1);
  });

  test("a call that waited and found another token that is expired refreshes", async () => {
    const tokenDir = await setup(loginFile(KEY));
    const { holder, onLockContended } = holdLock(tokenDir, () =>
      writeLogin(
        heldStub(tokenDir),
        loginFile(KEY, {
          tokens: {
            accessToken: "by-other",
            expiresAt: NOW - 1,
            refreshToken: "r2",
          },
        }),
      ),
    );
    const { fake, run } = force(tokenDir);
    assert.strictEqual(
      (await run({ ...FAST, onLockContended })).accessToken,
      ACCESS_NEW,
    );
    await holder;
    assert.strictEqual(fake.calls.length, 1);
  });

  test("a call that waited while another process logged out gives login-required", async () => {
    const tokenDir = await setup(loginFile(KEY));
    const { removeLogin } = await import("../../src/store/index.ts");
    const { holder, onLockContended } = holdLock(tokenDir, () =>
      removeLogin(heldStub(tokenDir), ownerOf(KEY).hash),
    );
    const { fake, run } = force(tokenDir);
    const error = await failure(run({ ...FAST, onLockContended }));
    assert.deepStrictEqual(
      [error.code, error.details],
      ["login-required", { key: KEY, reason: "no-stored-data" }],
    );
    await holder;
    assert.strictEqual(fake.calls.length, 0);
  });
});

describe("getAccessToken: validity margin", () => {
  const withLifetime = (lifetimeMs: number, leftMs: number) => {
    const expiresAt = NOW + leftMs;
    return loginFile(KEY, {
      tokens: {
        accessToken: "a",
        expiresAt,
        refreshToken: "r",
        obtainedAt: expiresAt - lifetimeMs,
      },
    });
  };
  const refreshes = async (file: ReturnType<typeof loginFile>) => {
    const { fake, run } = await call(await setup(file), () => ok());
    await run();
    return fake.calls.length === 1;
  };

  test("a token with a life of 20 s is refreshed when 10 s is left", async () => {
    assert.strictEqual(await refreshes(withLifetime(20_000, 10_000)), true);
  });

  test("a token with a life of 20 s is used while more than 10 s is left", async () => {
    assert.strictEqual(await refreshes(withLifetime(20_000, 10_001)), false);
  });

  test("a token with a life of 20 s is refreshed when 5 s is left", async () => {
    assert.strictEqual(await refreshes(withLifetime(20_000, 5_000)), true);
  });

  test("a token with a life of 10 minutes is refreshed when 30 s is left", async () => {
    assert.strictEqual(await refreshes(withLifetime(600_000, 30_000)), true);
  });

  test("a token with a life of 10 minutes is used while more than 30 s is left", async () => {
    assert.strictEqual(await refreshes(withLifetime(600_000, 30_001)), false);
  });

  test("a token with a life of exactly 60 s uses the margin of 30 s", async () => {
    assert.strictEqual(await refreshes(withLifetime(60_000, 30_000)), true);
    assert.strictEqual(await refreshes(withLifetime(60_000, 30_001)), false);
  });

  test("a token file without the time of issue uses the margin of 30 s", async () => {
    const old = (leftMs: number) =>
      loginFile(KEY, {
        tokens: {
          accessToken: "a",
          expiresAt: NOW + leftMs,
          refreshToken: "r",
        },
      });
    assert.strictEqual(await refreshes(old(30_000)), true);
    assert.strictEqual(await refreshes(old(30_001)), false);
  });

  test("a time of issue that is not before the expiry uses the margin of 30 s", async () => {
    const odd = (leftMs: number) =>
      loginFile(KEY, {
        tokens: {
          accessToken: "a",
          expiresAt: NOW + leftMs,
          refreshToken: "r",
          obtainedAt: NOW + leftMs + 1000,
        },
      });
    assert.strictEqual(await refreshes(odd(30_000)), true);
    assert.strictEqual(await refreshes(odd(30_001)), false);
  });

  test("a slow answer does not make the token live longer: the time is read before the request", async () => {
    const tokenDir = await setup();
    let now = NOW;
    const { run } = await call(
      tokenDir,
      () => {
        // The endpoint needs 30 s to answer.
        now = NOW + 30_000;
        return ok({ expires_in: 60 });
      },
      { now: () => now },
    );
    await run();
    const tokens = storedTokens(tokenDir);
    assert.strictEqual(tokens?.obtainedAt, NOW);
    assert.strictEqual(tokens?.expiresAt, NOW + 60_000);
  });

  describe("an answer with no expires_in and a JWT exp", () => {
    const jwtWithExp = (expMs: number) =>
      jwt({ exp: Math.floor(expMs / 1000) });

    test("an exp at or before now gives refresh-failed, and the rotated refresh token is stored", async () => {
      const tokenDir = await setup();
      const { run } = await call(tokenDir, () =>
        ok({
          access_token: jwtWithExp(NOW - 1000),
          expires_in: undefined,
          refresh_token: "rotated",
        }),
      );
      const error = await run().then(
        () => undefined,
        (e: unknown) => e,
      );
      assert.ok(isAuthError(error));
      assert.strictEqual(error.code, "refresh-failed");
      assert.deepStrictEqual(error.details, { key: KEY });
      assert.strictEqual(storedTokens(tokenDir)?.refreshToken, "rotated");
    });

    test("an exp in the future still succeeds", async () => {
      const tokenDir = await setup();
      const access = jwtWithExp(NOW + 600_000);
      const { run } = await call(tokenDir, () =>
        ok({ access_token: access, expires_in: undefined }),
      );
      assert.strictEqual((await run()).accessToken, access);
    });
  });

  test("a refresh stores the time of the request as the time of issue", async () => {
    const tokenDir = await setup();
    const { run } = await call(tokenDir, () => ok({ expires_in: 20 }));
    await run();
    const tokens = storedTokens(tokenDir);
    assert.strictEqual(tokens?.obtainedAt, NOW);
    assert.strictEqual(tokens?.expiresAt, NOW + 20_000);
  });

  test("a token that a refresh stored with a life of 20 s is refreshed again when 10 s is left", async () => {
    const tokenDir = await setup();
    let now = NOW;
    const fake = fakeFetch(() => ok({ expires_in: 20 }));
    const ctx = {
      tokenDir,
      fetch: fake.fetch,
      now: () => now,
      allowedHosts: STORED_ALLOWED_HOSTS,
    };
    await getAccessTokenCore(
      { key: KEY, targetUrl: "http://localhost" },
      ctx,
      FAST,
    );
    assert.strictEqual(fake.calls.length, 1);
    now = NOW + 9_999;
    await getAccessTokenCore(
      { key: KEY, targetUrl: "http://localhost" },
      ctx,
      FAST,
    );
    assert.strictEqual(fake.calls.length, 1);
    now = NOW + 10_000;
    await getAccessTokenCore(
      { key: KEY, targetUrl: "http://localhost" },
      ctx,
      FAST,
    );
    assert.strictEqual(fake.calls.length, 2);
  });

  test("a call that waited for the lock applies the margin to the token of another process", async () => {
    const tokenDir = await setup();
    const { holder, onLockContended } = (() => {
      const contended = deferred();
      const h = withLoginLock(
        { tokenDir },
        ownerOf(KEY),
        async () => {
          await contended.promise;
          await writeLogin(heldStub(tokenDir), withLifetime(20_000, 10_001));
        },
        FAST,
      );
      return { holder: h, onLockContended: contended.resolve };
    })();
    const { run } = await call(
      tokenDir,
      () => ok(),
      {},
      {
        ...FAST,
        onLockContended,
      },
    );
    assert.strictEqual((await run()).accessToken, "a");
    await holder;
  });
});

describe("getAccessToken: the check of the access token in the answer", () => {
  const cases: [string, string, object][] = [
    [
      "another issuer",
      jwt({ iss: "https://evil.example.com" }),
      {
        reason: "issuer-mismatch",
        expected: ISSUER,
        actual: "https://evil.example.com",
      },
    ],
    [
      "an audience that is not accepted",
      jwt({ aud: ["other"] }),
      {
        reason: "audience-mismatch",
        accepted: [AUDIENCE],
        actual: ["other"],
      },
    ],
    ["a token that is not a JWT", "opaque-token", { reason: "not-a-jwt" }],
  ];

  for (const [name, accessToken, details] of cases) {
    test(`${name} gives token-mismatch, keeps the rotated refresh token and stores no access token from the answer`, async () => {
      const tokenDir = await setup();
      const { fake, run } = await call(tokenDir, () =>
        ok({
          access_token: accessToken,
          refresh_token: "refresh-new",
          id_token: "id-new",
        }),
      );
      const error = await failure(run());
      assert.strictEqual(error.code, "token-mismatch");
      assert.deepStrictEqual(error.details, details);
      const stored = storedTokens(tokenDir);
      assert.strictEqual(stored?.refreshToken, "refresh-new");
      assert.strictEqual(stored?.accessToken, "access-old");
      assert.ok((stored?.expiresAt ?? NOW) <= NOW - 1);
      assert.strictEqual(stored?.idToken, "id-old");
      assert.ok(!JSON.stringify(stored).includes(accessToken));
      // The next call refreshes again. It never serves a cached token.
      const second = await failure(run());
      assert.strictEqual(second.code, "token-mismatch");
      assert.strictEqual(fake.calls.length, 2);
    });
  }

  test("the identity of the login stays", async () => {
    const tokenDir = await setup();
    const { run } = await call(tokenDir, () =>
      ok({ access_token: jwt({ iss: "https://evil.example.com", sub: "x" }) }),
    );
    await failure(run());
    const read = readLogin({ tokenDir }, ownerOf(KEY).hash);
    assert.deepStrictEqual(read.kind === "ok" && read.file.identity, {
      issuer: ISSUER,
      subject: "sub-1",
      username: "ann",
    });
  });

  test("an answer with no new refresh token keeps the old one", async () => {
    const tokenDir = await setup();
    const { run } = await call(tokenDir, () =>
      ok({ access_token: jwt({ aud: ["other"] }) }),
    );
    await failure(run());
    assert.strictEqual(storedTokens(tokenDir)?.refreshToken, "refresh-old");
  });

  test("the claim check comes before the check of the expiry", async () => {
    const tokenDir = await setup();
    const { run } = await call(tokenDir, () =>
      ok({
        access_token: jwt({ iss: "https://evil.example.com", exp: 1 }),
        expires_in: undefined,
      }),
    );
    assert.strictEqual((await failure(run())).code, "token-mismatch");
  });

  test("a file with no accepted audience sets no audience rule", async () => {
    const tokenDir = await setup(expired({ acceptedAudiences: [] }));
    const { run } = await call(tokenDir, () =>
      ok({ access_token: jwt({ aud: ["anything"] }) }),
    );
    assert.ok((await run()).accessToken);
  });

  test("forceRefresh checks the token too", async () => {
    const tokenDir = await setup(loginFile(KEY));
    const fake = fakeFetch(() =>
      ok({ access_token: jwt({ iss: "https://evil.example.com" }) }),
    );
    const ctx = {
      tokenDir,
      fetch: fake.fetch,
      now: () => NOW,
      allowedHosts: STORED_ALLOWED_HOSTS,
    };
    const error = await failure(
      getAccessTokenCore(
        { key: KEY, targetUrl: "http://localhost", forceRefresh: true },
        ctx,
        FAST,
      ),
    );
    assert.strictEqual(error.code, "token-mismatch");
    assert.ok((storedTokens(tokenDir)?.expiresAt ?? NOW) <= NOW - 1);
  });
});

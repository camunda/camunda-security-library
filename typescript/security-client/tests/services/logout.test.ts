import assert from "node:assert";
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { describe, test } from "node:test";
import type { AuthEvent } from "../../src/context.ts";
import { isAuthError } from "../../src/errors.ts";
import { listLogins, logout, logoutAll } from "../../src/index.ts";
import { getAccessTokenCore } from "../../src/services/get-access-token.ts";
import {
  listLoginsWith,
  logoutAllWith,
  logoutWith,
} from "../../src/services/logout.ts";
import {
  ownerOf,
  type StoreInternals,
  saveLogin,
  withLoginLock,
} from "../../src/store/index.ts";
import { MAX_FILE_BYTES } from "../../src/store/safe-fs.ts";
import { deferred } from "../helpers/deferred.ts";
import { chainDump } from "../helpers/dump.ts";
import {
  fakeFetch,
  jsonResponse,
  type Responder,
} from "../helpers/fake-fetch.ts";
import {
  freshTokenDir,
  loginFile,
  NOW,
  posixOnly,
  STORED_ALLOWED_HOSTS,
  tempRoot,
  tokenFileNameOf,
  writeRaw,
} from "../helpers/store.ts";

const FAST: StoreInternals = { lockPollMs: 2, lockTimeoutMs: 5000 };
const fileOf = (dir: string, key: string) => join(dir, tokenFileNameOf(key));
const entryExists = (path: string): boolean => {
  try {
    lstatSync(path);
    return true;
  } catch {
    return false;
  }
};

function context(
  tokenDir: string,
  responder: Responder = () => new Response(null, { status: 200 }),
  extra = {},
) {
  const fake = fakeFetch(responder);
  const events: AuthEvent[] = [];
  return {
    ctx: {
      tokenDir,
      fetch: fake.fetch,
      onEvent: (e: AuthEvent) => events.push(e),
      ...extra,
    },
    fake,
    events,
  };
}

describe("logout", () => {
  test("it revokes the refresh token and removes the file", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile("a"));
    await saveLogin({ tokenDir }, loginFile("b"));
    const { ctx, fake, events } = context(tokenDir);
    assert.deepStrictEqual(await logoutWith({ key: "a" }, ctx, FAST), {
      key: "a",
      status: "logged-out",
      warnings: [],
    });
    assert.strictEqual(existsSync(fileOf(tokenDir, "a")), false);
    assert.ok(existsSync(fileOf(tokenDir, "b")));
    assert.deepStrictEqual(readdirSync(tokenDir).sort(), [
      tokenFileNameOf("b"),
    ]);
    const [request] = fake.calls;
    assert.strictEqual(request?.url, "https://idp.example.com/revoke");
    assert.strictEqual(request?.init?.method, "POST");
    assert.deepStrictEqual(
      Object.fromEntries(new URLSearchParams(String(request?.init?.body))),
      {
        token: "refresh-old",
        token_type_hint: "refresh_token",
        client_id: "cli",
      },
    );
    assert.deepStrictEqual(events, [{ type: "progress", phase: "revocation" }]);
  });

  test("an unknown key is not an error, and the call creates no directory", async () => {
    const tokenDir = freshTokenDir();
    const { ctx, fake } = context(tokenDir);
    assert.deepStrictEqual(await logoutWith({ key: "x" }, ctx, FAST), {
      key: "x",
      status: "not-found",
      warnings: [],
    });
    assert.strictEqual(existsSync(tokenDir), false);
    assert.strictEqual(fake.calls.length, 0);
  });

  const failures: [string, Responder][] = [
    [
      "a 500 answer",
      () => new Response("SECRET-TEXT refresh-old", { status: 500 }),
    ],
    [
      "a 400 answer",
      () => jsonResponse({ error: "unsupported_token_type" }, 400),
    ],
    [
      "a network error",
      () => Promise.reject(new TypeError("fetch failed")) as never,
    ],
  ];
  for (const [name, responder] of failures) {
    test(`${name} at the revocation gives a warning, and the file is removed`, async () => {
      const tokenDir = freshTokenDir();
      await saveLogin({ tokenDir }, loginFile("a"));
      const { ctx, events } = context(tokenDir, responder);
      const result = await logoutWith({ key: "a" }, ctx, FAST);
      assert.strictEqual(result.status, "logged-out");
      assert.strictEqual(result.warnings.length, 1);
      const [warning] = result.warnings;
      assert.strictEqual(warning?.code, "revocation-failed");
      assert.strictEqual(warning?.key, "a");
      assert.ok(!JSON.stringify(warning).includes("SECRET-TEXT"));
      assert.ok(!JSON.stringify(warning).includes("refresh-old"));
      assert.deepStrictEqual(events, [
        { type: "progress", phase: "revocation" },
        { type: "warning", warning },
      ]);
      assert.strictEqual(existsSync(fileOf(tokenDir, "a")), false);
    });
  }

  test("a login with no revocation endpoint gives a warning and sends no request", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin(
      { tokenDir },
      { ...loginFile("a"), revocationEndpoint: undefined },
    );
    const { ctx, fake } = context(tokenDir);
    const result = await logoutWith({ key: "a" }, ctx, FAST);
    assert.strictEqual(result.warnings[0]?.code, "revocation-failed");
    assert.strictEqual(fake.calls.length, 0);
    assert.strictEqual(existsSync(fileOf(tokenDir, "a")), false);
  });

  test("a login with no refresh token has nothing to revoke", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin(
      { tokenDir },
      loginFile("a", { tokens: { accessToken: "x", expiresAt: 1 } }),
    );
    const { ctx, fake } = context(tokenDir);
    assert.deepStrictEqual(await logoutWith({ key: "a" }, ctx, FAST), {
      key: "a",
      status: "logged-out",
      warnings: [],
    });
    assert.strictEqual(fake.calls.length, 0);
  });

  const early: [string, object][] = [
    ["no refresh token", { tokens: { accessToken: "x", expiresAt: 1 } }],
    ["no revocation endpoint", { revocationEndpoint: undefined }],
  ];
  for (const [name, overrides] of early) {
    test(`a cancel from the revocation event keeps the file of a login with ${name}`, async () => {
      const tokenDir = freshTokenDir();
      await saveLogin({ tokenDir }, loginFile("a", overrides));
      const controller = new AbortController();
      const { ctx } = context(tokenDir, undefined, {
        signal: controller.signal,
        onEvent: (event: AuthEvent) => {
          if (event.type === "progress") {
            controller.abort();
          }
        },
      });
      await assert.rejects(
        logoutWith({ key: "a" }, ctx, FAST),
        (e) => isAuthError(e) && e.code === "aborted",
      );
      assert.ok(existsSync(fileOf(tokenDir, "a")));
    });
  }

  const corrupt: [string, (key: string) => string][] = [
    ["a file that is not JSON", () => "{oops"],
    [
      "a file with a wrong shape",
      () => JSON.stringify({ version: 1, key: "a" }),
    ],
    ["a file that is too large", () => "x".repeat(1024 * 1024 + 1)],
  ];
  for (const [name, content] of corrupt) {
    test(`${name} is removed with a revocation-failed warning`, async () => {
      const tokenDir = freshTokenDir();
      const file = writeRaw(tokenDir, "a", content("a"));
      const { ctx, fake, events } = context(tokenDir);
      const result = await logoutWith({ key: "a" }, ctx, FAST);
      assert.strictEqual(result.status, "logged-out");
      assert.strictEqual(result.warnings.length, 1);
      const [warning] = result.warnings;
      assert.deepStrictEqual(
        [
          warning?.code,
          warning?.key,
          warning?.message.includes("cannot be read"),
        ],
        ["revocation-failed", "a", true],
      );
      assert.deepStrictEqual(events, [{ type: "warning", warning }]);
      assert.strictEqual(existsSync(file), false);
      assert.strictEqual(fake.calls.length, 0);
    });
  }

  test("a host abort in the unreadable warning gives aborted and the file stays", async () => {
    const tokenDir = freshTokenDir();
    const file = writeRaw(tokenDir, "a", "{oops");
    const controller = new AbortController();
    const warnings: string[] = [];
    const { ctx } = context(tokenDir, undefined, {
      signal: controller.signal,
      onEvent: (e: AuthEvent) => {
        if (e.type === "warning") {
          warnings.push(e.warning.message);
          controller.abort();
        }
      },
    });
    await assert.rejects(
      logoutWith({ key: "a" }, ctx, FAST),
      (e) => isAuthError(e) && e.code === "aborted",
    );
    assert.strictEqual(existsSync(file), true);
    // The warning comes before the removal, so it must not say that the file is removed.
    assert.strictEqual(warnings.length, 1);
    assert.ok(!/remov/i.test(warnings[0] ?? ""), warnings[0]);
  });

  describe("a host abort in the revocation-failed warning", () => {
    const failingRevoke = () => new Response(null, { status: 500 });
    const abortOnWarning = (controller: AbortController) => ({
      signal: controller.signal,
      onEvent: (e: AuthEvent) => {
        if (e.type === "warning") controller.abort();
      },
    });

    test("logout gives aborted and the file stays", async () => {
      const tokenDir = freshTokenDir();
      await saveLogin({ tokenDir }, loginFile("a"));
      const controller = new AbortController();
      const { ctx } = context(
        tokenDir,
        failingRevoke,
        abortOnWarning(controller),
      );
      await assert.rejects(
        logoutWith({ key: "a" }, ctx, FAST),
        (e) => isAuthError(e) && e.code === "aborted",
      );
      assert.strictEqual(existsSync(fileOf(tokenDir, "a")), true);
    });

    test("logoutAll with one login gives aborted and the file stays", async () => {
      const tokenDir = freshTokenDir();
      await saveLogin({ tokenDir }, loginFile("a"));
      const controller = new AbortController();
      const { ctx } = context(
        tokenDir,
        failingRevoke,
        abortOnWarning(controller),
      );
      await assert.rejects(
        logoutAllWith({}, ctx, FAST),
        (e) => isAuthError(e) && e.code === "aborted",
      );
      assert.strictEqual(existsSync(fileOf(tokenDir, "a")), true);
    });
  });

  test(
    "a file that is not safe and not readable as data is removed with a warning",
    posixOnly,
    async () => {
      const tokenDir = freshTokenDir();
      const file = writeRaw(tokenDir, "a", "{oops");
      chmodSync(file, 0o666);
      const { ctx, fake, events } = context(tokenDir);
      const result = await logoutWith({ key: "a" }, ctx, FAST);
      assert.strictEqual(result.status, "logged-out");
      assert.strictEqual(result.warnings.length, 1);
      assert.strictEqual(result.warnings[0]?.code, "revocation-failed");
      assert.strictEqual(result.warnings[0]?.key, "a");
      assert.deepStrictEqual(events, [
        { type: "warning", warning: result.warnings[0] },
      ]);
      assert.strictEqual(existsSync(file), false);
      assert.strictEqual(fake.calls.length, 0);
    },
  );

  test(
    "a file that is not safe and has the current version is removed",
    posixOnly,
    async () => {
      const tokenDir = freshTokenDir();
      const file = writeRaw(tokenDir, "a", JSON.stringify(loginFile("a")));
      chmodSync(file, 0o666);
      const { ctx } = context(tokenDir);
      assert.strictEqual(
        (await logoutWith({ key: "a" }, ctx, FAST)).status,
        "logged-out",
      );
      assert.strictEqual(existsSync(file), false);
    },
  );

  test(
    "a file that is not safe and has a newer version is not removed",
    posixOnly,
    async () => {
      const tokenDir = freshTokenDir();
      const content = JSON.stringify({ version: 9, key: "a" });
      const file = writeRaw(tokenDir, "a", content);
      chmodSync(file, 0o666);
      const { ctx, fake } = context(tokenDir);
      await assert.rejects(
        logoutWith({ key: "a" }, ctx, FAST),
        (e) =>
          isAuthError(e) &&
          e.code === "unsupported-version" &&
          e.details.found === 9,
      );
      assert.strictEqual(readFileSync(file, "utf8"), content);
      assert.strictEqual(fake.calls.length, 0);
    },
  );

  test(
    "a file that is not safe and cannot be read is not removed",
    posixOnly,
    async (t) => {
      if (process.getuid?.() === 0) {
        t.skip("root can open any file");
        return;
      }
      const tokenDir = freshTokenDir();
      const content = JSON.stringify({ version: 9, key: "a" });
      const file = writeRaw(tokenDir, "a", content);
      // Group and others can write, and the owner has no access. The version is unknown.
      chmodSync(file, 0o026);
      const { ctx, fake } = context(tokenDir);
      await assert.rejects(
        logoutWith({ key: "a" }, ctx, FAST),
        (e) => isAuthError(e) && e.code === "storage-unsafe",
      );
      assert.ok(existsSync(file));
      assert.strictEqual(fake.calls.length, 0);
      chmodSync(file, 0o600);
      assert.strictEqual(readFileSync(file, "utf8"), content);
    },
  );

  test("a symbolic link as the file is removed, and its target stays", async (t) => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile("b"));
    const target = join(tempRoot(), "target");
    writeFileSync(target, "x");
    try {
      symlinkSync(target, fileOf(tokenDir, "a"), "file");
    } catch {
      t.skip("the system does not let this user create a file symlink");
      return;
    }
    const { ctx } = context(tokenDir);
    const result = await logoutWith({ key: "a" }, ctx, FAST);
    assert.strictEqual(result.status, "logged-out");
    assert.strictEqual(entryExists(fileOf(tokenDir, "a")), false);
    assert.strictEqual(readFileSync(target, "utf8"), "x");
    assert.ok(existsSync(fileOf(tokenDir, "b")));
  });

  test("a token directory that is a symbolic link is still refused", async (t) => {
    const root = tempRoot();
    const real = join(root, "real");
    mkdirSync(real, { mode: 0o700 });
    const tokenDir = join(root, "tokens");
    try {
      symlinkSync(real, tokenDir, "dir");
    } catch {
      t.skip("the system does not let this user create a directory symlink");
      return;
    }
    const { ctx } = context(tokenDir);
    await assert.rejects(
      logoutWith({ key: "a" }, ctx, FAST),
      (e) => isAuthError(e) && e.code === "storage-unsafe",
    );
  });

  test("a file with a newer version gives unsupported-version and stays", async () => {
    const tokenDir = freshTokenDir();
    const content = JSON.stringify({ version: 3, key: "a" });
    const file = writeRaw(tokenDir, "a", content);
    const { ctx, fake } = context(tokenDir);
    await assert.rejects(
      logoutWith({ key: "a" }, ctx, FAST),
      (e) => isAuthError(e) && e.code === "unsupported-version",
    );
    assert.strictEqual(readFileSync(file, "utf8"), content);
    assert.strictEqual(fake.calls.length, 0);
  });

  test("a cancel by the host during the revocation keeps the file", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile("a"));
    const controller = new AbortController();
    const { ctx } = context(
      tokenDir,
      ({ init }) =>
        new Promise<Response>((_, reject) => {
          init?.signal?.addEventListener("abort", () =>
            reject(init.signal?.reason),
          );
          controller.abort();
        }),
      { signal: controller.signal },
    );
    await assert.rejects(
      logoutWith({ key: "a" }, ctx, FAST),
      (e) => isAuthError(e) && e.code === "aborted",
    );
    assert.ok(existsSync(fileOf(tokenDir, "a")));
  });

  test("a lock that is held gives lock-timeout and the file stays", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile("a"));
    const release = deferred();
    const started = deferred();
    const holder = withLoginLock(
      { tokenDir },
      ownerOf("a"),
      async () => {
        started.resolve();
        await release.promise;
      },
      FAST,
    );
    await started.promise;
    const { ctx, fake } = context(tokenDir);
    await assert.rejects(
      logoutWith({ key: "a" }, ctx, { ...FAST, lockTimeoutMs: 40 }),
      (e) => isAuthError(e) && e.code === "lock-timeout",
    );
    assert.strictEqual(fake.calls.length, 0);
    release.resolve();
    await holder;
    assert.ok(existsSync(fileOf(tokenDir, "a")));
  });

  test("the public functions take (input, ctx) and work", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile("a"));
    const { ctx } = context(tokenDir);
    assert.strictEqual(logout.length, 2);
    assert.strictEqual((await listLogins({}, ctx)).logins.length, 1);
    assert.strictEqual((await logout({ key: "a" }, ctx)).status, "logged-out");
    assert.deepStrictEqual(await logoutAll({}, ctx), { entries: [] });
  });
});

describe("logoutAll", () => {
  test("it logs out each file", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile("a"));
    await saveLogin({ tokenDir }, loginFile("b"));
    const { ctx, fake } = context(tokenDir);
    const { entries } = await logoutAllWith({}, ctx, FAST);
    assert.deepStrictEqual(entries.map((e) => [e.key, e.status]).sort(), [
      ["a", "logged-out"],
      ["b", "logged-out"],
    ]);
    assert.strictEqual(fake.calls.length, 2);
    assert.deepStrictEqual(readdirSync(tokenDir), []);
  });

  test("it gives the warnings of each entry", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile("a"));
    const { ctx } = context(
      tokenDir,
      () => new Response(null, { status: 500 }),
    );
    const [entry] = (await logoutAllWith({}, ctx, FAST)).entries;
    assert.ok(
      entry?.status === "logged-out" &&
        entry.warnings[0]?.code === "revocation-failed",
    );
  });

  test("one failure does not stop the others", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile("a"));
    await saveLogin({ tokenDir }, loginFile("b"));
    const release = deferred();
    const started = deferred();
    const holder = withLoginLock(
      { tokenDir },
      ownerOf("a"),
      async () => {
        started.resolve();
        await release.promise;
      },
      FAST,
    );
    await started.promise;
    const { ctx } = context(tokenDir);
    const { entries } = await logoutAllWith({}, ctx, {
      ...FAST,
      lockTimeoutMs: 40,
    });
    release.resolve();
    await holder;
    const byKey = Object.fromEntries(entries.map((e) => [e.key, e]));
    const failed = byKey.a;
    assert.ok(failed?.status === "failed");
    assert.strictEqual(failed.error.code, "lock-timeout");
    assert.deepStrictEqual(failed.error.details, { key: "a", timeoutMs: 40 });
    assert.deepStrictEqual(Object.keys(failed.error).sort(), [
      "code",
      "details",
      "message",
    ]);
    assert.strictEqual(byKey.b?.status, "logged-out");
    assert.ok(existsSync(fileOf(tokenDir, "a")));
    assert.strictEqual(existsSync(fileOf(tokenDir, "b")), false);
  });

  test("a corrupt file is unreadable and stays, a newer file fails and stays", async () => {
    const tokenDir = freshTokenDir();
    const corrupt = writeRaw(tokenDir, "c", "{oops");
    const newer = writeRaw(
      tokenDir,
      "n",
      JSON.stringify({ version: 2, key: "n" }),
    );
    const { ctx, fake } = context(tokenDir);
    const { entries } = await logoutAllWith({}, ctx, FAST);
    const byHash = Object.fromEntries(entries.map((e) => [e.fileHash, e]));
    assert.deepStrictEqual(byHash[ownerOf("c").hash], {
      fileHash: ownerOf("c").hash,
      status: "unreadable",
    });
    const failed = byHash[ownerOf("n").hash];
    assert.ok(
      failed?.status === "failed" &&
        failed.error.code === "unsupported-version",
    );
    assert.strictEqual(readFileSync(corrupt, "utf8"), "{oops");
    assert.ok(readFileSync(newer, "utf8").includes('"version":2'));
    assert.strictEqual(fake.calls.length, 0);
  });

  test("a file that is not safe fails and stays", async (t) => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile("a"));
    const target = join(tempRoot(), "target");
    writeFileSync(target, "x");
    try {
      symlinkSync(target, fileOf(tokenDir, "s"), "file");
    } catch {
      t.skip("the system does not let this user create a file symlink");
      return;
    }
    const { ctx } = context(tokenDir);
    const { entries } = await logoutAllWith({}, ctx, FAST);
    const bad = entries.find((e) => e.fileHash === ownerOf("s").hash);
    assert.ok(bad?.status === "failed" && bad.error.code === "storage-unsafe");
    assert.strictEqual(
      entries.find((e) => e.key === "a")?.status,
      "logged-out",
    );
  });

  test("a file that becomes unreadable while the call waits for its lock is unreadable, and stays", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile("a"));
    const release = deferred();
    const started = deferred();
    const holder = withLoginLock(
      { tokenDir },
      ownerOf("a"),
      async () => {
        started.resolve();
        await release.promise;
      },
      FAST,
    );
    await started.promise;
    const { ctx, fake } = context(tokenDir);
    const result = logoutAllWith({}, ctx, {
      ...FAST,
      onLockContended: () => {
        writeFileSync(fileOf(tokenDir, "a"), "{oops");
        release.resolve();
      },
    });
    assert.deepStrictEqual(await result, {
      entries: [{ fileHash: ownerOf("a").hash, status: "unreadable" }],
    });
    await holder;
    assert.strictEqual(readFileSync(fileOf(tokenDir, "a"), "utf8"), "{oops");
    assert.strictEqual(fake.calls.length, 0);
  });

  test("an aborted signal stops the call at once, even with no directory", async () => {
    const { ctx } = context(freshTokenDir(), undefined, {
      signal: AbortSignal.abort(),
    });
    await assert.rejects(
      logoutAllWith({}, ctx, FAST),
      (e) => isAuthError(e) && e.code === "aborted",
    );
  });

  test("an empty or a missing directory gives no entries", async () => {
    const { ctx } = context(freshTokenDir());
    assert.deepStrictEqual(await logoutAllWith({}, ctx, FAST), { entries: [] });
  });

  test("a cancel by the host stops the call", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile("a"));
    const { ctx } = context(tokenDir, undefined, {
      signal: AbortSignal.abort(),
    });
    await assert.rejects(
      logoutAllWith({}, ctx, FAST),
      (e) => isAuthError(e) && e.code === "aborted",
    );
    assert.ok(existsSync(fileOf(tokenDir, "a")));
  });
});

describe("listLogins", () => {
  test("an extra top-level key of the file is not listed", async () => {
    const tokenDir = freshTokenDir();
    writeRaw(
      tokenDir,
      "a",
      JSON.stringify({ ...loginFile("a"), secretExtra: "leak" }),
    );
    const result = await listLoginsWith({}, { tokenDir }, FAST);
    assert.strictEqual(result.logins.length, 1);
    assert.ok(!JSON.stringify(result).includes("leak"));
  });

  test("it gives the stored data with no tokens and no endpoints", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin(
      { tokenDir },
      loginFile("a", { port: 8123, allowHttp: true }),
    );
    const result = await listLoginsWith({}, { tokenDir }, FAST);
    assert.deepStrictEqual(result, {
      logins: [
        {
          key: "a",
          url: "https://oc.example.com",
          issuer: "https://idp.example.com",
          clientId: "cli",
          requestParameters: { scope: "openid offline_access" },
          allowHttp: true,
          port: 8123,
          identity: {
            issuer: "https://idp.example.com",
            subject: "sub-1",
            username: "ann",
          },
        },
      ],
      unreadable: [],
    });
    const text = JSON.stringify(result);
    for (const secret of [
      "access-old",
      "refresh-old",
      "/token",
      "/revoke",
      "/authorize",
    ]) {
      assert.ok(!text.includes(secret), secret);
    }
  });

  test("an aborted signal gives aborted before any file access", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile("a"));
    await assert.rejects(
      listLoginsWith({}, { tokenDir, signal: AbortSignal.abort() }, FAST),
      (e) => isAuthError(e) && e.code === "aborted",
    );
    // The directory is not even checked: a path that is no directory still gives aborted.
    await assert.rejects(
      listLoginsWith(
        {},
        { tokenDir: "relative", signal: AbortSignal.abort() },
        FAST,
      ),
      (e) => isAuthError(e) && e.code === "aborted",
    );
  });

  test("extra properties of the identity are not listed", async () => {
    const tokenDir = freshTokenDir();
    const login = loginFile("a");
    writeRaw(
      tokenDir,
      "a",
      JSON.stringify({
        ...login,
        identity: { ...login.identity, refreshToken: "SECRET-TEXT", extra: 1 },
      }),
    );
    const { logins } = await listLoginsWith({}, { tokenDir }, FAST);
    assert.deepStrictEqual(logins[0]?.identity, login.identity);
    assert.ok(!JSON.stringify(logins).includes("SECRET-TEXT"));
  });

  test("a file with no port gives no port key", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile("a"));
    const [login] = (await listLoginsWith({}, { tokenDir }, FAST)).logins;
    assert.ok(login && !("port" in login));
  });

  test("a corrupt file and a newer file are reported as unreadable", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile("a"));
    writeRaw(tokenDir, "c", "{oops");
    writeRaw(tokenDir, "n", JSON.stringify({ version: 9 }));
    const result = await listLoginsWith({}, { tokenDir }, FAST);
    assert.deepStrictEqual(
      result.logins.map((l) => l.key),
      ["a"],
    );
    assert.deepStrictEqual(
      result.unreadable.map((u) => u.fileHash).sort(),
      [ownerOf("c").hash, ownerOf("n").hash].sort(),
    );
  });

  test("a failure rejects the promise and does not throw at once", async () => {
    const root = tempRoot();
    const notADirectory = join(root, "file");
    writeFileSync(notADirectory, "x");
    let pending: Promise<unknown> = Promise.resolve();
    assert.doesNotThrow(() => {
      pending = listLoginsWith({}, { tokenDir: notADirectory }, FAST);
    });
    await assert.rejects(
      pending,
      (e: unknown) => isAuthError(e) && e.code === "storage-failed",
    );
  });

  test("a missing directory gives an empty list", async () => {
    assert.deepStrictEqual(
      await listLoginsWith({}, { tokenDir: freshTokenDir() }, FAST),
      { logins: [], unreadable: [] },
    );
  });
});

describe("logout and leftover temporary files", () => {
  const leftover = (tokenDir: string, key: string) => {
    const path = join(tokenDir, `.${ownerOf(key).hash}.json.crash.tmp`);
    writeFileSync(path, "refresh-token-text");
    return path;
  };

  test("logout removes the temporary files of the key", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile("a"));
    await saveLogin({ tokenDir }, loginFile("b"));
    const mine = leftover(tokenDir, "a");
    const other = leftover(tokenDir, "b");
    const { ctx } = context(tokenDir);
    await logoutWith({ key: "a" }, ctx, FAST);
    assert.strictEqual(existsSync(mine), false);
    assert.ok(existsSync(other));
  });

  test("logoutAll removes the temporary files of each key", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile("a"));
    await saveLogin({ tokenDir }, loginFile("b"));
    const files = [leftover(tokenDir, "a"), leftover(tokenDir, "b")];
    const { ctx } = context(tokenDir);
    await logoutAllWith({}, ctx, FAST);
    assert.deepStrictEqual(
      files.map((f) => existsSync(f)),
      [false, false],
    );
  });

  test("logout removes the temporary file of a key that has no file, and says not-found", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile("b"));
    const mine = leftover(tokenDir, "a");
    const other = leftover(tokenDir, "b");
    const { ctx, fake } = context(tokenDir);
    assert.deepStrictEqual(await logoutWith({ key: "a" }, ctx, FAST), {
      key: "a",
      status: "not-found",
      warnings: [],
    });
    assert.strictEqual(existsSync(mine), false);
    assert.ok(existsSync(other));
    assert.strictEqual(fake.calls.length, 0);
    assert.ok(existsSync(fileOf(tokenDir, "b")));
  });

  test("logoutAll removes the temporary files of keys that have no file, and lists no login for them", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile("b"));
    const orphans = [leftover(tokenDir, "a"), leftover(tokenDir, "c")];
    assert.deepStrictEqual(await listLoginsWith({}, { tokenDir }, FAST), {
      logins: [
        {
          key: "b",
          url: "https://oc.example.com",
          issuer: "https://idp.example.com",
          clientId: "cli",
          requestParameters: { scope: "openid offline_access" },
          allowHttp: false,
          identity: {
            issuer: "https://idp.example.com",
            subject: "sub-1",
            username: "ann",
          },
        },
      ],
      unreadable: [],
    });
    const { ctx } = context(tokenDir);
    const { entries } = await logoutAllWith({}, ctx, FAST);
    assert.deepStrictEqual(
      entries.map((e) => e.key),
      ["b"],
    );
    assert.deepStrictEqual(
      orphans.map((f) => existsSync(f)),
      [false, false],
    );
    assert.deepStrictEqual(readdirSync(tokenDir), []);
  });

  test("logoutAll removes the temporary files of a key whose file is corrupt or newer, and keeps the file", async () => {
    const tokenDir = freshTokenDir();
    const corrupt = writeRaw(tokenDir, "c", "{oops");
    const newer = writeRaw(
      tokenDir,
      "n",
      JSON.stringify({ version: 2, key: "n" }),
    );
    const temps = [leftover(tokenDir, "c"), leftover(tokenDir, "n")];
    const { ctx } = context(tokenDir);
    const { entries } = await logoutAllWith({}, ctx, FAST);
    assert.strictEqual(entries.length, 2);
    assert.deepStrictEqual(
      temps.map((f) => existsSync(f)),
      [false, false],
    );
    assert.strictEqual(readFileSync(corrupt, "utf8"), "{oops");
    assert.ok(readFileSync(newer, "utf8").includes('"version":2'));
  });

  test("the removal of an orphan temporary file waits for the lock of the key", async () => {
    const tokenDir = freshTokenDir();
    mkdirSync(tokenDir, { mode: 0o700 });
    const orphan = leftover(tokenDir, "a");
    const { ctx } = context(tokenDir);
    const contended = deferred();
    const release = deferred();
    const holder = withLoginLock(
      { tokenDir },
      ownerOf("a"),
      () => release.promise,
      FAST,
    );
    const slow = {
      ...FAST,
      lockTimeoutMs: 60,
      onLockContended: () => contended.resolve(),
    };
    await assert.rejects(
      logoutWith({ key: "a" }, ctx, slow),
      (e) => isAuthError(e) && e.code === "lock-timeout",
    );
    await contended.promise;
    assert.ok(existsSync(orphan));
    const { entries } = await logoutAllWith({}, ctx, slow);
    assert.strictEqual(entries.length, 1);
    const [entry] = entries;
    assert.ok(
      entry?.status === "failed" && entry.error.code === "lock-timeout",
    );
    // The key of the orphan files is unknown, so the details have no key.
    assert.deepStrictEqual(entry.error.details, { timeoutMs: 60 });
    assert.ok(existsSync(orphan));
    release.resolve();
    await holder;
  });

  test("a missing directory stays missing", async () => {
    const tokenDir = freshTokenDir();
    const { ctx } = context(tokenDir);
    await logoutAllWith({}, ctx, FAST);
    await logoutWith({ key: "a" }, ctx, FAST);
    assert.strictEqual(existsSync(tokenDir), false);
  });

  test("an abort reason that holds the token is not copied into the cause", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile("a"));
    const controller = new AbortController();
    const reason = Object.assign(new Error("refresh_token=refresh-old"), {
      body: "refresh-old",
      cause: new Error("refresh-old"),
    });
    const { ctx } = context(tokenDir, undefined, {
      signal: controller.signal,
      onEvent: (event: AuthEvent) => {
        if (event.type === "progress") {
          controller.abort(reason);
        }
      },
    });
    const error = await logoutWith({ key: "a" }, ctx, FAST).then(
      () => undefined,
      (e: unknown) => e,
    );
    assert.ok(isAuthError(error) && error.code === "aborted");
    assert.ok(!chainDump(error).includes("refresh-old"), chainDump(error));
  });

  test("a lock that is lost during the revocation event sends no request", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile("a"));
    const { ctx, fake } = context(tokenDir, undefined, {
      onEvent: (event: AuthEvent) => {
        if (event.type === "progress") {
          writeFileSync(
            join(tokenDir, `${ownerOf("a").hash}.lock`),
            "another-holder",
          );
        }
      },
    });
    await assert.rejects(
      logoutWith({ key: "a" }, ctx, FAST),
      (e) => isAuthError(e) && e.code === "lock-timeout",
    );
    assert.strictEqual(fake.calls.length, 0);
    assert.ok(existsSync(fileOf(tokenDir, "a")));
  });

  test("a call that lost its lock does not remove the file", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile("a"));
    const { ctx } = context(tokenDir, () => {
      writeFileSync(
        join(tokenDir, `${ownerOf("a").hash}.lock`),
        "another-holder",
      );
      return new Response(null, { status: 200 });
    });
    await assert.rejects(
      logoutWith({ key: "a" }, ctx, FAST),
      (e) => isAuthError(e) && e.code === "lock-timeout",
    );
    assert.ok(existsSync(fileOf(tokenDir, "a")));
  });
});

describe("a token file over the read limit", () => {
  const efbig = (e: unknown) =>
    isAuthError(e) &&
    e.code === "storage-failed" &&
    e.details.operation === "read" &&
    (e.details as { systemCode?: string }).systemCode === "EFBIG";
  const big = (tokenDir: string, key: string) =>
    writeRaw(
      tokenDir,
      key,
      `${JSON.stringify({ version: 9, key })}${" ".repeat(MAX_FILE_BYTES)}`,
    );

  test("logout({ key }) fails with EFBIG and keeps the file", async () => {
    const tokenDir = freshTokenDir();
    const file = big(tokenDir, "a");
    const { ctx, fake } = context(tokenDir);
    await assert.rejects(logoutWith({ key: "a" }, ctx, FAST), efbig);
    assert.ok(existsSync(file));
    assert.strictEqual(fake.calls.length, 0);
  });

  test("logoutAll reports it as failed and keeps the file", async () => {
    const tokenDir = freshTokenDir();
    const file = big(tokenDir, "a");
    const { ctx } = context(tokenDir);
    const { entries } = await logoutAllWith({}, ctx, FAST);
    assert.strictEqual(entries.length, 1);
    const [entry] = entries;
    assert.ok(
      entry?.status === "failed" && entry.error.code === "storage-failed",
    );
    assert.ok(existsSync(file));
  });

  test("listLogins reports it as unreadable", async () => {
    const tokenDir = freshTokenDir();
    big(tokenDir, "a");
    assert.deepStrictEqual(await listLoginsWith({}, { tokenDir }, FAST), {
      logins: [],
      unreadable: [{ fileHash: ownerOf("a").hash }],
    });
  });
});

describe("a token file of another key under the name of this key", () => {
  const foreign = (tokenDir: string) =>
    writeRaw(tokenDir, "a", JSON.stringify(loginFile("another-key")));

  test("logout({ key }) gives not-found, sends no request and keeps the file", async () => {
    const tokenDir = freshTokenDir();
    const file = foreign(tokenDir);
    const { ctx, fake } = context(tokenDir);
    const result = await logoutWith({ key: "a" }, ctx, FAST);
    assert.strictEqual(result.status, "not-found");
    assert.strictEqual(fake.calls.length, 0);
    assert.ok(existsSync(file));
  });

  test("logoutAll reports it as unreadable and keeps the file", async () => {
    const tokenDir = freshTokenDir();
    const file = foreign(tokenDir);
    const { ctx, fake } = context(tokenDir);
    const { entries } = await logoutAllWith({}, ctx, FAST);
    assert.deepStrictEqual(entries, [
      { fileHash: ownerOf("a").hash, status: "unreadable" },
    ]);
    assert.strictEqual(fake.calls.length, 0);
    assert.ok(existsSync(file));
  });

  test("a newer file of another key gives not-found and stays, also when it is not safe", async () => {
    const tokenDir = freshTokenDir();
    const content = JSON.stringify({ version: 2, key: "another-key" });
    const file = writeRaw(tokenDir, "a", content);
    const { ctx, fake } = context(tokenDir);
    assert.strictEqual(
      (await logoutWith({ key: "a" }, ctx, FAST)).status,
      "not-found",
    );
    if (process.platform !== "win32") {
      chmodSync(file, 0o666);
      assert.strictEqual(
        (await logoutWith({ key: "a" }, ctx, FAST)).status,
        "not-found",
      );
    }
    assert.strictEqual(fake.calls.length, 0);
    assert.strictEqual(readFileSync(file, "utf8"), content);
  });

  test("listLogins reports it as unreadable", async () => {
    const tokenDir = freshTokenDir();
    foreign(tokenDir);
    assert.deepStrictEqual(await listLoginsWith({}, { tokenDir }, FAST), {
      logins: [],
      unreadable: [{ fileHash: ownerOf("a").hash }],
    });
  });
});

describe("a corrupt token file of another key under the name of this key", () => {
  const broken = [
    ["only a version and a key", JSON.stringify({ version: 1, key: "b" })],
    [
      "a broken tokens field",
      JSON.stringify({ ...loginFile("b"), tokens: { accessToken: "" } }),
    ],
  ] as const;

  for (const [name, content] of broken) {
    test(`${name}: logout({ key }) gives not-found and keeps the file`, async () => {
      const tokenDir = freshTokenDir();
      const file = writeRaw(tokenDir, "a", content);
      const { ctx, fake } = context(tokenDir);
      const result = await logoutWith({ key: "a" }, ctx, FAST);
      assert.deepStrictEqual(result, {
        key: "a",
        status: "not-found",
        warnings: [],
      });
      assert.strictEqual(fake.calls.length, 0);
      assert.strictEqual(readFileSync(file, "utf8"), content);
    });

    test(`${name}: saveLogin is refused with EEXIST and keeps the file`, async () => {
      const tokenDir = freshTokenDir();
      const file = writeRaw(tokenDir, "a", content);
      await assert.rejects(
        saveLogin({ tokenDir }, loginFile("a"), FAST),
        (e) =>
          isAuthError(e) &&
          e.code === "storage-failed" &&
          (e.details as { systemCode?: string }).systemCode === "EEXIST",
      );
      assert.strictEqual(readFileSync(file, "utf8"), content);
    });

    test(`${name}: logoutAll keeps it as unreadable`, async () => {
      const tokenDir = freshTokenDir();
      const file = writeRaw(tokenDir, "a", content);
      const { ctx } = context(tokenDir);
      const { entries } = await logoutAllWith({}, ctx, FAST);
      assert.deepStrictEqual(entries, [
        { fileHash: ownerOf("a").hash, status: "unreadable" },
      ]);
      assert.strictEqual(readFileSync(file, "utf8"), content);
    });
  }

  test(
    "a mode 0666 file: logout({ key }) gives not-found and keeps it, and saveLogin refuses it",
    posixOnly,
    async (t) => {
      if (process.getuid?.() === 0) {
        t.skip("root can open any file");
        return;
      }
      const tokenDir = freshTokenDir();
      const content = JSON.stringify({ version: 1, key: "b" });
      const file = writeRaw(tokenDir, "a", content);
      chmodSync(file, 0o666);
      const { ctx } = context(tokenDir);
      const result = await logoutWith({ key: "a" }, ctx, FAST);
      assert.strictEqual(result.status, "not-found");
      assert.strictEqual(readFileSync(file, "utf8"), content);
      await assert.rejects(
        saveLogin({ tokenDir }, loginFile("a"), FAST),
        (e) => isAuthError(e) && e.code.startsWith("storage-"),
      );
      assert.strictEqual(readFileSync(file, "utf8"), content);
    },
  );
});

describe("a corrupt token file of this key", () => {
  const content = JSON.stringify({ version: 1, key: "a" });

  test("logout({ key }) removes it with a warning", async () => {
    const tokenDir = freshTokenDir();
    const file = writeRaw(tokenDir, "a", content);
    const { ctx } = context(tokenDir);
    const result = await logoutWith({ key: "a" }, ctx, FAST);
    assert.strictEqual(result.status, "logged-out");
    assert.strictEqual(result.warnings.length, 1);
    assert.ok(!existsSync(file));
  });

  test("saveLogin replaces it", async () => {
    const tokenDir = freshTokenDir();
    const file = writeRaw(tokenDir, "a", content);
    await saveLogin({ tokenDir }, loginFile("a"), FAST);
    assert.strictEqual(JSON.parse(readFileSync(file, "utf8")).key, "a");
    assert.ok(JSON.parse(readFileSync(file, "utf8")).tokens);
  });
});

describe("a mode 0666 file of another key under the name of this key", () => {
  test(
    "logout({ key }) gives not-found and keeps it, and saveLogin refuses it",
    posixOnly,
    async (t) => {
      if (process.getuid?.() === 0) {
        t.skip("root can open any file");
        return;
      }
      const tokenDir = freshTokenDir();
      const content = JSON.stringify(loginFile("another-key"));
      const file = writeRaw(tokenDir, "a", content);
      chmodSync(file, 0o666);
      const { ctx, fake } = context(tokenDir);
      const result = await logoutWith({ key: "a" }, ctx, FAST);
      assert.strictEqual(result.status, "not-found");
      assert.strictEqual(fake.calls.length, 0);
      assert.strictEqual(readFileSync(file, "utf8"), content);
      await assert.rejects(
        saveLogin({ tokenDir }, loginFile("a"), FAST),
        (e) => isAuthError(e) && e.code.startsWith("storage-"),
      );
      assert.strictEqual(readFileSync(file, "utf8"), content);
    },
  );
});

describe("a token file that the process cannot open", () => {
  const denied = (e: unknown) =>
    isAuthError(e) &&
    e.code === "storage-failed" &&
    e.details.operation === "read" &&
    (e.details as { systemCode?: string }).systemCode === "EACCES";
  // The mode 0000 passes the owner and write checks. Its version is unknown, so the file stays.
  const locked = (t: { skip: (why: string) => void }, key = "a") => {
    if (process.getuid?.() === 0) {
      t.skip("root can open any file");
      return undefined;
    }
    const tokenDir = freshTokenDir();
    const file = writeRaw(tokenDir, key, JSON.stringify({ version: 9, key }));
    chmodSync(file, 0o000);
    return { tokenDir, file };
  };

  test(
    "logout({ key }) fails with EACCES and keeps the file",
    posixOnly,
    async (t) => {
      const setup = locked(t);
      if (!setup) return;
      const { ctx, fake } = context(setup.tokenDir);
      await assert.rejects(logoutWith({ key: "a" }, ctx, FAST), denied);
      assert.ok(existsSync(setup.file));
      assert.strictEqual(fake.calls.length, 0);
    },
  );

  test(
    "saveLogin fails with EACCES and keeps the file",
    posixOnly,
    async (t) => {
      const setup = locked(t);
      if (!setup) return;
      await assert.rejects(
        saveLogin({ tokenDir: setup.tokenDir }, loginFile("a"), FAST),
        denied,
      );
      chmodSync(setup.file, 0o600);
      assert.strictEqual(
        readFileSync(setup.file, "utf8"),
        JSON.stringify({ version: 9, key: "a" }),
      );
    },
  );

  test(
    "logoutAll reports it as failed and keeps the file",
    posixOnly,
    async (t) => {
      const setup = locked(t);
      if (!setup) return;
      const { ctx } = context(setup.tokenDir);
      const { entries } = await logoutAllWith({}, ctx, FAST);
      const [entry] = entries;
      assert.ok(
        entries.length === 1 &&
          entry?.status === "failed" &&
          entry.error.code === "storage-failed",
      );
      assert.ok(existsSync(setup.file));
    },
  );

  test("listLogins reports it as unreadable", posixOnly, async (t) => {
    const setup = locked(t);
    if (!setup) return;
    assert.deepStrictEqual(
      await listLoginsWith({}, { tokenDir: setup.tokenDir }, FAST),
      { logins: [], unreadable: [{ fileHash: ownerOf("a").hash }] },
    );
    assert.ok(existsSync(setup.file));
  });
});

describe("a login with the empty text as its key", () => {
  test("it is saved, listed, read, revoked and removed", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile(""), FAST);
    const listed = await listLoginsWith({}, { tokenDir }, FAST);
    assert.deepStrictEqual(
      [listed.logins.map((l) => l.key), listed.unreadable],
      [[""], []],
    );
    const { ctx, fake } = context(tokenDir, undefined, {
      now: () => NOW,
      allowedHosts: STORED_ALLOWED_HOSTS,
    });
    const token = await getAccessTokenCore(
      { key: "", targetUrl: "http://localhost" },
      ctx,
      FAST,
    );
    assert.strictEqual(token.accessToken, "access-old");
    const result = await logoutWith({ key: "" }, ctx, FAST);
    assert.strictEqual(result.status, "logged-out");
    assert.deepStrictEqual(result.warnings, []);
    assert.strictEqual(fake.calls.length, 1);
    assert.strictEqual(existsSync(fileOf(tokenDir, "")), false);
  });
});

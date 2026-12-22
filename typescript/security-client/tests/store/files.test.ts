import assert from "node:assert";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { describe, test } from "node:test";
import { AuthError, isAuthError } from "../../src/errors.ts";
import { MAX_BODY_BYTES } from "../../src/internal/http.ts";
import {
  listHashes,
  ownerOf,
  readLogin,
  readLoginOrUnsafe,
  removeLogin,
  saveLogin,
  withLoginLock,
  writeLogin,
} from "../../src/store/index.ts";
import type { HeldLock } from "../../src/store/lock.ts";
import {
  MAX_FILE_BYTES,
  prepareDir,
  readFileSafe,
  removeTempFiles,
  requirePrivate,
  requireTrustedAncestor,
  stripTrailingSeparators,
} from "../../src/store/safe-fs.ts";
import {
  freshTokenDir,
  heldStub,
  loginFile,
  posixOnly,
  tempRoot,
  tokenFileNameOf,
  writeRaw,
} from "../helpers/store.ts";

const KEY = "profile-1";
const hashOf = (key: string) => ownerOf(key).hash;

function expectAuthError(
  fn: () => unknown,
  code: string,
  details: object = {},
) {
  assert.throws(fn, (error: unknown) => {
    assert.ok(isAuthError(error), `not an AuthError: ${String(error)}`);
    assert.strictEqual(error.code, code);
    assert.deepStrictEqual(
      Object.fromEntries(
        Object.entries(error.details).filter(([k]) => k in details),
      ),
      details,
    );
    return true;
  });
}

describe("token file: write and read", () => {
  test("a saved login reads back, and a missing directory is missing", async () => {
    const tokenDir = freshTokenDir();
    assert.deepStrictEqual(readLogin({ tokenDir }, hashOf(KEY)), {
      kind: "missing",
    });
    await saveLogin({ tokenDir }, loginFile(KEY));
    assert.deepStrictEqual(readLogin({ tokenDir }, hashOf(KEY)), {
      kind: "ok",
      file: loginFile(KEY),
    });
  });

  test("the name of the file is the SHA-256 of the key", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile(KEY));
    assert.deepStrictEqual(readdirSync(tokenDir), [tokenFileNameOf(KEY)]);
  });

  test(
    "the directory has the mode 0700 and the file 0600",
    posixOnly,
    async () => {
      const tokenDir = freshTokenDir();
      await saveLogin({ tokenDir }, loginFile(KEY));
      assert.strictEqual(statSync(tokenDir).mode & 0o777, 0o700);
      assert.strictEqual(
        statSync(join(tokenDir, tokenFileNameOf(KEY))).mode & 0o777,
        0o600,
      );
    },
  );

  test("a write leaves no temporary file, and replaces the old content", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile(KEY));
    await saveLogin({ tokenDir }, loginFile(KEY, { clientId: "other" }));
    assert.deepStrictEqual(readdirSync(tokenDir), [tokenFileNameOf(KEY)]);
    const read = readLogin({ tokenDir }, hashOf(KEY));
    assert.strictEqual(read.kind === "ok" && read.file.clientId, "other");
  });

  test("a failed write keeps the old file and leaves no temporary file", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile(KEY));
    const circular: Record<string, unknown> = {};
    circular.self = circular;
    await assert.rejects(
      writeLogin(heldStub(tokenDir), {
        ...loginFile(KEY),
        requestParameters: circular as never,
      }),
    );
    assert.deepStrictEqual(readdirSync(tokenDir), [tokenFileNameOf(KEY)]);
    assert.strictEqual(readLogin({ tokenDir }, hashOf(KEY)).kind, "ok");
  });

  test("a file system failure gives storage-failed with the system code", async () => {
    const root = tempRoot();
    const blocker = join(root, "blocker");
    writeFileSync(blocker, "x");
    await assert.rejects(
      saveLogin({ tokenDir: join(blocker, "tokens") }, loginFile(KEY)),
      (e) => {
        assert.ok(isAuthError(e));
        assert.strictEqual(e.code, "storage-failed");
        assert.strictEqual(e.details.operation, "write");
        // Windows reports ENOENT for a path below a regular file. POSIX reports ENOTDIR.
        assert.ok(
          ["ENOENT", "ENOTDIR"].includes(
            (e.details as { systemCode?: string }).systemCode ?? "",
          ),
        );
        return true;
      },
    );
  });

  test("a token directory that is a regular file gives storage-failed", () => {
    const root = tempRoot();
    const tokenDir = join(root, "file");
    writeFileSync(tokenDir, "x");
    expectAuthError(
      () => readLogin({ tokenDir }, hashOf(KEY)),
      "storage-failed",
      {
        operation: "read",
        systemCode: "ENOTDIR",
      },
    );
  });

  test("listHashes lists token files only", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile("a"));
    writeFileSync(join(tokenDir, `${hashOf("a")}.lock`), "x");
    writeFileSync(join(tokenDir, `.${hashOf("a")}.json.tmp`), "x");
    writeFileSync(join(tokenDir, "notes.json"), "x");
    assert.deepStrictEqual(listHashes({ tokenDir }), [hashOf("a")]);
    assert.deepStrictEqual(listHashes({ tokenDir: freshTokenDir() }), []);
  });
});

describe("token file: unreadable, newer, corrupt", () => {
  const read = (tokenDir: string) => readLogin({ tokenDir }, hashOf(KEY));

  for (const [name, content] of [
    ["not JSON", "{oops"],
    ["a JSON array", "[]"],
    ["a JSON string", '"x"'],
    ["an empty file", ""],
    [
      "a file with no tokens",
      JSON.stringify({ ...loginFile(KEY), tokens: undefined }),
    ],
    [
      "a file with a wrong type",
      JSON.stringify({ ...loginFile(KEY), allowHttp: "yes" }),
    ],
    [
      "a file with a text issParameterSupported",
      JSON.stringify({ ...loginFile(KEY), issParameterSupported: "true" }),
    ],
    [
      "a file with version 0",
      JSON.stringify({ ...loginFile(KEY), version: 0 }),
    ],
    [
      "a file with a text version",
      JSON.stringify({ ...loginFile(KEY), version: "1" }),
    ],
    [
      "a file with an empty access token",
      JSON.stringify(
        loginFile(KEY, { tokens: { accessToken: "", expiresAt: 1 } }),
      ),
    ],
    [
      "a file with a bad parameter value",
      JSON.stringify({ ...loginFile(KEY), requestParameters: { a: 1 } }),
    ],
  ] as const) {
    test(`${name} is unreadable and stays on disk`, () => {
      const tokenDir = freshTokenDir();
      const file = writeRaw(tokenDir, KEY, content);
      assert.deepStrictEqual(read(tokenDir), { kind: "unreadable" });
      assert.strictEqual(readFileSync(file, "utf8"), content);
    });
  }

  test("a file whose key does not match its name is a foreign file", () => {
    const tokenDir = freshTokenDir();
    writeRaw(tokenDir, KEY, JSON.stringify(loginFile("another-key")));
    assert.deepStrictEqual(read(tokenDir), { kind: "foreign" });
  });

  test("a file whose stored key differs from the requested key is foreign, also under the same hash", () => {
    const tokenDir = freshTokenDir();
    writeRaw(tokenDir, KEY, JSON.stringify(loginFile(KEY)));
    assert.deepStrictEqual(
      readLogin({ tokenDir }, hashOf(KEY), undefined, undefined, "other-key"),
      { kind: "foreign" },
    );
    assert.strictEqual(
      readLogin({ tokenDir }, hashOf(KEY), undefined, undefined, KEY).kind,
      "ok",
    );
  });

  test("a corrupt file with the key of another file is foreign, one with this key is unreadable", () => {
    const tokenDir = freshTokenDir();
    writeRaw(tokenDir, KEY, JSON.stringify({ version: 1, key: "another-key" }));
    assert.deepStrictEqual(read(tokenDir), { kind: "foreign" });
    assert.deepStrictEqual(
      readLogin({ tokenDir }, hashOf(KEY), undefined, undefined, "another-key"),
      { kind: "unreadable" },
    );
    writeRaw(tokenDir, KEY, JSON.stringify({ version: 1, key: KEY }));
    assert.deepStrictEqual(read(tokenDir), { kind: "unreadable" });
  });

  test("saveLogin refuses to replace the file of another key and keeps it", async () => {
    const tokenDir = freshTokenDir();
    const file = writeRaw(
      tokenDir,
      KEY,
      JSON.stringify(loginFile("another-key")),
    );
    const before = readFileSync(file, "utf8");
    await assert.rejects(
      saveLogin({ tokenDir }, loginFile(KEY)),
      (e) =>
        isAuthError(e) &&
        e.code === "storage-failed" &&
        e.details.operation === "write" &&
        (e.details as { systemCode?: string }).systemCode === "EEXIST",
    );
    assert.strictEqual(readFileSync(file, "utf8"), before);
  });

  test("a directory in place of the file is unreadable", () => {
    const tokenDir = freshTokenDir();
    mkdirSync(join(tokenDir, tokenFileNameOf(KEY)), {
      recursive: true,
      mode: 0o700,
    });
    assert.deepStrictEqual(read(tokenDir), { kind: "unreadable" });
  });

  test("a file with a newer version is reported and never changed", () => {
    const tokenDir = freshTokenDir();
    const content = JSON.stringify({ version: 2, key: KEY, anything: [1] });
    const file = writeRaw(tokenDir, KEY, content);
    assert.deepStrictEqual(read(tokenDir), { kind: "newer", found: 2 });
    assert.strictEqual(readFileSync(file, "utf8"), content);
  });

  test("a newer file of another key is foreign, one with this key or no key is newer", () => {
    const tokenDir = freshTokenDir();
    const content = JSON.stringify({ version: 2, key: "another-key" });
    const file = writeRaw(tokenDir, KEY, content);
    assert.deepStrictEqual(read(tokenDir), { kind: "foreign" });
    assert.deepStrictEqual(
      readLogin({ tokenDir }, hashOf(KEY), undefined, undefined, KEY),
      { kind: "foreign" },
    );
    assert.strictEqual(readFileSync(file, "utf8"), content);
    writeRaw(tokenDir, KEY, JSON.stringify({ version: 2, key: KEY }));
    assert.deepStrictEqual(read(tokenDir), { kind: "newer", found: 2 });
    writeRaw(tokenDir, KEY, JSON.stringify({ version: 2 }));
    assert.deepStrictEqual(read(tokenDir), { kind: "newer", found: 2 });
  });

  test(
    "a newer file of another key that is not safe is foreign, one with this key is newer",
    posixOnly,
    () => {
      const tokenDir = freshTokenDir();
      const file = writeRaw(
        tokenDir,
        KEY,
        JSON.stringify({ version: 2, key: "another-key" }),
      );
      chmodSync(file, 0o666);
      const readUnsafe = () =>
        readLoginOrUnsafe({ tokenDir }, hashOf(KEY), undefined, undefined, KEY);
      assert.deepStrictEqual(readUnsafe(), { kind: "foreign" });
      writeFileSync(file, JSON.stringify({ version: 2, key: KEY }));
      chmodSync(file, 0o666);
      assert.deepStrictEqual(readUnsafe(), { kind: "newer", found: 2 });
    },
  );
});

describe("token file: unsafe paths", () => {
  test("a symbolic link as the token directory is refused", async () => {
    const root = tempRoot();
    const target = join(root, "real");
    mkdirSync(target, { mode: 0o700 });
    const tokenDir = join(root, "link");
    symlinkSync(target, tokenDir, "junction");
    expectAuthError(
      () => readLogin({ tokenDir }, hashOf(KEY)),
      "storage-unsafe",
      {
        reason: "symlink",
        path: tokenDir,
      },
    );
    await assert.rejects(saveLogin({ tokenDir }, loginFile(KEY)), /refuses/);
  });

  test("a symbolic link as the token file is refused", (t) => {
    const tokenDir = freshTokenDir();
    const target = join(tokenDir, "target.txt");
    mkdirSync(tokenDir, { mode: 0o700 });
    writeFileSync(target, JSON.stringify(loginFile(KEY)), { mode: 0o600 });
    try {
      symlinkSync(target, join(tokenDir, tokenFileNameOf(KEY)), "file");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "EPERM") {
        t.skip("the system does not let this user create a file symlink");
        return;
      }
      throw error;
    }
    expectAuthError(
      () => readLogin({ tokenDir }, hashOf(KEY)),
      "storage-unsafe",
      {
        reason: "symlink",
      },
    );
  });

  test("a symbolic link in a parent path is not an error", async () => {
    const root = tempRoot();
    const real = join(root, "real");
    mkdirSync(real, { mode: 0o700 });
    symlinkSync(real, join(root, "link"), "junction");
    const tokenDir = join(root, "link", "tokens");
    await saveLogin({ tokenDir }, loginFile(KEY));
    assert.strictEqual(readLogin({ tokenDir }, hashOf(KEY)).kind, "ok");
  });

  test(
    "a directory that other users can write to is refused",
    posixOnly,
    () => {
      const tokenDir = freshTokenDir();
      mkdirSync(tokenDir, { mode: 0o700 });
      chmodSync(tokenDir, 0o777);
      expectAuthError(
        () => readLogin({ tokenDir }, hashOf(KEY)),
        "storage-unsafe",
        {
          reason: "writable-by-others",
          path: realpathSync(tokenDir),
        },
      );
    },
  );

  test(
    "a directory that group and others can read gets the mode 0700",
    posixOnly,
    () => {
      const tokenDir = freshTokenDir();
      mkdirSync(tokenDir, { mode: 0o700 });
      chmodSync(tokenDir, 0o755);
      readLogin({ tokenDir }, hashOf(KEY));
      assert.strictEqual(statSync(tokenDir).mode & 0o777, 0o700);
    },
  );

  test(
    "a parent directory that other users can write to is refused",
    posixOnly,
    async () => {
      const root = tempRoot();
      const parent = join(root, "shared");
      const tokenDir = join(parent, "tokens");
      mkdirSync(tokenDir, { recursive: true, mode: 0o700 });
      chmodSync(parent, 0o777);
      expectAuthError(
        () => readLogin({ tokenDir }, hashOf(KEY)),
        "storage-unsafe",
        {
          reason: "writable-by-others",
          path: realpathSync(parent),
        },
      );
      await assert.rejects(
        saveLogin({ tokenDir }, loginFile(KEY)),
        /other users can write/,
      );
    },
  );

  test(
    "a chain of links through a directory that other users can write to is followed, and the files land in the canonical directory",
    posixOnly,
    async (t) => {
      const root = tempRoot();
      const priv = join(root, "private");
      mkdirSync(join(priv, "tokens"), { recursive: true, mode: 0o700 });
      const shared = join(root, "shared");
      mkdirSync(shared, { mode: 0o700 });
      try {
        symlinkSync(priv, join(shared, "forward"), "dir");
        symlinkSync(join(shared, "forward"), join(root, "link"), "dir");
      } catch {
        t.skip("the system does not let this user create a directory symlink");
        return;
      }
      chmodSync(shared, 0o777);
      const tokenDir = join(root, "link", "tokens");
      await saveLogin({ tokenDir }, loginFile(KEY));
      assert.ok(existsSync(join(priv, "tokens", tokenFileNameOf(KEY))));
      assert.strictEqual(readLogin({ tokenDir }, hashOf(KEY)).kind, "ok");
      assert.deepStrictEqual(listHashes({ tokenDir }), [hashOf(KEY)]);
    },
  );

  test(
    "a chain of links that ends below a directory that other users can write to is refused",
    posixOnly,
    async (t) => {
      const root = tempRoot();
      const shared = join(root, "shared");
      mkdirSync(join(shared, "tokens"), { recursive: true, mode: 0o700 });
      chmodSync(shared, 0o777);
      try {
        symlinkSync(shared, join(root, "link"), "dir");
      } catch {
        t.skip("the system does not let this user create a directory symlink");
        return;
      }
      const tokenDir = join(root, "link", "tokens");
      expectAuthError(
        () => readLogin({ tokenDir }, hashOf(KEY)),
        "storage-unsafe",
        { reason: "writable-by-others", path: realpathSync(shared) },
      );
      await assert.rejects(
        saveLogin({ tokenDir }, loginFile(KEY)),
        /other users can write/,
      );
    },
  );

  test("a parent directory with the sticky bit is allowed", posixOnly, () => {
    const root = tempRoot();
    const parent = join(root, "sticky");
    mkdirSync(parent, { mode: 0o700 });
    const tokenDir = join(parent, "tokens");
    mkdirSync(tokenDir, { mode: 0o700 });
    chmodSync(parent, 0o1777);
    assert.strictEqual(readLogin({ tokenDir }, hashOf(KEY)).kind, "missing");
  });

  test("a file that other users can write to is refused", posixOnly, () => {
    const tokenDir = freshTokenDir();
    writeRaw(tokenDir, KEY, JSON.stringify(loginFile(KEY)), 0o600);
    chmodSync(join(tokenDir, tokenFileNameOf(KEY)), 0o666);
    expectAuthError(
      () => readLogin({ tokenDir }, hashOf(KEY)),
      "storage-unsafe",
      {
        reason: "writable-by-others",
      },
    );
  });

  test(
    "a file that group and others can read gets the mode 0600",
    posixOnly,
    () => {
      const tokenDir = freshTokenDir();
      const file = writeRaw(tokenDir, KEY, JSON.stringify(loginFile(KEY)));
      chmodSync(file, 0o644);
      assert.strictEqual(readLogin({ tokenDir }, hashOf(KEY)).kind, "ok");
      assert.strictEqual(statSync(file).mode & 0o777, 0o600);
    },
  );

  test("a directory of another user is refused", posixOnly, () => {
    const tokenDir = freshTokenDir();
    mkdirSync(tokenDir, { mode: 0o700 });
    const stranger = { uid: (process.getuid?.() ?? 0) + 1 };
    expectAuthError(
      () => readLogin({ tokenDir }, hashOf(KEY), stranger),
      "storage-unsafe",
      {
        reason: "owner",
      },
    );
  });

  test("on Windows the mode and owner checks are off, and a symbolic link is still refused", async () => {
    const root = tempRoot();
    const tokenDir = join(root, "tokens");
    mkdirSync(tokenDir);
    const windows = { platform: "win32", uid: 12345 };
    const file = writeRaw(tokenDir, KEY, JSON.stringify(loginFile(KEY)), 0o666);
    chmodSync(tokenDir, 0o777);
    // The fake Windows platform needs a Windows path for the directory, so the file is read
    // directly. The directory checks below run with the real platform.
    assert.strictEqual(readFileSafe(file, windows).kind, "text");
    const target = join(root, "real");
    mkdirSync(target);
    const link = join(root, "link");
    symlinkSync(target, link, "junction");
    expectAuthError(
      () => readLogin({ tokenDir: link }, hashOf(KEY)),
      "storage-unsafe",
      {
        reason: "symlink",
      },
    );
  });
});

describe("owner and write checks before the open", () => {
  const other = (process.getuid?.() ?? 0) + 1;
  const linux = { platform: "linux", uid: other };

  test(
    "a file of another user is refused before the open, with a mode of 0600",
    posixOnly,
    () => {
      const dir = freshTokenDir();
      const file = writeRaw(dir, KEY, JSON.stringify({ version: 9, key: KEY }));
      // The stub makes the real owner look like another user.
      assert.throws(
        () => readFileSafe(file, linux),
        (e) =>
          isAuthError(e) &&
          e.code === "storage-unsafe" &&
          e.details.reason === "owner",
      );
      assert.ok(readFileSync(file, "utf8").includes('"version":9'));
    },
  );

  test(
    "a file that group or others can write to is refused before the open",
    posixOnly,
    () => {
      const dir = freshTokenDir();
      const file = writeRaw(dir, KEY, "x");
      chmodSync(file, 0o662);
      assert.throws(
        () =>
          readFileSafe(file, { platform: "linux", uid: process.getuid?.() }),
        (e) =>
          isAuthError(e) &&
          e.code === "storage-unsafe" &&
          e.details.reason === "writable-by-others",
      );
    },
  );

  test(
    "a file of the current user that cannot be opened fails with storage-failed",
    posixOnly,
    (t) => {
      if (process.getuid?.() === 0) {
        t.skip("root can open any file");
        return;
      }
      const dir = freshTokenDir();
      const file = writeRaw(dir, KEY, "x");
      chmodSync(file, 0o000);
      assert.throws(
        () =>
          readFileSafe(file, { platform: "linux", uid: process.getuid?.() }),
        (e) =>
          isAuthError(e) &&
          e.code === "storage-failed" &&
          (e.details as { systemCode?: string }).systemCode === "EACCES",
      );
    },
  );

  test(
    "saveLogin does not replace a file that is not safe and not readable",
    posixOnly,
    async (t) => {
      if (process.getuid?.() === 0) {
        t.skip("root can open any file");
        return;
      }
      const tokenDir = freshTokenDir();
      const content = JSON.stringify({ version: 9, key: KEY });
      const file = writeRaw(tokenDir, KEY, content);
      // Group and others can write, and the owner has no access: the open fails with EACCES.
      chmodSync(file, 0o026);
      await assert.rejects(
        saveLogin({ tokenDir }, loginFile(KEY)),
        (e) => isAuthError(e) && e.code === "storage-unsafe",
      );
      chmodSync(file, 0o600);
      assert.strictEqual(readFileSync(file, "utf8"), content);
    },
  );
});

describe("owner check", () => {
  const dir = () => {
    const tokenDir = freshTokenDir();
    mkdirSync(tokenDir, { mode: 0o700 });
    return tokenDir;
  };

  test("an entry of the current user passes", posixOnly, () => {
    const tokenDir = dir();
    const uid = process.getuid?.() ?? 0;
    requirePrivate(
      tokenDir,
      statSync(tokenDir),
      { platform: "linux", uid },
      () => undefined,
    );
  });

  test("an entry of another user is refused", posixOnly, () => {
    const tokenDir = dir();
    const uid = (process.getuid?.() ?? 0) + 1;
    assert.throws(
      () =>
        requirePrivate(
          tokenDir,
          statSync(tokenDir),
          { platform: "linux", uid },
          () => undefined,
        ),
      (e) =>
        isAuthError(e) &&
        e.code === "storage-unsafe" &&
        e.details.reason === "owner",
    );
  });
});

describe("mode and parent errors", () => {
  test("a mode that cannot be fixed gives the reason mode", posixOnly, () => {
    const tokenDir = freshTokenDir();
    mkdirSync(tokenDir, { mode: 0o700 });
    chmodSync(tokenDir, 0o755);
    const uid = process.getuid?.() ?? 0;
    assert.throws(
      () =>
        requirePrivate(
          tokenDir,
          statSync(tokenDir),
          { platform: "linux", uid },
          () => {
            throw new Error("no chmod");
          },
        ),
      (e) =>
        isAuthError(e) &&
        e.code === "storage-unsafe" &&
        e.details.reason === "mode",
    );
  });

  test(
    "the error for a parent directory tells the host to choose another tokenDir",
    posixOnly,
    () => {
      const parent = join(tempRoot(), "shared");
      const tokenDir = join(parent, "tokens");
      mkdirSync(tokenDir, { recursive: true, mode: 0o700 });
      chmodSync(parent, 0o777);
      assert.throws(
        () => readLogin({ tokenDir }, hashOf(KEY)),
        (e) => isAuthError(e) && e.message.includes("tokenDir"),
      );
    },
  );

  test("the error for the directory itself has no such hint", posixOnly, () => {
    const tokenDir = freshTokenDir();
    mkdirSync(tokenDir, { mode: 0o700 });
    chmodSync(tokenDir, 0o777);
    assert.throws(
      () => readLogin({ tokenDir }, hashOf(KEY)),
      (e) => isAuthError(e) && !e.message.includes("tokenDir"),
    );
  });
});

describe("the size of a token file", () => {
  test("a file over the read limit is refused at the write, and the old file stays", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile(KEY));
    const before = readFileSync(join(tokenDir, tokenFileNameOf(KEY)), "utf8");
    const huge = loginFile(KEY, {
      tokens: {
        accessToken: `SECRET-${"a".repeat(MAX_FILE_BYTES)}`,
        expiresAt: 1,
      },
    });
    await assert.rejects(saveLogin({ tokenDir }, huge), (e) => {
      assert.ok(isAuthError(e));
      assert.strictEqual(e.code, "storage-failed");
      assert.strictEqual(e.details.operation, "write");
      assert.ok(!JSON.stringify([e.message, e.details]).includes("SECRET"));
      return true;
    });
    assert.strictEqual(
      readFileSync(join(tokenDir, tokenFileNameOf(KEY)), "utf8"),
      before,
    );
    assert.deepStrictEqual(readdirSync(tokenDir), [tokenFileNameOf(KEY)]);
  });

  test("a regular file over the read limit is too-large, not unreadable", () => {
    const dir = freshTokenDir();
    const file = writeRaw(dir, KEY, "x".repeat(MAX_FILE_BYTES + 1));
    // The real platform: on Windows the mode of a normal file is 0666, and no mode check applies.
    assert.deepStrictEqual(
      readFileSafe(file, {
        platform: process.platform,
        uid: process.getuid?.(),
      }),
      { kind: "too-large" },
    );
  });

  test("on Windows no owner or mode check applies to a token file", () => {
    const dir = freshTokenDir();
    const file = writeRaw(dir, KEY, "data");
    const big = writeRaw(dir, "big", "x".repeat(MAX_FILE_BYTES + 1));
    for (const path of [file, big]) {
      // Windows reports the mode 0666 for a normal file, and the owner is not a uid.
      chmodSync(path, 0o666);
    }
    const win32 = { platform: "win32", uid: undefined };
    assert.deepStrictEqual(readFileSafe(file, win32), {
      kind: "text",
      text: "data",
    });
    assert.deepStrictEqual(readFileSafe(big, win32), { kind: "too-large" });
    // With a uid that is not the owner, the owner check still must not run on Windows.
    const other = { platform: "win32", uid: (process.getuid?.() ?? 0) + 1 };
    assert.strictEqual(readFileSafe(file, other).kind, "text");
  });

  test("a file over the read limit fails the read with EFBIG and stays", async () => {
    const tokenDir = freshTokenDir();
    const content = `${JSON.stringify({ version: 9, key: KEY })}${" ".repeat(MAX_FILE_BYTES)}`;
    const file = writeRaw(tokenDir, KEY, content);
    const efbig = (e: unknown) =>
      isAuthError(e) &&
      e.code === "storage-failed" &&
      e.details.operation === "read" &&
      (e.details as { systemCode?: string }).systemCode === "EFBIG";
    assert.throws(() => readLogin({ tokenDir }, hashOf(KEY)), efbig);
    await assert.rejects(saveLogin({ tokenDir }, loginFile(KEY)), efbig);
    assert.strictEqual(readFileSync(file, "utf8").length, content.length);
  });

  test("a file just under the limit is written and read back", async () => {
    const tokenDir = freshTokenDir();
    const overhead = JSON.stringify(loginFile(KEY)).length + 64;
    const file = loginFile(KEY, {
      tokens: {
        accessToken: "a".repeat(MAX_FILE_BYTES - overhead),
        expiresAt: 1,
      },
    });
    await saveLogin({ tokenDir }, file);
    assert.strictEqual(readLogin({ tokenDir }, hashOf(KEY)).kind, "ok");
  });

  test("the read limit holds three tokens of the largest response", () => {
    assert.ok(MAX_FILE_BYTES >= 3 * MAX_BODY_BYTES + 64 * 1024);
  });
});

describe("leftover temporary files", () => {
  const leftover = (tokenDir: string, key: string, id: string) => {
    const path = join(tokenDir, `.${hashOf(key)}.json.${id}.tmp`);
    writeFileSync(path, "refresh-token-text");
    return path;
  };

  test("a write removes the temporary files of its key and keeps those of other keys", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile("b"));
    const mine = leftover(tokenDir, KEY, "one");
    const other = leftover(tokenDir, "b", "two");
    await saveLogin({ tokenDir }, loginFile(KEY));
    assert.strictEqual(existsSync(mine), false);
    assert.ok(existsSync(other));
  });
});

describe("save over an existing file", () => {
  test("a corrupt file of the key is replaced", async () => {
    const tokenDir = freshTokenDir();
    writeRaw(tokenDir, KEY, "{oops");
    await saveLogin({ tokenDir }, loginFile(KEY));
    assert.strictEqual(readLogin({ tokenDir }, hashOf(KEY)).kind, "ok");
  });

  test("a file with a newer version is not changed", async () => {
    const tokenDir = freshTokenDir();
    const content = JSON.stringify({ version: 4, key: KEY });
    const file = writeRaw(tokenDir, KEY, content);
    await assert.rejects(
      saveLogin({ tokenDir }, loginFile(KEY)),
      (e) =>
        isAuthError(e) &&
        e.code === "unsupported-version" &&
        e.details.found === 4,
    );
    assert.strictEqual(readFileSync(file, "utf8"), content);
  });

  test(
    "a newer file that cannot be read safely is not replaced",
    posixOnly,
    async () => {
      const tokenDir = freshTokenDir();
      const content = JSON.stringify({ version: 4, key: KEY });
      const file = writeRaw(tokenDir, KEY, content);
      chmodSync(file, 0o666);
      await assert.rejects(
        saveLogin({ tokenDir }, loginFile(KEY)),
        (e) =>
          isAuthError(e) &&
          e.code === "storage-unsafe" &&
          e.details.reason === "writable-by-others",
      );
      assert.strictEqual(readFileSync(file, "utf8"), content);
    },
  );
});

describe("ancestor rules", () => {
  const entry = (uid: number, mode: number) => ({ uid, mode });
  const platform = { platform: "linux", uid: 1000 };
  const check = (stat: ReturnType<typeof entry>) =>
    requireTrustedAncestor("/x", stat, platform);

  test("a directory of another user is refused, and root and the current user pass", () => {
    expectAuthError(() => check(entry(2000, 0o040755)), "storage-unsafe", {
      reason: "owner",
    });
    check(entry(0, 0o040755));
    check(entry(1000, 0o040755));
  });

  test("a directory that others can write to needs the sticky bit", () => {
    expectAuthError(() => check(entry(0, 0o040777)), "storage-unsafe", {
      reason: "writable-by-others",
    });
    check(entry(0, 0o041777));
  });
});

describe("token directory path", () => {
  test("a relative path is refused with storage-failed, and nothing is created", async () => {
    const relative = join("csc-relative-test", "tokens");
    const refused = (e: unknown) =>
      isAuthError(e) &&
      e.code === "storage-failed" &&
      (e.details as { systemCode?: string }).systemCode === "EINVAL";
    expectAuthError(
      () => readLogin({ tokenDir: relative }, hashOf(KEY)),
      "storage-failed",
      { path: relative, systemCode: "EINVAL" },
    );
    await assert.rejects(
      saveLogin({ tokenDir: relative }, loginFile(KEY)),
      refused,
    );
    assert.throws(() => listHashes({ tokenDir: relative }), refused);
    assert.strictEqual(existsSync(relative), false);
  });

  test("on Windows, a path that depends on the current drive is refused before any file access", () => {
    const windows = { platform: "win32", uid: undefined };
    for (const given of ["\\tokens", "\\tokens\\a", "C:tokens", "tokens"]) {
      expectAuthError(
        () => prepareDir(given, true, "read", windows),
        "storage-failed",
        { path: given, systemCode: "EINVAL" },
      );
    }
  });

  test("on Windows, a drive path and a full UNC path are accepted", () => {
    const windows = { platform: "win32", uid: undefined };
    for (const given of [
      "C:\\csc-none\\t",
      "C:/csc-none/t",
      "\\\\srv\\sh\\t",
    ]) {
      // create is false: nothing is made. The path must pass the check for a relative path. On a
      // real Windows host, the lookup of a missing drive or server can still fail with another
      // system code, which is not the refusal that this test is about.
      try {
        prepareDir(given, false, "read", windows);
      } catch (e) {
        assert.ok(isAuthError(e), String(e));
        assert.notStrictEqual(
          (e.details as { systemCode?: string }).systemCode,
          "EINVAL",
          `${given} was refused as a relative path`,
        );
      }
    }
  });

  test(
    "a link that is swapped after the lock is taken does not move the write away from the lock",
    posixOnly,
    async (t) => {
      const root = tempRoot();
      const a = join(root, "a");
      const b = join(root, "b");
      mkdirSync(join(a, "tokens"), { recursive: true, mode: 0o700 });
      mkdirSync(join(b, "tokens"), { recursive: true, mode: 0o700 });
      const link = join(root, "link");
      try {
        symlinkSync(a, link, "dir");
      } catch {
        t.skip("the system does not let this user create a directory symlink");
        return;
      }
      const tokenDir = join(link, "tokens");
      await withLoginLock({ tokenDir }, ownerOf(KEY), async (lock) => {
        unlinkSync(link);
        symlinkSync(b, link, "dir");
        await writeLogin(lock, loginFile(KEY));
        assert.ok(existsSync(join(a, "tokens", `${hashOf(KEY)}.lock`)));
      });
      assert.ok(existsSync(join(a, "tokens", tokenFileNameOf(KEY))));
      assert.deepStrictEqual(readdirSync(join(b, "tokens")), []);
    },
  );

  test(
    "a token directory that is a link is refused with a trailing slash too",
    posixOnly,
    async (t) => {
      const root = tempRoot();
      const real = join(root, "real");
      mkdirSync(real, { mode: 0o700 });
      const link = join(root, "link");
      try {
        symlinkSync(real, link, "dir");
      } catch {
        t.skip("the system does not let this user create a directory symlink");
        return;
      }
      for (const tokenDir of [`${link}/`, `${link}//`, `${link}/./`]) {
        expectAuthError(
          () => readLogin({ tokenDir }, hashOf(KEY)),
          "storage-unsafe",
          { reason: "symlink", path: link },
        );
        await assert.rejects(
          saveLogin({ tokenDir }, loginFile(KEY)),
          (e) => isAuthError(e) && e.code === "storage-unsafe",
        );
      }
      assert.deepStrictEqual(readdirSync(real), []);
    },
  );

  test("a trailing separator is dropped, and a root path stays", () => {
    assert.strictEqual(stripTrailingSeparators("/a/b//", "linux"), "/a/b");
    assert.strictEqual(stripTrailingSeparators("/", "linux"), "/");
    assert.strictEqual(stripTrailingSeparators("//", "linux"), "/");
    assert.strictEqual(stripTrailingSeparators("C:\\", "win32"), "C:\\");
    assert.strictEqual(
      stripTrailingSeparators("C:\\a\\b\\", "win32"),
      "C:\\a\\b",
    );
  });

  test("a path with .. is used in its normal form for the checks and for the files", async () => {
    const root = tempRoot();
    mkdirSync(join(root, "x"), { mode: 0o700 });
    const tokenDir = `${join(root, "x")}/../tokens`;
    await saveLogin({ tokenDir }, loginFile(KEY));
    assert.ok(existsSync(join(root, "tokens", tokenFileNameOf(KEY))));
    assert.strictEqual(readLogin({ tokenDir }, hashOf(KEY)).kind, "ok");
  });
});

const PLATFORM = { platform: "linux", uid: process.getuid?.() };

describe("lock checks before a change", () => {
  /** A lock that is held for its first `okCalls` checks, and lost after that. */
  function losingLock(
    tokenDir: string,
    okCalls: number,
  ): HeldLock & { calls: number } {
    const base = heldStub(tokenDir);
    const lock = {
      ...base,
      calls: 0,
      assertHeld() {
        lock.calls++;
        if (lock.calls > okCalls) {
          throw new AuthError("lock-timeout", "lost", {
            key: KEY,
            timeoutMs: 1,
          });
        }
      },
    };
    return lock;
  }
  const lost = (e: unknown) => isAuthError(e) && e.code === "lock-timeout";

  test("a lock that is lost before the rename leaves the file as it is and removes the temporary file", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile(KEY));
    const before = readFileSync(join(tokenDir, tokenFileNameOf(KEY)), "utf8");
    // The first check is the one of the temporary file cleanup. The second is right before the rename.
    const lock = losingLock(tokenDir, 1);
    await assert.rejects(
      writeLogin(lock, loginFile(KEY, { clientId: "changed" })),
      lost,
    );
    assert.strictEqual(lock.calls, 2);
    assert.strictEqual(
      readFileSync(join(tokenDir, tokenFileNameOf(KEY)), "utf8"),
      before,
    );
    assert.deepStrictEqual(readdirSync(tokenDir), [tokenFileNameOf(KEY)]);
  });

  test("a lock that is lost before the unlink leaves the file", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile(KEY));
    const lock = losingLock(tokenDir, 1);
    await assert.rejects(removeLogin(lock, hashOf(KEY)), lost);
    assert.deepStrictEqual(readdirSync(tokenDir), [tokenFileNameOf(KEY)]);
  });

  test("a cancel during the temporary file cleanup keeps the token file", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile(KEY));
    writeFileSync(join(tokenDir, `.${hashOf(KEY)}.json.crash.tmp`), "x");
    const controller = new AbortController();
    const lock = {
      ...heldStub(tokenDir),
      // The host cancels while the cleanup runs.
      assertHeld: () => controller.abort(),
    };
    await assert.rejects(
      removeLogin(lock, hashOf(KEY), undefined, controller.signal),
      (e) => isAuthError(e) && e.code === "aborted",
    );
    assert.ok(existsSync(join(tokenDir, tokenFileNameOf(KEY))));
  });

  test("a cancel right before the final unlink keeps the token file", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile(KEY));
    const controller = new AbortController();
    const lock = {
      ...heldStub(tokenDir),
      // With no temporary file, the only check is the one right before the unlink.
      assertHeld: () => controller.abort(),
    };
    await assert.rejects(
      removeLogin(lock, hashOf(KEY), undefined, controller.signal),
      (e) => isAuthError(e) && e.code === "aborted",
    );
    assert.ok(existsSync(join(tokenDir, tokenFileNameOf(KEY))));
  });

  test("a lock that is lost removes no temporary file", async () => {
    const tokenDir = freshTokenDir();
    mkdirSync(tokenDir, { mode: 0o700 });
    const temp = join(tokenDir, `.${hashOf(KEY)}.json.crash.tmp`);
    writeFileSync(temp, "x");
    await assert.rejects(
      removeTempFiles(losingLock(tokenDir, 0), hashOf(KEY), PLATFORM),
      lost,
    );
    assert.ok(existsSync(temp));
  });

  test("a lock that is lost between the listing and the unlink keeps the temporary file", async () => {
    const tokenDir = freshTokenDir();
    mkdirSync(tokenDir, { mode: 0o700 });
    const temps = ["one", "two"].map((id) => {
      const path = join(tokenDir, `.${hashOf(KEY)}.json.${id}.tmp`);
      writeFileSync(path, "x");
      return path;
    });
    // The first check is at the start, before the listing. The second is before the first unlink.
    const lock = losingLock(tokenDir, 1);
    await assert.rejects(removeTempFiles(lock, hashOf(KEY), PLATFORM), lost);
    assert.strictEqual(lock.calls, 2);
    assert.deepStrictEqual(
      temps.map((path) => existsSync(path)),
      [true, true],
    );
  });

  test("the lock is checked before each unlink", async () => {
    const tokenDir = freshTokenDir();
    mkdirSync(tokenDir, { mode: 0o700 });
    for (const id of ["one", "two", "three"]) {
      writeFileSync(join(tokenDir, `.${hashOf(KEY)}.json.${id}.tmp`), "x");
    }
    const lock = losingLock(tokenDir, 100);
    await removeTempFiles(lock, hashOf(KEY), PLATFORM);
    assert.strictEqual(lock.calls, 4);
    assert.deepStrictEqual(readdirSync(tokenDir), []);
  });

  /**
   * On Windows, the platform makes EACCES a busy code. A directory without write access makes the
   * change fail with EACCES on POSIX. The lock check runs at the start of each attempt, and the
   * test opens the directory again on the second attempt.
   */
  const busyOnce = (tokenDir: string) => {
    const base = heldStub(tokenDir);
    const lock = {
      ...base,
      calls: 0,
      assertHeld() {
        lock.calls++;
        if (lock.calls === 2) {
          chmodSync(base.dir, 0o500);
        }
        if (lock.calls === 3) {
          chmodSync(base.dir, 0o700);
        }
      },
    };
    return lock;
  };
  const notRoot = {
    skip: process.platform === "win32" || process.getuid?.() === 0,
  };

  test(
    "a write on Windows checks the lock again for each retry",
    notRoot,
    async () => {
      const tokenDir = freshTokenDir();
      const lock = busyOnce(tokenDir);
      await writeLogin(lock, loginFile(KEY), {
        platform: "win32",
        uid: undefined,
      });
      assert.strictEqual(lock.calls, 3);
      assert.ok(existsSync(join(tokenDir, tokenFileNameOf(KEY))));
    },
  );

  test(
    "a removal on Windows checks the lock again for each retry",
    notRoot,
    async () => {
      const tokenDir = freshTokenDir();
      await saveLogin({ tokenDir }, loginFile(KEY));
      const lock = busyOnce(tokenDir);
      await removeLogin(lock, hashOf(KEY), {
        platform: "win32",
        uid: undefined,
      });
      assert.strictEqual(lock.calls, 3);
      assert.deepStrictEqual(readdirSync(tokenDir), []);
    },
  );
});

describe("token file: the time of issue", () => {
  const readWith = (obtainedAt: unknown) => {
    const tokenDir = freshTokenDir();
    const file = loginFile(KEY);
    writeRaw(
      tokenDir,
      KEY,
      JSON.stringify({ ...file, tokens: { ...file.tokens, obtainedAt } }),
    );
    return readLogin({ tokenDir }, hashOf(KEY));
  };

  test("a file without it is valid, as are files of older versions of the package", async () => {
    const tokenDir = freshTokenDir();
    await saveLogin({ tokenDir }, loginFile(KEY));
    const read = readLogin({ tokenDir }, hashOf(KEY));
    assert.ok(read.kind === "ok" && read.file.tokens.obtainedAt === undefined);
  });

  test("a number is kept", async () => {
    const tokenDir = freshTokenDir();
    const file = loginFile(KEY);
    await saveLogin(
      { tokenDir },
      { ...file, tokens: { ...file.tokens, obtainedAt: 123 } },
    );
    const read = readLogin({ tokenDir }, hashOf(KEY));
    assert.ok(read.kind === "ok" && read.file.tokens.obtainedAt === 123);
    assert.strictEqual(read.file.version, 1);
  });

  for (const bad of ["123", null, {}, true]) {
    test(`${JSON.stringify(bad)} makes the file invalid`, () => {
      assert.strictEqual(readWith(bad).kind, "unreadable");
    });
  }
});

describe("token file: the form of the issuer", () => {
  const issuers = [
    "https://idp.example.com\\realm",
    "https://evil.com\\@idp.example.com",
    "https://IDP.example.com/x",
    "https://idp.example.com:443/x",
    "https://idp.example.com/a/../b",
    "https://idp.example.com/?a=b",
  ];
  for (const issuer of issuers) {
    test(`${issuer} makes the file invalid`, () => {
      const tokenDir = freshTokenDir();
      writeRaw(tokenDir, KEY, JSON.stringify(loginFile(KEY, { issuer })));
      assert.strictEqual(
        readLogin({ tokenDir }, hashOf(KEY)).kind,
        "unreadable",
      );
    });
  }

  test("an issuer in its normalized form is kept", async () => {
    const tokenDir = freshTokenDir();
    const issuer = "https://idp.example.com/realms/My%20Realm";
    await saveLogin({ tokenDir }, loginFile(KEY, { issuer }));
    const read = readLogin({ tokenDir }, hashOf(KEY));
    assert.ok(read.kind === "ok" && read.file.issuer === issuer);
  });
});

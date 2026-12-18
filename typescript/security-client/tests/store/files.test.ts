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
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { describe, test } from "node:test";
import { isAuthError } from "../../src/errors.ts";
import {
  listHashes,
  ownerOf,
  readLogin,
  saveLogin,
  writeLogin,
} from "../../src/store/index.ts";
import {
  requirePrivate,
  requireTrustedAncestor,
} from "../../src/store/safe-fs.ts";
import {
  freshTokenDir,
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
      writeLogin(
        { tokenDir },
        { ...loginFile(KEY), requestParameters: circular as never },
      ),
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

  test("a file whose key does not match its name is unreadable", () => {
    const tokenDir = freshTokenDir();
    writeRaw(tokenDir, KEY, JSON.stringify(loginFile("another-key")));
    assert.deepStrictEqual(read(tokenDir), { kind: "unreadable" });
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
          path: tokenDir,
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
    "a link in a directory that other users can write to is refused",
    posixOnly,
    async (t) => {
      const root = tempRoot();
      const real = join(root, "real");
      mkdirSync(join(real, "tokens"), { recursive: true, mode: 0o700 });
      const shared = join(root, "shared");
      mkdirSync(shared, { mode: 0o700 });
      try {
        symlinkSync(real, join(shared, "link"), "dir");
      } catch {
        t.skip("the system does not let this user create a directory symlink");
        return;
      }
      chmodSync(shared, 0o777);
      const tokenDir = join(shared, "link", "tokens");
      // Another user can replace the link, so the path is not safe, whatever the link points to.
      expectAuthError(
        () => readLogin({ tokenDir }, hashOf(KEY)),
        "storage-unsafe",
        { reason: "writable-by-others", path: shared },
      );
      await assert.rejects(
        saveLogin({ tokenDir }, loginFile(KEY)),
        /other users can write/,
      );
      chmodSync(shared, 0o1777);
      assert.strictEqual(readLogin({ tokenDir }, hashOf(KEY)).kind, "missing");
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
    assert.strictEqual(
      readLogin({ tokenDir }, hashOf(KEY), windows).kind,
      "ok",
    );
    assert.ok(file);
    const target = join(root, "real");
    mkdirSync(target);
    const link = join(root, "link");
    symlinkSync(target, link, "junction");
    expectAuthError(
      () => readLogin({ tokenDir: link }, hashOf(KEY), windows),
      "storage-unsafe",
      {
        reason: "symlink",
      },
    );
  });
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
  const entry = (uid: number, mode: number, link = false) => ({
    uid,
    mode,
    isSymbolicLink: () => link,
  });
  const platform = { platform: "linux", uid: 1000 };
  const check = (stat: ReturnType<typeof entry>) =>
    requireTrustedAncestor("/x", stat, platform);

  test("a link of another user is refused, whatever its mode", () => {
    expectAuthError(
      () => check(entry(2000, 0o120777, true)),
      "storage-unsafe",
      {
        reason: "owner",
      },
    );
  });

  test("a link of root or of the current user is allowed, with a mode of 0777", () => {
    check(entry(0, 0o120777, true));
    check(entry(1000, 0o120777, true));
  });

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

  test("a path with .. is used in its normal form for the checks and for the files", async () => {
    const root = tempRoot();
    mkdirSync(join(root, "x"), { mode: 0o700 });
    const tokenDir = `${join(root, "x")}/../tokens`;
    await saveLogin({ tokenDir }, loginFile(KEY));
    assert.ok(existsSync(join(root, "tokens", tokenFileNameOf(KEY))));
    assert.strictEqual(readLogin({ tokenDir }, hashOf(KEY)).kind, "ok");
  });
});

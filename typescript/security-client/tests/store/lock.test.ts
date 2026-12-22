import assert from "node:assert";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  statSync,
  symlinkSync,
  unlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { describe, test } from "node:test";
import { isAuthError } from "../../src/errors.ts";
import {
  ownerOf,
  type StoreInternals,
  withLoginLock,
} from "../../src/store/index.ts";
import { resolveInternals } from "../../src/store/internals.ts";
import {
  isTaken,
  lockFileName,
  removeIfStale,
  tryCreate,
} from "../../src/store/lock.ts";
import { deferred } from "../helpers/deferred.ts";
import { freshTokenDir, posixOnly, tempRoot } from "../helpers/store.ts";

const FAST: StoreInternals = {
  lockPollMs: 2,
  lockTimeoutMs: 150,
  staleLockMs: 60_000,
};
const lockPath = (dir: string, key: string) =>
  join(dir, lockFileName(ownerOf(key).hash));

describe("lock", () => {
  test("a call holds the lock while it runs and releases it after", async () => {
    const tokenDir = freshTokenDir();
    await withLoginLock(
      { tokenDir },
      ownerOf("a"),
      async () => {
        assert.ok(existsSync(lockPath(tokenDir, "a")));
      },
      FAST,
    );
    assert.deepStrictEqual(readdirSync(tokenDir), []);
  });

  test("the lock file has the mode 0600", posixOnly, async () => {
    const tokenDir = freshTokenDir();
    await withLoginLock(
      { tokenDir },
      ownerOf("a"),
      async () => {
        assert.strictEqual(
          statSync(lockPath(tokenDir, "a")).mode & 0o777,
          0o600,
        );
      },
      FAST,
    );
  });

  test("the lock is released when the function throws", async () => {
    const tokenDir = freshTokenDir();
    await assert.rejects(
      withLoginLock(
        { tokenDir },
        ownerOf("a"),
        () => Promise.reject(new Error("boom")),
        FAST,
      ),
      /boom/,
    );
    assert.deepStrictEqual(readdirSync(tokenDir), []);
  });

  test("two calls for one key run one after the other", async () => {
    const tokenDir = freshTokenDir();
    const order: string[] = [];
    const release = deferred();
    const contended = deferred();
    const first = withLoginLock(
      { tokenDir },
      ownerOf("a"),
      async () => {
        order.push("first start");
        await release.promise;
        order.push("first end");
      },
      FAST,
    );
    const second = withLoginLock(
      { tokenDir },
      ownerOf("a"),
      async () => {
        order.push("second start");
      },
      { ...FAST, lockTimeoutMs: 5000, onLockContended: contended.resolve },
    );
    await contended.promise;
    assert.deepStrictEqual(order, ["first start"]);
    release.resolve();
    await Promise.all([first, second]);
    assert.deepStrictEqual(order, ["first start", "first end", "second start"]);
  });

  test("two keys never wait for each other", async () => {
    const tokenDir = freshTokenDir();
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
    let contended = false;
    await withLoginLock({ tokenDir }, ownerOf("b"), async () => undefined, {
      ...FAST,
      onLockContended: () => {
        contended = true;
      },
    });
    assert.strictEqual(contended, false);
    release.resolve();
    await holder;
  });

  test("a lock of an owner with no key gives lock-timeout with details that have no key", async () => {
    const tokenDir = freshTokenDir();
    const release = deferred();
    const started = deferred();
    const who = { hash: ownerOf("a").hash };
    const holder = withLoginLock(
      { tokenDir },
      who,
      async () => {
        started.resolve();
        await release.promise;
      },
      FAST,
    );
    await started.promise;
    await assert.rejects(
      withLoginLock({ tokenDir }, who, async () => "x", FAST),
      (e) => {
        assert.ok(isAuthError(e) && e.code === "lock-timeout");
        assert.deepStrictEqual(e.details, { timeoutMs: 150 });
        return true;
      },
    );
    release.resolve();
    await holder;
  });

  test("a lock that is not released in time gives lock-timeout and stays", async () => {
    const tokenDir = freshTokenDir();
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
    await assert.rejects(
      withLoginLock({ tokenDir }, ownerOf("a"), async () => "x", FAST),
      (e) => {
        assert.ok(isAuthError(e) && e.code === "lock-timeout");
        assert.deepStrictEqual(e.details, { key: "a", timeoutMs: 150 });
        return true;
      },
    );
    assert.ok(existsSync(lockPath(tokenDir, "a")));
    release.resolve();
    await holder;
  });

  test("a stale lock of a crashed process is taken over", async () => {
    const tokenDir = freshTokenDir();
    await withLoginLock(
      { tokenDir },
      ownerOf("a"),
      async () => undefined,
      FAST,
    );
    const path = lockPath(tokenDir, "a");
    writeFileSync(path, "dead-process");
    const old = new Date(Date.now() - 3_600_000);
    utimesSync(path, old, old);
    let ran = false;
    await withLoginLock(
      { tokenDir },
      ownerOf("a"),
      async () => {
        ran = true;
      },
      { ...FAST, staleLockMs: 1000 },
    );
    assert.ok(ran);
    assert.strictEqual(existsSync(path), false);
  });

  test("a lock that is not stale yet is not taken over", async () => {
    const tokenDir = freshTokenDir();
    await withLoginLock(
      { tokenDir },
      ownerOf("a"),
      async () => undefined,
      FAST,
    );
    writeFileSync(lockPath(tokenDir, "a"), "live-process");
    await assert.rejects(
      withLoginLock({ tokenDir }, ownerOf("a"), async () => undefined, {
        ...FAST,
        staleLockMs: 600_000,
      }),
      (e) => isAuthError(e) && e.code === "lock-timeout",
    );
    assert.strictEqual(
      readFileSync(lockPath(tokenDir, "a"), "utf8"),
      "live-process",
    );
  });

  test("a holder does not remove a lock that a new holder took", async () => {
    const tokenDir = freshTokenDir();
    await withLoginLock(
      { tokenDir },
      ownerOf("a"),
      async () => {
        writeFileSync(lockPath(tokenDir, "a"), "new-holder");
      },
      FAST,
    );
    assert.strictEqual(
      readFileSync(lockPath(tokenDir, "a"), "utf8"),
      "new-holder",
    );
  });

  test("a holder that lost its lock sees it with assertHeld", async () => {
    const tokenDir = freshTokenDir();
    await assert.rejects(
      withLoginLock(
        { tokenDir },
        ownerOf("a"),
        async (lock) => {
          lock.assertHeld();
          writeFileSync(lockPath(tokenDir, "a"), "new-holder");
          lock.assertHeld();
        },
        FAST,
      ),
      (e) => isAuthError(e) && e.code === "lock-timeout",
    );
  });

  test("the holder refreshes the modification time of its lock", async () => {
    const tokenDir = freshTokenDir();
    await withLoginLock(
      { tokenDir },
      ownerOf("a"),
      async () => {
        const path = lockPath(tokenDir, "a");
        const old = new Date(Date.now() - 3_600_000);
        utimesSync(path, old, old);
        const deadline = Date.now() + 5000;
        while (Date.now() - statSync(path).mtimeMs > 10_000) {
          assert.ok(
            Date.now() < deadline,
            "the holder never refreshed its lock",
          );
          await new Promise((resolve) => setTimeout(resolve, 5));
        }
      },
      { ...FAST, staleLockMs: 30 },
    );
  });

  test("a lock that a live holder keeps fresh is not taken over, however long it is held", async () => {
    const tokenDir = freshTokenDir();
    const release = deferred();
    const started = deferred();
    const holder = withLoginLock(
      { tokenDir },
      ownerOf("a"),
      async () => {
        started.resolve();
        await release.promise;
      },
      { ...FAST, staleLockMs: 300 },
    );
    await started.promise;
    // The wait is more than twice the stale time. Without the refresh, the waiter takes over.
    await assert.rejects(
      withLoginLock({ tokenDir }, ownerOf("a"), async () => "x", {
        ...FAST,
        staleLockMs: 300,
        lockTimeoutMs: 800,
      }),
      (e) => isAuthError(e) && e.code === "lock-timeout",
    );
    release.resolve();
    await holder;
  });

  const rewrite = (path: string, owner: string) => {
    unlinkSync(path);
    writeFileSync(path, owner);
  };
  const names = (dir: string) => readdirSync(dir).sort();
  const lockName = lockFileName(ownerOf("a").hash);
  const staleLock = (tokenDir: string, owner = "dead-process") => {
    mkdirSync(tokenDir, { recursive: true, mode: 0o700 });
    const path = lockPath(tokenDir, "a");
    writeFileSync(path, owner);
    const old = new Date(Date.now() - 3_600_000);
    utimesSync(path, old, old);
    return path;
  };
  const writeOld = (path: string) => {
    writeFileSync(path, "stopped-breaker");
    const old = new Date(Date.now() - 3_600_000);
    utimesSync(path, old, old);
  };
  const waiter = (tokenDir: string, extra: StoreInternals) =>
    withLoginLock({ tokenDir }, ownerOf("a"), async () => "ran", {
      ...FAST,
      staleLockMs: 60_000,
      lockTimeoutMs: 100,
      ...extra,
    });

  test("W2 saw a stale lock, W1 replaced it with a fresh lock: W2 leaves it, and nobody else gets in", async () => {
    const tokenDir = freshTokenDir();
    const path = staleLock(tokenDir);
    let replaced = false;
    let seenUnderBreak: string | undefined;
    let breakExisted = false;
    await assert.rejects(
      waiter(tokenDir, {
        onLockStep: (step) => {
          if (step === "stale-seen" && !replaced) {
            // W1 removes the stale lock L0 and takes a new lock L1, after W2 looked at L0.
            replaced = true;
            rewrite(path, "w1-lock");
          }
          if (step === "break-held") {
            // W2 holds the break file now. A third process cannot create a lock, because L1
            // exists, and L1 was not moved away.
            seenUnderBreak = readFileSync(path, "utf8");
            breakExisted = existsSync(`${path}.break`);
          }
        },
      }),
      (e) => isAuthError(e) && e.code === "lock-timeout",
    );
    assert.ok(replaced);
    assert.strictEqual(seenUnderBreak, "w1-lock");
    assert.ok(breakExisted);
    assert.strictEqual(readFileSync(path, "utf8"), "w1-lock");
    assert.deepStrictEqual(names(tokenDir), [lockName]);
  });

  test("a waiter keeps a stale-looking lock that its holder refreshed after the check", async () => {
    const tokenDir = freshTokenDir();
    const path = staleLock(tokenDir, "slow-holder");
    let refreshed = false;
    await assert.rejects(
      waiter(tokenDir, {
        onLockStep: (step) => {
          if (step === "stale-seen" && !refreshed) {
            refreshed = true;
            const now = new Date();
            utimesSync(path, now, now);
          }
        },
      }),
      (e) => isAuthError(e) && e.code === "lock-timeout",
    );
    assert.ok(refreshed);
    assert.strictEqual(readFileSync(path, "utf8"), "slow-holder");
    assert.deepStrictEqual(names(tokenDir), [lockName]);
  });

  test("a second waiter cannot remove the lock while one waiter holds the break file", async () => {
    const tokenDir = freshTokenDir();
    const path = staleLock(tokenDir);
    const env = resolveInternals({ ...FAST, staleLockMs: 60_000 });
    let nested = false;
    let lockKept = false;
    const result = await waiter(tokenDir, {
      onLockStep: (step) => {
        if (step === "break-held" && !nested) {
          nested = true;
          // The second waiter runs to its end here, because it finds the break file taken.
          void removeIfStale(path, env);
          // An error thrown in a hook is swallowed by the lock code, so the test checks later.
          lockKept = existsSync(path);
        }
      },
    });
    assert.ok(nested);
    assert.ok(lockKept, "the second waiter removed the lock");
    assert.strictEqual(result, "ran");
    assert.deepStrictEqual(names(tokenDir), []);
  });

  test("a waiter that removes a stale lock leaves no file behind", async () => {
    const tokenDir = freshTokenDir();
    staleLock(tokenDir);
    assert.strictEqual(await waiter(tokenDir, {}), "ran");
    assert.deepStrictEqual(names(tokenDir), []);
  });

  test("a break file of a stopped process is removed", async () => {
    const tokenDir = freshTokenDir();
    const path = staleLock(tokenDir);
    writeOld(`${path}.break`);
    assert.strictEqual(await waiter(tokenDir, {}), "ran");
    assert.deepStrictEqual(names(tokenDir), []);
  });

  test("a break file that is not old is not removed, and the stale lock stays", async () => {
    const tokenDir = freshTokenDir();
    const path = staleLock(tokenDir);
    writeFileSync(`${path}.break`, "live-breaker");
    await assert.rejects(
      waiter(tokenDir, {}),
      (e) => isAuthError(e) && e.code === "lock-timeout",
    );
    assert.deepStrictEqual(names(tokenDir), [lockName, `${lockName}.break`]);
  });

  test("a release does not remove a lock that replaced ours after the check", async () => {
    const tokenDir = freshTokenDir();
    const path = lockPath(tokenDir, "a");
    await withLoginLock({ tokenDir }, ownerOf("a"), async () => undefined, {
      ...FAST,
      onLockStep: (step) => {
        if (step === "release-seen") {
          rewrite(path, "new-holder");
        }
      },
    });
    assert.strictEqual(readFileSync(path, "utf8"), "new-holder");
    assert.deepStrictEqual(names(tokenDir), [lockName]);
  });

  test("a release removes the lock although a break file of a stopped process is there", async () => {
    const tokenDir = freshTokenDir();
    await withLoginLock(
      { tokenDir },
      ownerOf("a"),
      async () => writeOld(`${lockPath(tokenDir, "a")}.break`),
      FAST,
    );
    assert.deepStrictEqual(names(tokenDir), []);
  });

  test("a release that cannot take the break file leaves the lock, and the lock goes stale", async () => {
    const tokenDir = freshTokenDir();
    const path = lockPath(tokenDir, "a");
    await withLoginLock(
      { tokenDir },
      ownerOf("a"),
      async () => writeFileSync(`${path}.break`, "live-breaker"),
      FAST,
    );
    assert.deepStrictEqual(names(tokenDir), [lockName, `${lockName}.break`]);
  });

  test("a cancel by the host ends the wait", async () => {
    const tokenDir = freshTokenDir();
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
    const controller = new AbortController();
    const waiting = withLoginLock(
      { tokenDir, signal: controller.signal },
      ownerOf("a"),
      async () => "x",
      {
        ...FAST,
        lockTimeoutMs: 60_000,
        onLockContended: () => controller.abort(),
      },
    );
    await assert.rejects(
      waiting,
      (e) => isAuthError(e) && e.code === "aborted",
    );
    release.resolve();
    await holder;
  });

  test("a symbolic link in place of the lock file is refused", async (t) => {
    const tokenDir = freshTokenDir();
    await withLoginLock(
      { tokenDir },
      ownerOf("a"),
      async () => undefined,
      FAST,
    );
    const target = join(tempRoot(), "target");
    writeFileSync(target, "x");
    try {
      symlinkSync(target, lockPath(tokenDir, "a"), "file");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "EPERM") {
        t.skip("the system does not let this user create a file symlink");
        return;
      }
      throw error;
    }
    await assert.rejects(
      withLoginLock({ tokenDir }, ownerOf("a"), async () => undefined, FAST),
      (e) =>
        isAuthError(e) &&
        e.code === "storage-unsafe" &&
        e.details.reason === "symlink",
    );
  });
});

describe("lock: errors that mean taken", () => {
  const error = (code: string) => Object.assign(new Error(code), { code });

  test("EEXIST means taken on each platform", () => {
    assert.strictEqual(isTaken(error("EEXIST"), "linux"), true);
    assert.strictEqual(isTaken(error("EEXIST"), "win32"), true);
  });

  test("EPERM, EACCES and EBUSY mean taken on Windows only", () => {
    for (const code of ["EPERM", "EACCES", "EBUSY"]) {
      assert.strictEqual(isTaken(error(code), "win32"), true, code);
      assert.strictEqual(isTaken(error(code), "linux"), false, code);
    }
  });

  test("any other error does not mean taken", () => {
    assert.strictEqual(isTaken(error("ENOSPC"), "win32"), false);
    assert.strictEqual(isTaken(new Error("x"), "win32"), false);
  });
});

describe("lock: a directory that the user cannot write to (Windows rules)", () => {
  const notRoot = {
    skip:
      posixOnly.skip || process.getuid?.() === 0
        ? "needs a non-root POSIX user"
        : false,
  };

  test(
    "a lock file that does not exist gives storage-failed and not taken",
    notRoot,
    () => {
      const dir = freshTokenDir();
      mkdirSync(dir, { mode: 0o500 });
      try {
        assert.throws(
          () => tryCreate(join(dir, "a.lock"), "win32"),
          (e) => {
            assert.ok(isAuthError(e) && e.code === "storage-failed");
            assert.strictEqual(e.details.operation, "write");
            return true;
          },
        );
      } finally {
        chmodSync(dir, 0o700);
      }
    },
  );

  test("the same error on Linux gives storage-failed too", notRoot, () => {
    const dir = freshTokenDir();
    mkdirSync(dir, { mode: 0o500 });
    try {
      assert.throws(
        () => tryCreate(join(dir, "a.lock"), "linux"),
        (e) => isAuthError(e) && e.code === "storage-failed",
      );
    } finally {
      chmodSync(dir, 0o700);
    }
  });

  test("an error of the check keeps the wait", notRoot, () => {
    const dir = freshTokenDir();
    mkdirSync(dir, { mode: 0o000 });
    try {
      assert.strictEqual(tryCreate(join(dir, "a.lock"), "win32"), undefined);
    } finally {
      chmodSync(dir, 0o700);
    }
  });

  test("a lock file that exists means taken", () => {
    const dir = freshTokenDir();
    mkdirSync(dir);
    writeFileSync(join(dir, "a.lock"), "x");
    assert.strictEqual(tryCreate(join(dir, "a.lock"), "win32"), undefined);
  });

  const denied = (code: string): NodeJS.ErrnoException =>
    Object.assign(new Error(code), { code });

  /** An `open` that fails with the given errors one after the other, then really opens. */
  const failing = (errors: NodeJS.ErrnoException[]) => {
    let calls = 0;
    const open = ((...args: Parameters<typeof openSync>) => {
      const error = errors[calls++];
      if (error) throw error;
      return openSync(...args);
    }) as typeof openSync;
    return { open, calls: () => calls };
  };

  test("a denied create of a missing file is tried again and takes the lock", () => {
    const dir = freshTokenDir();
    mkdirSync(dir);
    const fake = failing([denied("EPERM")]);
    const owner = tryCreate(join(dir, "a.lock"), "win32", fake.open);
    assert.strictEqual(typeof owner, "string");
    assert.strictEqual(fake.calls(), 2);
    assert.strictEqual(readFileSync(join(dir, "a.lock"), "utf8"), owner);
  });

  test("a create that is denied twice for a missing file gives storage-failed", () => {
    const dir = freshTokenDir();
    mkdirSync(dir);
    const fake = failing([denied("EPERM"), denied("EACCES")]);
    assert.throws(
      () => tryCreate(join(dir, "a.lock"), "win32", fake.open),
      (e) => isAuthError(e) && e.code === "storage-failed",
    );
    assert.strictEqual(fake.calls(), 2);
  });

  test("a retry that finds the lock file keeps the wait", () => {
    const dir = freshTokenDir();
    mkdirSync(dir);
    const fake = failing([denied("EPERM"), denied("EEXIST")]);
    assert.strictEqual(
      tryCreate(join(dir, "a.lock"), "win32", fake.open),
      undefined,
    );
    assert.strictEqual(fake.calls(), 2);
  });
});

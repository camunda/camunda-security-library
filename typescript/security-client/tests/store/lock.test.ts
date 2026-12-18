import assert from "node:assert";
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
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
import { isTaken, lockFileName } from "../../src/store/lock.ts";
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
  const staleLock = (tokenDir: string, owner = "dead-process") => {
    mkdirSync(tokenDir, { recursive: true, mode: 0o700 });
    const path = lockPath(tokenDir, "a");
    writeFileSync(path, owner);
    const old = new Date(Date.now() - 3_600_000);
    utimesSync(path, old, old);
    return path;
  };
  const waiter = (tokenDir: string, extra: StoreInternals) =>
    withLoginLock({ tokenDir }, ownerOf("a"), async () => "ran", {
      ...FAST,
      staleLockMs: 60_000,
      lockTimeoutMs: 100,
      ...extra,
    });

  test("a waiter does not remove a fresh lock that replaced the stale one", async () => {
    const tokenDir = freshTokenDir();
    const path = staleLock(tokenDir);
    let replaced = false;
    await assert.rejects(
      waiter(tokenDir, {
        onLockStep: (step) => {
          if (step === "stale-before-move" && !replaced) {
            replaced = true;
            rewrite(path, "fresh-holder");
          }
        },
      }),
      (e) => isAuthError(e) && e.code === "lock-timeout",
    );
    assert.ok(replaced);
    assert.strictEqual(readFileSync(path, "utf8"), "fresh-holder");
    assert.deepStrictEqual(names(tokenDir), [lockFileName(ownerOf("a").hash)]);
  });

  test("a waiter that moved a fresh lock and finds a newer lock leaves the newer lock", async () => {
    const tokenDir = freshTokenDir();
    const path = staleLock(tokenDir);
    let done = false;
    await assert.rejects(
      waiter(tokenDir, {
        onLockStep: (step) => {
          if (step === "stale-before-move" && !done) {
            rewrite(path, "fresh-holder");
          }
          if (step === "stale-after-move" && !done) {
            done = true;
            writeFileSync(path, "third-holder");
          }
        },
      }),
      (e) => isAuthError(e) && e.code === "lock-timeout",
    );
    assert.strictEqual(readFileSync(path, "utf8"), "third-holder");
    assert.deepStrictEqual(names(tokenDir), [lockFileName(ownerOf("a").hash)]);
  });

  test("a waiter keeps a stale-looking lock that its holder refreshed after the check", async () => {
    const tokenDir = freshTokenDir();
    const path = staleLock(tokenDir, "slow-holder");
    let refreshed = false;
    await assert.rejects(
      waiter(tokenDir, {
        onLockStep: (step) => {
          if (step === "stale-before-move" && !refreshed) {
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
    assert.deepStrictEqual(names(tokenDir), [lockFileName(ownerOf("a").hash)]);
  });

  test("a waiter checks again when another stale lock replaced the one it saw", async () => {
    const tokenDir = freshTokenDir();
    const path = staleLock(tokenDir);
    const steps: string[] = [];
    let replaced = false;
    const result = await waiter(tokenDir, {
      onLockStep: (step) => {
        steps.push(step);
        if (step === "stale-before-move" && !replaced) {
          replaced = true;
          // The new file exists before the old one goes, so the two never share an inode number.
          const next = `${path}.next`;
          writeFileSync(next, "another-dead-process");
          const old = new Date(Date.now() - 3_600_000);
          utimesSync(next, old, old);
          renameSync(next, path);
        }
      },
    });
    assert.strictEqual(result, "ran");
    assert.deepStrictEqual(
      steps.filter((step) => step.startsWith("stale")),
      [
        "stale-before-move",
        "stale-after-move",
        "stale-before-move",
        "stale-after-move",
      ],
    );
    assert.deepStrictEqual(names(tokenDir), []);
  });

  test("a waiter that removes a stale lock leaves no file behind", async () => {
    const tokenDir = freshTokenDir();
    staleLock(tokenDir);
    assert.strictEqual(await waiter(tokenDir, {}), "ran");
    assert.deepStrictEqual(names(tokenDir), []);
  });

  test("a release does not remove a lock that replaced ours after the check", async () => {
    const tokenDir = freshTokenDir();
    const path = lockPath(tokenDir, "a");
    await withLoginLock({ tokenDir }, ownerOf("a"), async () => undefined, {
      ...FAST,
      onLockStep: (step) => {
        if (step === "release-before-move") {
          rewrite(path, "new-holder");
        }
      },
    });
    assert.strictEqual(readFileSync(path, "utf8"), "new-holder");
    assert.deepStrictEqual(names(tokenDir), [lockFileName(ownerOf("a").hash)]);
  });

  test("a release that moved a newer lock leaves the newest lock", async () => {
    const tokenDir = freshTokenDir();
    const path = lockPath(tokenDir, "a");
    await withLoginLock({ tokenDir }, ownerOf("a"), async () => undefined, {
      ...FAST,
      onLockStep: (step) => {
        if (step === "release-before-move") {
          rewrite(path, "new-holder");
        }
        if (step === "release-after-move") {
          writeFileSync(path, "third-holder");
        }
      },
    });
    assert.strictEqual(readFileSync(path, "utf8"), "third-holder");
    assert.deepStrictEqual(names(tokenDir), [lockFileName(ownerOf("a").hash)]);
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

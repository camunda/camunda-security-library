import assert from "node:assert";
import {
  existsSync,
  readdirSync,
  readFileSync,
  statSync,
  symlinkSync,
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

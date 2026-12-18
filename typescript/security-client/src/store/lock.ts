/**
 * The lock of one key. A lock is a file `<hash>.lock` next to the token file, that a process
 * creates with the flag `wx` (create, and fail if it exists). That works the same on macOS, Linux
 * and Windows. Two keys have two lock files, so they never wait for each other.
 *
 * Each lock holds a random owner ID.
 *
 * Heartbeat: the holder sets the modification time of its lock file to the current time every
 * `staleLockMs / 3`, until it releases the lock. A lock file is stale when its modification time
 * is older than `staleLockMs` (20 s). So the lock of a live holder is never stale, however long
 * the holder works, and the lock of a crashed holder is stale after `staleLockMs`.
 *
 * Removal: a check and a removal of a file are two steps, and another process can replace the file
 * between them. So the code never removes the file by its path after a check. It first moves the
 * file with `rename` to a unique name, which is atomic. Then it checks the file that it moved. If
 * the file is the one that the code wanted to remove (a stale lock for a waiter, the own lock for
 * the holder), the code deletes it. If not, the code moved the live lock of another process. It
 * puts the file back with `link`, which is atomic and fails if a new lock exists, and then deletes
 * the unique name. While the file is away, another process can take the lock. Then the owner of
 * the moved lock has lost it. That owner finds out with `assertHeld` and stops with `lock-timeout`
 * before it changes a file. A small gap stays between that check and the change.
 */
import { randomUUID } from "node:crypto";
import {
  closeSync,
  constants,
  linkSync,
  lstatSync,
  openSync,
  readFileSync,
  renameSync,
  type Stats,
  unlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { AuthError } from "../errors.ts";
import { sleep, throwIfAborted } from "../internal/abort.ts";
import { codeOf } from "../internal/plain.ts";
import type { ResolvedInternals } from "./internals.ts";
import { failed, prepareDir, unsafe } from "./safe-fs.ts";

export interface LockOwner {
  /** The SHA-256 of the key. It names the lock file. */
  hash: string;
  /** The key, for the error `lock-timeout`. */
  key: string;
}

export const lockFileName = (hash: string): string => `${hash}.lock`;

const WINDOWS_BUSY = new Set(["EPERM", "EACCES", "EBUSY"]);

/**
 * True when the error means that another process holds the lock. On Windows, a lock file that
 * another process is about to delete, or has open, fails with EPERM, EACCES or EBUSY and not
 * with EEXIST. The call then waits and tries again until the lock timeout.
 */
export function isTaken(cause: unknown, platform: string): boolean {
  const code = codeOf(cause);
  return (
    code === "EEXIST" ||
    (platform === "win32" && code !== undefined && WINDOWS_BUSY.has(code))
  );
}

/** @returns the owner ID of the new lock, or `undefined` when the lock exists. */
function tryCreate(path: string, platform: string): string | undefined {
  const owner = randomUUID();
  let fd: number;
  try {
    fd = openSync(
      path,
      constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL,
      0o600,
    );
  } catch (cause) {
    if (isTaken(cause, platform)) {
      return undefined;
    }
    throw failed(path, "write", cause);
  }
  try {
    writeFileSync(fd, owner);
  } catch (cause) {
    closeSync(fd);
    unlinkQuietly(path);
    throw failed(path, "write", cause);
  }
  closeSync(fd);
  return owner;
}

function unlinkQuietly(path: string): void {
  try {
    unlinkSync(path);
  } catch {
    // The file is gone already, or on Windows another process has it open. A lock file that stays
    // becomes stale and a waiter removes it.
  }
}

/** The name that a lock file gets while the code checks it. No other process uses the name. */
const sideNameOf = (path: string): string => `${path}.${randomUUID()}.rm`;

/** Put a lock file that was moved by mistake back. It fails if a new lock exists, which is fine. */
function putBack(side: string, path: string): void {
  try {
    linkSync(side, path);
  } catch {
    // A new lock exists, so the owner of the moved lock has lost it and sees that at `assertHeld`.
    // The same holds on a file system without hard links.
  }
}

const isOld = (stat: Stats, staleLockMs: number): boolean =>
  Date.now() - stat.mtimeMs > staleLockMs;

/** True when the moved file is the stale file that the check saw. */
function isTheStaleFile(
  side: string,
  seen: Stats,
  staleLockMs: number,
): boolean {
  try {
    const moved = lstatSync(side);
    return moved.ino === seen.ino && isOld(moved, staleLockMs);
  } catch {
    return false;
  }
}

/**
 * Remove the lock file if it is stale. A symbolic link in place of the file is an error. See the
 * header for the steps.
 */
function removeIfStale(path: string, env: ResolvedInternals): void {
  try {
    const seen = lstatSync(path);
    if (seen.isSymbolicLink()) {
      throw unsafe(path, "symlink");
    }
    if (!isOld(seen, env.staleLockMs)) {
      return;
    }
    env.onLockStep?.("stale-before-move", path);
    const side = sideNameOf(path);
    renameSync(path, side);
    env.onLockStep?.("stale-after-move", path);
    if (!isTheStaleFile(side, seen, env.staleLockMs)) {
      putBack(side, path);
    }
    unlinkQuietly(side);
  } catch (cause) {
    if (cause instanceof AuthError) {
      throw cause;
    }
    // The lock was removed in the meantime, or on Windows another process has it open. The next
    // try creates it, or tries to remove it again.
  }
}

/** Remove the lock file if it still holds this owner ID. See the header for the steps. */
function releaseLock(
  path: string,
  owner: string,
  env: ResolvedInternals,
): void {
  try {
    if (readFileSync(path, "utf8") !== owner) {
      return;
    }
    env.onLockStep?.("release-before-move", path);
    const side = sideNameOf(path);
    renameSync(path, side);
    env.onLockStep?.("release-after-move", path);
    if (readOwner(side) !== owner) {
      putBack(side, path);
    }
    unlinkQuietly(side);
  } catch {
    // The lock is gone already, a new holder took it, or on Windows another process has it open.
    // A lock file that stays becomes stale and a waiter removes it.
  }
}

function readOwner(path: string): string | undefined {
  try {
    return readFileSync(path, "utf8");
  } catch {
    return undefined;
  }
}

/** Refresh the modification time of the lock, as long as the file still holds this owner ID. */
function startHeartbeat(
  path: string,
  owner: string,
  staleLockMs: number,
): NodeJS.Timeout {
  const timer = setInterval(
    () => {
      try {
        if (readOwner(path) === owner) {
          const now = new Date();
          utimesSync(path, now, now);
        }
      } catch {
        // The file is gone, or on Windows another process has it open. The next beat tries again.
      }
    },
    Math.max(1, Math.floor(staleLockMs / 3)),
  );
  // The timer must not keep the process alive. The work of the holder does that.
  timer.unref();
  return timer;
}

async function acquire(
  path: string,
  who: LockOwner,
  env: ResolvedInternals,
  signal: AbortSignal | undefined,
): Promise<string> {
  const start = Date.now();
  let contended = false;
  for (;;) {
    throwIfAborted(signal);
    const owner = tryCreate(path, env.platform);
    if (owner !== undefined) {
      return owner;
    }
    if (!contended) {
      contended = true;
      env.onLockContended?.();
    }
    removeIfStale(path, env);
    if (Date.now() - start >= env.lockTimeoutMs) {
      throw new AuthError(
        "lock-timeout",
        "Another process holds the lock of this login, and it did not release the lock in time.",
        { key: who.key, timeoutMs: env.lockTimeoutMs },
      );
    }
    await sleep(env.lockPollMs, signal);
  }
}

/** The lock, as `fn` of {@link withLock} sees it. */
export interface HeldLock {
  /**
   * Make sure that this process still holds the lock. Call it just before a write or a removal.
   * A holder can lose the lock when its process stops for longer than `staleLockMs`, or when a
   * removal by another process moves the lock file at the wrong time. Then the function throws
   * `lock-timeout`, and the caller must not change the file. A small gap stays between the check
   * and the change.
   */
  assertHeld: () => void;
}

function assertHeld(
  path: string,
  owner: string,
  who: LockOwner,
  env: ResolvedInternals,
): void {
  let current: string | undefined;
  try {
    current = readFileSync(path, "utf8");
  } catch {
    // A lock file that is gone, or that cannot be read, is not held by this process.
  }
  if (current !== owner) {
    throw new AuthError(
      "lock-timeout",
      "This process lost the lock of the login. A holder that stops for too long, or a removal by another process at the wrong time, can cause this. The file stays as it is.",
      { key: who.key, timeoutMs: env.staleLockMs },
    );
  }
}

/**
 * Run `fn` while this process holds the lock of the key. The function creates the token
 * directory if it does not exist.
 *
 * @throws AuthError `lock-timeout`, `aborted`, `storage-unsafe` or `storage-failed`.
 */
export async function withLock<T>(
  dir: string,
  who: LockOwner,
  env: ResolvedInternals,
  signal: AbortSignal | undefined,
  fn: (lock: HeldLock) => Promise<T>,
): Promise<T> {
  prepareDir(dir, true, "write", env);
  const path = join(dir, lockFileName(who.hash));
  const owner = await acquire(path, who, env, signal);
  const heartbeat = startHeartbeat(path, owner, env.staleLockMs);
  try {
    return await fn({ assertHeld: () => assertHeld(path, owner, who, env) });
  } finally {
    clearInterval(heartbeat);
    releaseLock(path, owner, env);
  }
}

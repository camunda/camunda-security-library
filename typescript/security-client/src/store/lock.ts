/**
 * The lock of one key. A lock is a file `<hash>.lock` next to the token file, that a process
 * creates with the flag `wx` (create, and fail if it exists). That works the same on macOS, Linux
 * and Windows. Two keys have two lock files, so they never wait for each other.
 *
 * Stale lock rule: a lock file is stale when its modification time is older than `staleLockMs`
 * (20 s). A waiting call removes a stale lock and tries again. The rule is safe only when no
 * holder keeps a lock longer than `staleLockMs`. A holder sends one request to the IdP at most,
 * and that request has a time limit of 10 s. So a live holder is never older than the limit.
 *
 * Known risk: two waiting calls can both find the same stale lock. The first removes it and takes
 * a new lock. The second then removes the new lock, if it removes it between the first's `stat`
 * check and the first's creation. The window is two system calls wide. Each call checks the
 * lock file again just before the removal to make the window small.
 *
 * Each lock holds a random owner ID. A holder that releases the lock removes the file only if it
 * still holds its own ID, so a holder whose lock a waiter took as stale does not remove the lock
 * of the new holder.
 */
import { randomUUID } from "node:crypto";
import {
  closeSync,
  constants,
  lstatSync,
  openSync,
  readFileSync,
  unlinkSync,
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
    removeIfOwner(path, undefined);
    throw failed(path, "write", cause);
  }
  closeSync(fd);
  return owner;
}

/** Remove the lock file. With an `owner`, only when the file holds this ID. */
function removeIfOwner(path: string, owner: string | undefined): void {
  try {
    if (owner !== undefined && readFileSync(path, "utf8") !== owner) {
      return;
    }
    unlinkSync(path);
  } catch {
    // The lock is gone already, or a new holder took it. Nothing is left to remove.
  }
}

/** Remove the lock file if it is stale. A symbolic link in place of the file is an error. */
function removeIfStale(path: string, staleLockMs: number): void {
  try {
    const stat = lstatSync(path);
    if (stat.isSymbolicLink()) {
      throw unsafe(path, "symlink");
    }
    if (Date.now() - stat.mtimeMs <= staleLockMs) {
      return;
    }
    const again = lstatSync(path);
    if (again.ino === stat.ino && again.mtimeMs === stat.mtimeMs) {
      unlinkSync(path);
    }
  } catch (cause) {
    if (cause instanceof AuthError) {
      throw cause;
    }
    // The lock was removed in the meantime. The next try creates it.
  }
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
    removeIfStale(path, env.staleLockMs);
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
   * A holder that is slower than `staleLockMs` can lose the lock to a waiter. Then the function
   * throws `lock-timeout`, and the caller must not change the file. A small gap stays between
   * the check and the change.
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
      "This process lost the lock of the login, because it held the lock too long. The file stays as it is.",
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
  try {
    return await fn({ assertHeld: () => assertHeld(path, owner, who, env) });
  } finally {
    removeIfOwner(path, owner);
  }
}

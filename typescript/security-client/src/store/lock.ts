/**
 * The lock of one key. A lock is a file `<hash>.lock` next to the token file, that a process
 * creates with the flag `wx` (create, and fail if it exists). That works the same on macOS, Linux
 * and Windows. Two keys have two lock files, so they never wait for each other.
 *
 * Threat model: the lock is for correctness and not for security. It stops the own processes of
 * a user from using one rotating refresh token twice. Other local users are kept out by the path
 * checks in `safe-fs.ts`. The same user and root are out of scope. A network file system gets best
 * effort only.
 *
 * Accepted risk: a holder that stops for longer than `staleLockMs` (SIGSTOP, a debugger, a laptop
 * that sleeps) can lose its lock. At worst one refresh token is used twice, and the user logs in
 * again. The file never becomes corrupt, never holds foreign data, and nothing leaks.
 *
 * Cancel rule: the host signal does not cancel a refresh request after the send. The caller waits,
 * and the lock stays held for the whole request and the write. A cancel by the host takes effect
 * after at most the time limit of the request (see `refreshTokens`).
 *
 * Each lock holds a random owner ID.
 *
 * Heartbeat: the holder sets the modification time of its lock file to the current time every
 * `staleLockMs / 3`, until it releases the lock. A lock file is stale when its modification time
 * is older than `staleLockMs` (20 s). So the lock of a live holder is never stale, however long
 * the holder works, and the lock of a crashed holder is stale after `staleLockMs`.
 *
 * Removal rule: only the holder of the break file `<hash>.lock.break` removes a lock file. A
 * process takes the break file with the flag `wx`, like a lock, for a short time. This is the
 * proof that the removal is safe. A lock file can change in two ways only: a process creates it
 * when it does not exist, and a break holder removes it. So while a process holds the break file,
 * the lock file that it checked stays the same file until the process removes it, and a check
 * followed by a removal cannot hit a new lock. Two waiters cannot both remove a stale lock and
 * then remove the new lock of the first. A holder that releases its lock takes the break file too,
 * and removes the lock only if it still holds the owner ID of this holder.
 *
 * A break file is held for a few system calls. A break file that is older than `staleLockMs` is
 * from a process that stopped, and the next process removes it after it checks it again. The
 * check and the removal are two steps. Two processes can still both remove such a file, and then
 * both hold a break file. That needs a stop of a break holder and a second coincidence at the same
 * time. The effect is the same as a holder that stops for longer than `staleLockMs`: the owner of
 * a lock that was removed finds out with `assertHeld` and stops with `lock-timeout` before it
 * changes a file. A small gap stays between that check and the change.
 */
import { randomUUID } from "node:crypto";
import {
  closeSync,
  constants,
  lstatSync,
  openSync,
  readFileSync,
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
import { failed, prepareDir, retryBusy, unsafe } from "./safe-fs.ts";

export interface LockOwner {
  /** The SHA-256 of the key. It names the lock file. */
  hash: string;
  /** The key, for the error `lock-timeout`. Missing when the key of the files is unknown. */
  key?: string;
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

/**
 * On Windows, EPERM and EACCES can also mean that the user cannot write to the directory. Then the
 * file never exists, and a wait for it would end after the lock timeout with a wrong error. So
 * the check below looks at the file. Only a file that does not exist (ENOENT) proves the cause.
 * Any other result, also an error of the check, keeps the wait: a file that another process is
 * about to delete gives EPERM on the check.
 */
function isMissing(path: string): boolean {
  try {
    lstatSync(path);
    return false;
  } catch (cause) {
    return codeOf(cause) === "ENOENT";
  }
}

type OpenFile = typeof openSync;

/**
 * Create the lock file exclusively. On Windows, a lock file that the holder deletes while another
 * process has it open stays "delete pending", and the create fails with EPERM. The last handle can
 * close before the check, so the file is then missing, but only just. Thus a denied create of a
 * missing file is tried once more. A second denial of a missing file is a real error.
 *
 * @returns the file descriptor, or `undefined` when the lock exists.
 */
function openExclusive(
  path: string,
  platform: string,
  open: OpenFile,
): number | undefined {
  for (let attempt = 0; ; attempt++) {
    try {
      return open(
        path,
        constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL,
        0o600,
      );
    } catch (cause) {
      const denied = codeOf(cause) === "EPERM" || codeOf(cause) === "EACCES";
      if (!isTaken(cause, platform)) {
        throw failed(path, "write", cause);
      }
      if (!(denied && isMissing(path))) {
        return undefined;
      }
      if (attempt > 0) {
        throw failed(path, "write", cause);
      }
    }
  }
}

/**
 * @param open the function that creates the file. Only tests change it.
 * @returns the owner ID of the new lock, or `undefined` when the lock exists.
 */
export function tryCreate(
  path: string,
  platform: string,
  open: OpenFile = openSync,
): string | undefined {
  const owner = randomUUID();
  const fd = openExclusive(path, platform, open);
  if (fd === undefined) {
    return undefined;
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

const isOld = (stat: Stats, staleLockMs: number): boolean =>
  Date.now() - stat.mtimeMs > staleLockMs;

const breakPathOf = (lockPath: string): string => `${lockPath}.break`;

function readOwner(path: string): string | undefined {
  try {
    return readFileSync(path, "utf8");
  } catch {
    return undefined;
  }
}

/** Remove a break file that a stopped process left. The next try takes the break file. */
function removeStaleBreak(breakPath: string, staleLockMs: number): void {
  try {
    const seen = lstatSync(breakPath);
    if (!isOld(seen, staleLockMs)) {
      return;
    }
    const again = lstatSync(breakPath);
    if (again.ino === seen.ino && again.mtimeMs === seen.mtimeMs) {
      unlinkSync(breakPath);
    }
  } catch {
    // The file is gone, or on Windows another process has it open. The next try checks again.
  }
}

/** @returns the owner ID of the break file, or `undefined` when another process holds it. */
function tryTakeBreak(
  path: string,
  env: ResolvedInternals,
): string | undefined {
  const breakPath = breakPathOf(path);
  const owner = tryCreate(breakPath, env.platform);
  if (owner === undefined) {
    removeStaleBreak(breakPath, env.staleLockMs);
  }
  return owner;
}

function dropBreak(path: string, owner: string): void {
  const breakPath = breakPathOf(path);
  if (readOwner(breakPath) === owner) {
    unlinkQuietly(breakPath);
  }
}

/** Remove the lock file. A file that is already gone is not an error. */
function removeLockFile(path: string, env: ResolvedInternals): Promise<void> {
  return retryBusy(
    env,
    () => {
      try {
        unlinkSync(path);
      } catch (cause) {
        if (codeOf(cause) !== "ENOENT") {
          throw cause;
        }
      }
    },
    undefined,
  );
}

/**
 * Remove the lock file if it is stale. A symbolic link in place of the file is an error. The
 * function takes the break file first and checks the lock file again, so it removes a lock that
 * is stale at that time and never a new lock. See the header.
 */
export async function removeIfStale(
  path: string,
  env: ResolvedInternals,
): Promise<void> {
  try {
    const seen = lstatSync(path);
    if (seen.isSymbolicLink()) {
      throw unsafe(path, "symlink");
    }
    if (!isOld(seen, env.staleLockMs)) {
      return;
    }
    env.onLockStep?.("stale-seen", path);
    const breaker = tryTakeBreak(path, env);
    if (breaker === undefined) {
      return;
    }
    try {
      env.onLockStep?.("break-held", path);
      const now = lstatSync(path);
      if (now.isSymbolicLink()) {
        throw unsafe(path, "symlink");
      }
      if (isOld(now, env.staleLockMs)) {
        await removeLockFile(path, env);
      }
    } finally {
      dropBreak(path, breaker);
    }
  } catch (cause) {
    if (cause instanceof AuthError) {
      throw cause;
    }
    // The lock was removed in the meantime, or on Windows another process has it open. The next
    // try creates it, or tries to remove it again.
  }
}

const RELEASE_TRIES = 20;

/** Take the break file for a release. It is held for a short time only, so a few tries are enough. */
async function takeBreakForRelease(
  path: string,
  env: ResolvedInternals,
): Promise<string | undefined> {
  for (let attempt = 0; attempt < RELEASE_TRIES; attempt++) {
    const owner = tryTakeBreak(path, env);
    if (owner !== undefined) {
      return owner;
    }
    await sleep(env.lockPollMs, undefined);
  }
  return undefined;
}

/** Remove the lock file if it still holds this owner ID. See the header. */
async function releaseLock(
  path: string,
  owner: string,
  env: ResolvedInternals,
): Promise<void> {
  try {
    if (readOwner(path) !== owner) {
      return;
    }
    env.onLockStep?.("release-seen", path);
    const breaker = await takeBreakForRelease(path, env);
    if (breaker === undefined) {
      return;
    }
    try {
      if (readOwner(path) === owner) {
        await removeLockFile(path, env);
      }
    } finally {
      dropBreak(path, breaker);
    }
  } catch {
    // The lock is gone already, a new holder took it, or on Windows another process has it open.
    // A lock file that stays becomes stale and a waiter removes it.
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

const keyOf = (who: LockOwner): { key?: string } =>
  who.key === undefined ? {} : { key: who.key };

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
    await removeIfStale(path, env);
    if (Date.now() - start >= env.lockTimeoutMs) {
      throw new AuthError(
        "lock-timeout",
        "Another process holds the lock of this login, and it did not release the lock in time.",
        { ...keyOf(who), timeoutMs: env.lockTimeoutMs },
      );
    }
    await sleep(env.lockPollMs, signal);
  }
}

/** The lock, as `fn` of {@link withLock} sees it. */
export interface HeldLock {
  /**
   * The canonical token directory. `withLock` resolves it once. Each read, write and removal
   * inside the lock uses this path, so a link that is swapped later cannot move the operation away
   * from the lock file.
   */
  dir: string;
  /**
   * Make sure that this process still holds the lock. Call it just before a write or a removal.
   * A holder can lose the lock when its process stops for longer than `staleLockMs`, or when a
   * removal by another process moves the lock file at the wrong time. Then the function throws
   * `lock-timeout`, and the caller must not change the file. A small gap stays between the check
   * and the change. The writes and removals of the store call it right before the rename or the
   * unlink.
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
      { ...keyOf(who), timeoutMs: env.staleLockMs },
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
  const canonical = prepareDir(dir, true, "write", env);
  const path = join(canonical, lockFileName(who.hash));
  const owner = await acquire(path, who, env, signal);
  const heartbeat = startHeartbeat(path, owner, env.staleLockMs);
  try {
    return await fn({
      dir: canonical,
      assertHeld: () => assertHeld(path, owner, who, env),
    });
  } finally {
    clearInterval(heartbeat);
    await releaseLock(path, owner, env);
  }
}

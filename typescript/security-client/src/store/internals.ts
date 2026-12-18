/**
 * Settings of the store that tests change. The public functions do not take them. A test, or the
 * code of another internal module, passes them as the last argument.
 */
/** The points of a lock removal where a test can step in. See `lock.ts`. */
export type LockStep =
  | "stale-before-move"
  | "stale-after-move"
  | "release-before-move"
  | "release-after-move";

export interface StoreInternals {
  /** The platform name of Node.js. The default is the platform of the process. */
  platform?: string;
  /** The user ID of the process. `undefined` switches the owner checks off. */
  uid?: number | undefined;
  /** How long a call waits for the lock of a key. */
  lockTimeoutMs?: number;
  /** The pause between two tries to take the lock. */
  lockPollMs?: number;
  /** A lock file that is older than this is stale. The holder refreshes it. See `lock.ts`. */
  staleLockMs?: number;
  /** The time limit of one request to the IdP, with the read of its answer. */
  requestTimeoutMs?: number;
  /** Called once when a call finds the lock taken, before it waits. */
  onLockContended?: () => void;
  /** Called at the points of {@link LockStep}, with the path of the lock file. */
  onLockStep?: (step: LockStep, path: string) => void;
}

export interface ResolvedInternals {
  platform: string;
  uid: number | undefined;
  lockTimeoutMs: number;
  lockPollMs: number;
  staleLockMs: number;
  requestTimeoutMs: number;
  onLockContended: (() => void) | undefined;
  onLockStep: ((step: LockStep, path: string) => void) | undefined;
}

/**
 * The time limit of one request to the IdP. A holder of a lock sends at most one request, so it
 * holds the lock a little longer than this limit. `staleLockMs` is longer by a safe margin.
 */
export const REQUEST_TIMEOUT_MS = 10_000;
export const STALE_LOCK_MS = 20_000;
/** A call that waits for a lock waits longer than the stale time, so it can take over a stale lock. */
export const LOCK_TIMEOUT_MS = 30_000;
export const LOCK_POLL_MS = 25;

export function resolveInternals(given?: StoreInternals): ResolvedInternals {
  return {
    platform: given?.platform ?? process.platform,
    uid:
      given && "uid" in given
        ? given.uid
        : typeof process.getuid === "function"
          ? process.getuid()
          : undefined,
    lockTimeoutMs: given?.lockTimeoutMs ?? LOCK_TIMEOUT_MS,
    lockPollMs: given?.lockPollMs ?? LOCK_POLL_MS,
    staleLockMs: given?.staleLockMs ?? STALE_LOCK_MS,
    requestTimeoutMs: given?.requestTimeoutMs ?? REQUEST_TIMEOUT_MS,
    onLockContended: given?.onLockContended,
    onLockStep: given?.onLockStep,
  };
}

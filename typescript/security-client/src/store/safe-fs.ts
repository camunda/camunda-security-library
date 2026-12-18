/**
 * File system access of the token store. It follows the disk cache of the Camunda TypeScript SDK
 * (`secureFileCache.ts`, `prepareCacheDir`): the directory and the files belong to the current user
 * and no other user can write to them, and a write goes to a temporary file and a rename.
 *
 * Threat model: other local users are in scope. They must not read, plant, replace or redirect a
 * token file. The same user and root are out of scope. The lock (see `lock.ts`) is for correctness
 * and not for security. A network file system gets best effort only.
 *
 * Path rule: `prepareDir` resolves the token directory once to its canonical path, and every
 * later operation of a locked call uses that path. So a link that is swapped later has no effect.
 * A link in the path of the directory is allowed, as in the SDK, when the canonical path passes
 * the checks. The token directory itself and a token file must not be links (the issue #929 asks
 * for that). On Windows the functions skip the owner and mode checks, because Node ignores mode
 * bits there.
 *
 * Lock rule: `writeFileAtomic` and `removeFile` call `assertHeld` of the lock right before the
 * rename or the unlink, and again for each retry on Windows. This narrows the gap between the
 * check and the change to a few system calls. It does not close the gap.
 */

import { randomUUID } from "node:crypto";
import {
  chmodSync,
  closeSync,
  constants,
  fchmodSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  type Stats,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, isAbsolute, join, normalize, posix, win32 } from "node:path";
import { AuthError } from "../errors.ts";
import { sleep, throwIfAborted } from "../internal/abort.ts";
import { MAX_BODY_BYTES } from "../internal/http.ts";
import { codeOf } from "../internal/plain.ts";
import type { ResolvedInternals } from "./internals.ts";
import type { HeldLock } from "./lock.ts";

type Operation = "read" | "write" | "remove";
type Unsafe = "symlink" | "owner" | "mode" | "writable-by-others";
type Platform = Pick<ResolvedInternals, "platform" | "uid">;

const GROUP_OTHER = 0o077;
const GROUP_OTHER_WRITE = 0o022;
const STICKY = 0o1000;
/**
 * The largest token file that the store writes and reads. A file holds at most three tokens (access,
 * refresh and ID), and each one came from an answer of at most {@link MAX_BODY_BYTES}. A refresh
 * can keep an old ID token and add a new access token, so the file can hold tokens of two
 * answers. The metadata is small. JSON escaping does not make a string longer than the answer that
 * held it. 4 times the answer limit leaves room for all of this. The writer refuses a larger file,
 * so a file that the store writes can always be read back.
 */
export const MAX_FILE_BYTES = 4 * MAX_BODY_BYTES;

export const unsafe = (
  path: string,
  reason: Unsafe,
  cause?: unknown,
  hint = "",
): AuthError<"storage-unsafe"> =>
  new AuthError(
    "storage-unsafe",
    `The token store refuses ${path}: ${REASONS[reason]}${hint}`,
    { path, reason },
    cause === undefined ? undefined : { cause },
  );

/** Added to the error for a parent directory. The host can avoid the problem. */
const ANCESTOR_HINT =
  " The host can choose another token directory (`tokenDir`) that no other user can change.";

const REASONS: Record<Unsafe, string> = {
  symlink: "it is a symbolic link.",
  owner: "it belongs to another user.",
  mode: "other users can read it, and the mode cannot be fixed.",
  "writable-by-others": "other users can write to it.",
};

export function failed(
  path: string,
  operation: Operation,
  cause: unknown,
): AuthError<"storage-failed"> {
  const systemCode = codeOf(cause);
  return new AuthError(
    "storage-failed",
    `The token store cannot ${operation} ${path}${systemCode ? ` (${systemCode})` : ""}.`,
    { path, operation, ...(systemCode ? { systemCode } : {}) },
    { cause },
  );
}

const isWindows = (p: Platform): boolean => p.platform === "win32";

function lstatIfExists(path: string, operation: Operation): Stats | undefined {
  try {
    return lstatSync(path);
  } catch (cause) {
    if (codeOf(cause) === "ENOENT") {
      return undefined;
    }
    throw failed(path, operation, cause);
  }
}

/** The owner must be the current user, and group and others must not write. */
function requireOwnedAndNotWritable(
  path: string,
  stat: Stats,
  platform: Platform,
): void {
  if (platform.uid !== undefined && stat.uid !== platform.uid) {
    throw unsafe(path, "owner");
  }
  if (stat.mode & GROUP_OTHER_WRITE) {
    throw unsafe(path, "writable-by-others");
  }
}

/**
 * Make sure that only the current user can reach a directory or a file. An entry that belongs to
 * another user, or that other users can write to, is refused. Read and execute bits of group and
 * others are removed, as the SDK does. The mode never gets wider.
 */
export function requirePrivate(
  path: string,
  stat: Stats,
  platform: Platform,
  chmod: (mode: number) => void,
): void {
  requireOwnedAndNotWritable(path, stat, platform);
  if (stat.mode & GROUP_OTHER) {
    try {
      chmod(stat.mode & 0o777 & ~GROUP_OTHER);
    } catch (cause) {
      throw unsafe(path, "mode", cause);
    }
  }
}

/**
 * Remove the trailing separators of a path, but not the root. On POSIX, a path with a trailing
 * slash makes the system follow a link in the last part, so the check for a link would miss it.
 * `normalize("/a/b//")` is `/a/b/`, so the slash must go before `lstat`. The root stays: `/`, or
 * `C:\` on Windows.
 */
export function stripTrailingSeparators(
  path: string,
  platform: string,
): string {
  const separators = platform === "win32" ? /[\\/]+$/ : /\/+$/;
  const root = (platform === "win32" ? win32 : posix).parse(path).root;
  const stripped = path.replace(separators, "");
  return stripped.length < root.length ? root : stripped;
}

/**
 * Check one ancestor of the canonical directory. Another user who can write to an ancestor could
 * rename the directory away and put their own in its place. An ancestor must belong to root or to
 * the current user. Other users must not write to it, unless it has the sticky bit (as `/tmp`).
 */
export function requireTrustedAncestor(
  path: string,
  stat: Pick<Stats, "uid" | "mode">,
  platform: Platform,
): void {
  if (
    platform.uid !== undefined &&
    stat.uid !== 0 &&
    stat.uid !== platform.uid
  ) {
    throw unsafe(path, "owner", undefined, ANCESTOR_HINT);
  }
  if (stat.mode & GROUP_OTHER_WRITE && !(stat.mode & STICKY)) {
    throw unsafe(path, "writable-by-others", undefined, ANCESTOR_HINT);
  }
}

/** Check the canonical directory and each ancestor of it, from the directory up to the root. */
function checkCanonical(
  canonical: string,
  platform: Platform,
  chmod: (mode: number) => void,
): void {
  let current = canonical;
  for (;;) {
    const stat = lstatIfExists(current, "read");
    if (!stat) {
      throw failed(current, "read", { code: "ENOENT" });
    }
    if (stat.isSymbolicLink()) {
      throw unsafe(current, "symlink");
    }
    if (current === canonical) {
      requirePrivate(current, stat, platform, chmod);
    } else {
      requireTrustedAncestor(current, stat, platform);
    }
    const parent = dirname(current);
    if (parent === current) {
      return;
    }
    current = parent;
  }
}

function createDir(dir: string, operation: Operation): void {
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
  } catch (cause) {
    throw failed(dir, operation, cause);
  }
}

/**
 * Whether the path is absolute and does not depend on the working directory. On Windows, a path
 * with a root but no drive or share (`\tokens`) uses the current drive, and `C:tokens` uses the
 * current directory of the drive C. Neither is accepted.
 */
function isAbsoluteFor(path: string, platform: string): boolean {
  if (platform !== "win32") {
    return isAbsolute(path);
  }
  return win32.isAbsolute(path) && win32.parse(path).root.length > 1;
}

/**
 * Check the token directory, and create it with the mode 0700 if `create` is set. The path must
 * be absolute. The directory itself must not be a link. A link in the path is followed, and the
 * canonical path is checked.
 * @returns the canonical path of the directory, which the caller uses for all later operations.
 *   `undefined` if the directory does not exist and `create` is not set.
 */
export function prepareDir(
  given: string,
  create: true,
  operation: Operation,
  platform: Platform,
): string;
export function prepareDir(
  given: string,
  create: boolean,
  operation: Operation,
  platform: Platform,
): string | undefined;
export function prepareDir(
  given: string,
  create: boolean,
  operation: Operation,
  platform: Platform,
): string | undefined {
  if (!isAbsoluteFor(given, platform.platform)) {
    // A relative path depends on the working directory, and the package does not read it. There
    // is no error code for a bad argument, so this is `storage-failed` with the code EINVAL.
    throw failed(given, operation, { code: "EINVAL" });
  }
  const dir = stripTrailingSeparators(normalize(given), platform.platform);
  if (create) {
    createDir(dir, operation);
  }
  const stat = lstatIfExists(dir, operation);
  if (!stat) {
    return undefined;
  }
  if (stat.isSymbolicLink()) {
    throw unsafe(dir, "symlink");
  }
  if (!stat.isDirectory()) {
    throw failed(dir, operation, { code: "ENOTDIR" });
  }
  let canonical: string;
  try {
    canonical = realpathSync(dir);
  } catch (cause) {
    throw failed(dir, operation, cause);
  }
  if (!isWindows(platform)) {
    checkCanonical(canonical, platform, (mode) => chmodSync(canonical, mode));
  }
  return canonical;
}

export type RawRead =
  | { kind: "missing" }
  /** The file cannot be used as data: it is not a regular file. */
  | { kind: "unreadable" }
  /** A regular file over {@link MAX_FILE_BYTES}. It can be a valid file of a newer version. */
  | { kind: "too-large" }
  | { kind: "text"; text: string };

const flag = (name: "O_NOFOLLOW" | "O_NONBLOCK"): number =>
  constants[name] ?? 0;

/** The open fails because the entry is not a regular file. It is no data. */
const NOT_A_FILE = new Set(["EISDIR", "ENXIO", "EINVAL"]);

function openForRead(file: string): number | RawRead {
  try {
    // O_NONBLOCK: a planted FIFO must not block the process. fstat then rejects it.
    return openSync(
      file,
      constants.O_RDONLY | flag("O_NOFOLLOW") | flag("O_NONBLOCK"),
    );
  } catch (cause) {
    const code = codeOf(cause);
    if (code === "ENOENT") {
      return { kind: "missing" };
    }
    if (code === "ELOOP" || code === "EMLINK") {
      throw unsafe(file, "symlink");
    }
    if (code !== undefined && NOT_A_FILE.has(code)) {
      return { kind: "unreadable" };
    }
    // No access (EACCES, EPERM) or another I/O error: the file may exist and be a newer version.
    // Its version is unknown, so fail, and keep the file, as for a file that is too large.
    throw failed(file, "read", cause);
  }
}

function readFd(file: string, fd: number, platform: Platform): RawRead {
  const stat = fstatSync(fd);
  if (!stat.isFile()) {
    return { kind: "unreadable" };
  }
  if (!isWindows(platform)) {
    requirePrivate(file, stat, platform, (mode) => fchmodSync(fd, mode));
  }
  if (stat.size > MAX_FILE_BYTES) {
    return { kind: "too-large" };
  }
  return { kind: "text", text: readFileSync(fd, "utf8") };
}

/**
 * Read a token file. A symbolic link, an owner or a mode that is not safe gives `storage-unsafe`.
 * A file that is not a regular file gives `unreadable`. A file that cannot be opened or read (for
 * example no access) gives `storage-failed`, because its version is unknown. A regular file over
 * the size limit gives `too-large`. The file is never changed, except that group and
 * other bits are removed from its mode.
 */
export function readFileSafe(file: string, platform: Platform): RawRead {
  const stat = lstatIfExists(file, "read");
  if (!stat) {
    return { kind: "missing" };
  }
  if (stat.isSymbolicLink()) {
    throw unsafe(file, "symlink");
  }
  // Check the owner and the write bits before the open. A file of another user with the mode 0600
  // fails the open with EACCES, and that must not look like a file with no data.
  if (!isWindows(platform) && stat.isFile()) {
    requireOwnedAndNotWritable(file, stat, platform);
  }
  const opened = openForRead(file);
  if (typeof opened !== "number") {
    return opened;
  }
  try {
    return readFd(file, opened, platform);
  } catch (cause) {
    if (cause instanceof AuthError) {
      throw cause;
    }
    throw failed(file, "read", cause);
  } finally {
    closeSync(opened);
  }
}

/**
 * Read the text of a regular file with no mode and owner checks, and without a link. It is for
 * the one case where the caller must know the `version` of a file that is not safe to read. A link,
 * a file that is not regular, a file that is too large and any failure give `undefined`. The file
 * is never changed.
 */
export function readFileUnchecked(file: string): string | undefined {
  let fd: number;
  try {
    if (lstatSync(file).isSymbolicLink()) {
      return undefined;
    }
    fd = openSync(
      file,
      constants.O_RDONLY | flag("O_NOFOLLOW") | flag("O_NONBLOCK"),
    );
  } catch {
    return undefined;
  }
  try {
    const stat = fstatSync(fd);
    return stat.isFile() && stat.size <= MAX_FILE_BYTES
      ? readFileSync(fd, "utf8")
      : undefined;
  } catch {
    return undefined;
  } finally {
    closeSync(fd);
  }
}

const BUSY_CODES = new Set(["EPERM", "EBUSY", "EACCES"]);
const BUSY_TRIES = 10;

/**
 * Run a file operation. On Windows, a rename or a removal fails for a short time while another
 * process has the file open. The function tries again a few times, with a short pause. A cancel
 * by `signal` stops the pause with `aborted`. A write passes no signal: a cancel must not stop it.
 */
export async function retryBusy(
  platform: Platform,
  operation: () => void,
  signal?: AbortSignal,
): Promise<void> {
  for (let attempt = 1; ; attempt++) {
    try {
      operation();
      return;
    } catch (cause) {
      const code = codeOf(cause);
      const busy =
        isWindows(platform) && code !== undefined && BUSY_CODES.has(code);
      if (!busy || attempt >= BUSY_TRIES) {
        throw cause;
      }
      await sleep(10 * attempt, signal);
    }
  }
}

/**
 * Remove the temporary files of the writes of a key that did not finish, for example after a
 * crash. A temporary file can hold tokens. The caller holds the lock of the key, so no write of
 * this key is running. The function checks the lock right before each unlink, because a holder
 * that stopped can have lost the lock, and the temporary file can then belong to the new holder.
 * A lost lock stops the function with `lock-timeout`. The function drops any other failure: a
 * file that stays is retried later.
 */
export async function removeTempFiles(
  lock: HeldLock,
  hash: string,
  platform: Platform,
  signal?: AbortSignal,
): Promise<void> {
  lock.assertHeld();
  const prefix = `.${hash}.json.`;
  let names: string[];
  try {
    names = readdirSync(lock.dir);
  } catch {
    return;
  }
  for (const name of names) {
    if (name.startsWith(prefix) && name.endsWith(".tmp")) {
      await removeTempFile(lock, join(lock.dir, name), platform, signal);
    }
  }
}

async function removeTempFile(
  lock: HeldLock,
  path: string,
  platform: Platform,
  signal: AbortSignal | undefined,
): Promise<void> {
  try {
    await retryBusy(
      platform,
      () => {
        lock.assertHeld();
        unlinkSync(path);
      },
      signal,
    );
  } catch (cause) {
    if (cause instanceof AuthError) {
      throw cause;
    }
    // The file is gone, or another process has it open. A later call retries.
  }
}

/**
 * Write a file with the mode 0600 in the directory of the lock: a temporary file, then a rename.
 * The function checks the lock right before the rename, and again for each retry.
 */
export async function writeFileAtomic(
  lock: HeldLock,
  name: string,
  data: string,
  platform: Platform,
): Promise<void> {
  const target = join(lock.dir, name);
  if (Buffer.byteLength(data) > MAX_FILE_BYTES) {
    // The reader refuses a larger file, so the writer must not write it. The old file stays.
    throw failed(target, "write", { code: "EFBIG" });
  }
  const temp = join(lock.dir, `.${name}.${randomUUID()}.tmp`);
  try {
    const fd = openSync(
      temp,
      constants.O_WRONLY |
        constants.O_CREAT |
        constants.O_EXCL |
        flag("O_NOFOLLOW"),
      0o600,
    );
    try {
      writeFileSync(fd, data);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    await retryBusy(platform, () => {
      lock.assertHeld();
      renameSync(temp, target);
    });
  } catch (cause) {
    removeQuietly(temp);
    if (cause instanceof AuthError) {
      throw cause;
    }
    throw failed(target, "write", cause);
  }
}

function removeQuietly(path: string): void {
  try {
    unlinkSync(path);
  } catch {
    // The file may not exist. The caller reports the first error.
  }
}

/**
 * Remove a file in the directory of the lock. A file that does not exist is not an error. The
 * function checks the lock and the signal right before the unlink, and again for each retry. A
 * cancel gives `aborted` and the file stays.
 */
export async function removeFile(
  lock: HeldLock,
  name: string,
  platform: Platform,
  signal?: AbortSignal,
): Promise<void> {
  const file = join(lock.dir, name);
  try {
    await retryBusy(
      platform,
      () => {
        lock.assertHeld();
        // The host can cancel while the call waits. A cancelled call must keep the file.
        throwIfAborted(signal);
        try {
          unlinkSync(file);
        } catch (cause) {
          if (codeOf(cause) !== "ENOENT") {
            throw cause;
          }
        }
      },
      signal,
    );
  } catch (cause) {
    if (cause instanceof AuthError) {
      throw cause;
    }
    throw failed(file, "remove", cause);
  }
}

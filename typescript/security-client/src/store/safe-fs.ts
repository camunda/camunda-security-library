/**
 * File system access of the token store. It follows the disk cache of the Camunda TypeScript SDK
 * (`secureFileCache.ts`): the directory and the files belong to the current user and no other
 * user can write to them, and a write goes to a temporary file and a rename.
 *
 * Differences from the SDK: a symbolic link as the token directory is refused, not followed, as
 * the issue asks. On Windows the functions skip the owner and mode checks, because Node ignores
 * mode bits there. They keep the check for symbolic links.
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
import { dirname, isAbsolute, join, normalize } from "node:path";
import { AuthError } from "../errors.ts";
import { sleep } from "../internal/abort.ts";
import { codeOf } from "../internal/plain.ts";
import type { ResolvedInternals } from "./internals.ts";

type Operation = "read" | "write" | "remove";
type Unsafe = "symlink" | "owner" | "mode" | "writable-by-others";
type Platform = Pick<ResolvedInternals, "platform" | "uid">;

const GROUP_OTHER = 0o077;
const GROUP_OTHER_WRITE = 0o022;
const STICKY = 0o1000;
/** A token file is a few KiB. A larger file is not a token file. */
const MAX_FILE_BYTES = 1024 * 1024;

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
  if (platform.uid !== undefined && stat.uid !== platform.uid) {
    throw unsafe(path, "owner");
  }
  if (stat.mode & GROUP_OTHER_WRITE) {
    throw unsafe(path, "writable-by-others");
  }
  if (stat.mode & GROUP_OTHER) {
    try {
      chmod(stat.mode & 0o777 & ~GROUP_OTHER);
    } catch (cause) {
      throw unsafe(path, "mode", cause);
    }
  }
}

/**
 * Check every ancestor of a path, from the path up to the root. Another user who can write to an
 * ancestor could replace the entry below it. An ancestor must belong to root or to the current
 * user. Other users must not write to it, unless it has the sticky bit (as `/tmp`).
 * For a symbolic link, only the owner counts, because the mode of a link means nothing. The
 * directory that holds the link is checked too, because a user who can write to it can replace
 * the link.
 */
function walkAncestors(start: string, platform: Platform): void {
  let current = start;
  for (;;) {
    const stat = lstatIfExists(current, "read");
    if (!stat) {
      throw failed(current, "read", { code: "ENOENT" });
    }
    requireTrustedAncestor(current, stat, platform);
    const parent = dirname(current);
    if (parent === current) {
      return;
    }
    current = parent;
  }
}

export function requireTrustedAncestor(
  path: string,
  stat: Pick<Stats, "uid" | "mode" | "isSymbolicLink">,
  platform: Platform,
): void {
  if (
    platform.uid !== undefined &&
    stat.uid !== 0 &&
    stat.uid !== platform.uid
  ) {
    throw unsafe(path, "owner", undefined, ANCESTOR_HINT);
  }
  // The mode of a link means nothing. A user who owns a link can repoint it, so the owner counts.
  if (
    !stat.isSymbolicLink() &&
    stat.mode & GROUP_OTHER_WRITE &&
    !(stat.mode & STICKY)
  ) {
    throw unsafe(path, "writable-by-others", undefined, ANCESTOR_HINT);
  }
}

/**
 * Check the ancestors of the directory twice: on the real path of the parent, which is what the
 * system opens, and on the path as the host wrote it. The second check finds a link that lies in
 * a directory that other users can write to. The code does not use the real path for the later
 * file operations, because that needs a change at each call site, and the second check is enough.
 */
function checkAncestors(dir: string, platform: Platform): void {
  const parent = dirname(dir);
  let real: string;
  try {
    real = realpathSync(parent);
  } catch (cause) {
    throw failed(dir, "read", cause);
  }
  walkAncestors(real, platform);
  if (real !== parent) {
    walkAncestors(parent, platform);
  }
}

/**
 * Check the token directory, and create it with the mode 0700 if `create` is set. The path must
 * be absolute.
 * @returns false if the directory does not exist and `create` is not set.
 */
export function prepareDir(
  given: string,
  create: boolean,
  operation: Operation,
  platform: Platform,
): boolean {
  if (!isAbsolute(given)) {
    // A relative path depends on the working directory, and the package does not read it. There
    // is no error code for a bad argument, so this is `storage-failed` with the code EINVAL.
    throw failed(given, operation, { code: "EINVAL" });
  }
  // The same lexical form as `join` gives for the file paths, so the check and the file
  // operations see the same path. A link followed by `..` is not a case that this handles.
  const dir = normalize(given);
  let stat = lstatIfExists(dir, operation);
  if (!stat) {
    if (!create) {
      return false;
    }
    try {
      mkdirSync(dir, { recursive: true, mode: 0o700 });
    } catch (cause) {
      throw failed(dir, operation, cause);
    }
    stat = lstatIfExists(dir, operation);
  }
  if (!stat) {
    throw failed(dir, operation, { code: "ENOENT" });
  }
  if (stat.isSymbolicLink()) {
    throw unsafe(dir, "symlink");
  }
  if (!stat.isDirectory()) {
    throw failed(dir, operation, { code: "ENOTDIR" });
  }
  if (!isWindows(platform)) {
    checkAncestors(dir, platform);
    requirePrivate(dir, stat, platform, (mode) => chmodSync(dir, mode));
  }
  return true;
}

export type RawRead =
  | { kind: "missing" }
  /** The file cannot be used as data: not a regular file, no access or too large. */
  | { kind: "unreadable" }
  | { kind: "text"; text: string };

const flag = (name: "O_NOFOLLOW" | "O_NONBLOCK"): number =>
  constants[name] ?? 0;

const NOT_READABLE = new Set(["EACCES", "EPERM", "EISDIR", "ENXIO", "EINVAL"]);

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
    if (code !== undefined && NOT_READABLE.has(code)) {
      return { kind: "unreadable" };
    }
    throw failed(file, "read", cause);
  }
}

function readFd(file: string, fd: number, platform: Platform): RawRead {
  const stat = fstatSync(fd);
  if (!stat.isFile() || stat.size > MAX_FILE_BYTES) {
    return { kind: "unreadable" };
  }
  if (!isWindows(platform)) {
    requirePrivate(file, stat, platform, (mode) => fchmodSync(fd, mode));
  }
  return { kind: "text", text: readFileSync(fd, "utf8") };
}

/**
 * Read a token file. A symbolic link, an owner or a mode that is not safe gives `storage-unsafe`.
 * A file that is no data gives `unreadable`. The file is never changed, except that group and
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
 * process has the file open. The function tries again a few times, with a short pause.
 */
export async function retryBusy(
  platform: Platform,
  operation: () => void,
  signal: AbortSignal | undefined,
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
 * this key is running. The function drops each failure: a file that stays is retried later.
 */
export function removeTempFiles(dir: string, hash: string): void {
  const prefix = `.${hash}.json.`;
  let names: string[];
  try {
    names = readdirSync(dir);
  } catch {
    return;
  }
  for (const name of names) {
    if (name.startsWith(prefix) && name.endsWith(".tmp")) {
      removeQuietly(join(dir, name));
    }
  }
}

/** Write a file with the mode 0600: a temporary file in the same directory, then a rename. */
export async function writeFileAtomic(
  dir: string,
  name: string,
  data: string,
  platform: Platform,
  signal?: AbortSignal,
): Promise<void> {
  const target = join(dir, name);
  const temp = join(dir, `.${name}.${randomUUID()}.tmp`);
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
    await retryBusy(platform, () => renameSync(temp, target), signal);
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

/** Remove a file. A file that does not exist is not an error. */
export async function removeFile(
  file: string,
  platform: Platform,
  signal?: AbortSignal,
): Promise<void> {
  try {
    await retryBusy(
      platform,
      () => {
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

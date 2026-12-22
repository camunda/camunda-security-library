/**
 * The token store: one file for each key, with its own lock. Internal. The login (#927) uses
 * `saveLogin` and `readLogin`. See ADR-0060, decision D3.
 */
import { readdirSync } from "node:fs";
import { join } from "node:path";
import type { AuthContext } from "../context.ts";
import { AuthError, isAuthError } from "../errors.ts";
import { resolveInternals, type StoreInternals } from "./internals.ts";
import {
  FILE_NAME_PATTERN,
  fileHashOf,
  TEMP_FILE_PATTERN,
  tokenFileName,
} from "./key.ts";
import { type HeldLock, type LockOwner, withLock } from "./lock.ts";
import {
  failed,
  prepareDir,
  readFileSafe,
  readFileUnchecked,
  removeFile,
  removeTempFiles,
  writeFileAtomic,
} from "./safe-fs.ts";
import {
  FILE_VERSION,
  type ParsedTokenFile,
  parseTokenFile,
  type TokenFile,
} from "./schema.ts";

export type { StoreInternals } from "./internals.ts";
export { defaultKey, fileHashOf } from "./key.ts";
export type { HeldLock, LockOwner } from "./lock.ts";
export type { TokenFile } from "./schema.ts";

type StoreContext = Pick<AuthContext, "tokenDir" | "signal">;

export type ReadResult =
  | { kind: "missing" }
  /**
   * The file is corrupt or no data, and it names no other key. It means "logged out". The store
   * never removes it.
   */
  | { kind: "unreadable" }
  /**
   * The file holds the login of another key, or it is corrupt and names another key. Only a
   * planted, renamed or half-written file gives this. It means "no stored login" for the key. The store never changes it.
   */
  | { kind: "foreign" }
  /** The file has a newer `version`. The store never changes it. */
  | { kind: "newer"; found: number }
  | { kind: "ok"; file: TokenFile };

export const ownerOf = (key: string): LockOwner => ({
  hash: fileHashOf(key),
  key,
});

/** The error for a file with a newer version. */
export const unsupportedVersion = (
  found: number,
): AuthError<"unsupported-version"> =>
  new AuthError(
    "unsupported-version",
    `The token file has the version ${found}. This client knows the version ${FILE_VERSION}. Update the client.`,
    { source: "token-file", found, supported: FILE_VERSION },
  );

/** The key inside a file must be the requested key, or, with none, must give the hash. */
const holdsKey = (stored: string, hash: string, key: string | undefined) =>
  key === undefined ? fileHashOf(stored) === hash : stored === key;

/**
 * Read the token file of a hash. It needs no lock, because a write replaces the file with one
 * rename. A directory that does not exist gives `missing`. A caller that holds the lock passes it,
 * and the read then uses the directory of the lock.
 *
 * The file holds its key. If the key inside differs from `key` (or, with no `key`, if the key
 * inside does not give `hash`), the result is `foreign`.
 *
 * @throws AuthError `storage-unsafe` or `storage-failed`. A file over the size limit gives
 * `storage-failed` with the system code `EFBIG`, and the file stays. A file that cannot be opened
 * or read (for example `EACCES`) gives `storage-failed` with its system code, and the file stays.
 */
export function readLogin(
  ctx: StoreContext,
  hash: string,
  internals?: StoreInternals,
  lock?: HeldLock,
  key?: string,
): ReadResult {
  const env = resolveInternals(internals);
  // Inside a lock, the directory is the one that the lock resolved. Else resolve it here.
  const dir = lock?.dir ?? prepareDir(ctx.tokenDir, false, "read", env);
  if (dir === undefined) {
    return { kind: "missing" };
  }
  const file = join(dir, tokenFileName(hash));
  const raw = readFileSafe(file, env);
  if (raw.kind === "too-large") {
    // The version is unknown, and the file can be a newer one. Treat it like an unknown version:
    // fail, and keep the file. Each caller keeps the file when the read fails.
    throw failed(file, "read", { code: "EFBIG" });
  }
  if (raw.kind !== "text") {
    return raw;
  }
  const parsed = parseTokenFile(raw.text);
  // The key inside must match. Else another file was renamed or planted under this name. This
  // holds also for a corrupt file or a newer file that names the key of another login.
  if (isOfAnotherKey(parsed, hash, key)) {
    return { kind: "foreign" };
  }
  if (parsed.kind === "newer") {
    return { kind: "newer", found: parsed.found };
  }
  return parsed.kind === "invalid" ? { kind: "unreadable" } : parsed;
}

/** The file names a key, and the key is not the one of this hash (or of the requested key). */
function isOfAnotherKey(
  parsed: ParsedTokenFile,
  hash: string,
  key: string | undefined,
): boolean {
  const named = parsed.kind === "ok" ? parsed.file.key : parsed.key;
  return named !== undefined && !holdsKey(named, hash, key);
}

/**
 * Like {@link readLogin}, but a file that is not safe to read gives `unsafe` and not an error. A
 * directory that is not safe still gives `storage-unsafe`. `logout` uses this, so that the user
 * can remove such a file. The function reads the `version` of the file without a link and
 * without the mode and owner checks. A file with a newer version gives `newer`, so the caller
 * never removes it. A link, or a file with another content, gives `unsafe`. A file that cannot
 * be read keeps its `storage-unsafe` error, because its version is unknown.
 */
export function readLoginOrUnsafe(
  ctx: StoreContext,
  hash: string,
  internals?: StoreInternals,
  lock?: HeldLock,
  key?: string,
): ReadResult | { kind: "unsafe" } {
  try {
    return readLogin(ctx, hash, internals, lock, key);
  } catch (error) {
    if (
      !(
        isAuthError(error) &&
        error.code === "storage-unsafe" &&
        error.details.path.endsWith(tokenFileName(hash))
      )
    ) {
      throw error;
    }
    if (error.details.reason === "symlink") {
      // The caller unlinks the link itself. The target is never read.
      return { kind: "unsafe" };
    }
    const text = readFileUnchecked(error.details.path);
    if (text === undefined) {
      // The file cannot be read, so its version is unknown. It could be newer. Keep it.
      throw error;
    }
    const parsed = parseTokenFile(text);
    // A file of another key is not this key's file, whatever its mode or content. Keep it.
    if (isOfAnotherKey(parsed, hash, key)) {
      return { kind: "foreign" };
    }
    return parsed.kind === "newer"
      ? { kind: "newer", found: parsed.found }
      : { kind: "unsafe" };
  }
}

/** Write the file of a key, in the directory of the lock. */
export async function writeLogin(
  lock: HeldLock,
  file: TokenFile,
  internals?: StoreInternals,
): Promise<void> {
  const env = resolveInternals(internals);
  const hash = fileHashOf(file.key);
  await removeTempFiles(lock, hash, env);
  // No signal: a cancel by the host must not stop a write that holds a rotated refresh token.
  await writeFileAtomic(
    lock,
    tokenFileName(hash),
    `${JSON.stringify(file)}\n`,
    env,
  );
}

/**
 * Remove the file of a hash, in the directory of the lock. A cancel by the host (`signal`) during
 * the cleanup of the temporary files or the retry gives `aborted`, and the token file stays. The
 * signal is checked right before the final unlink.
 */
export async function removeLogin(
  lock: HeldLock,
  hash: string,
  internals?: StoreInternals,
  signal?: AbortSignal,
): Promise<void> {
  const env = resolveInternals(internals);
  await removeTempFiles(lock, hash, env, signal);
  await removeFile(lock, tokenFileName(hash), env, signal);
}

/** Run `fn` while this process holds the lock of the key. */
export function withLoginLock<T>(
  ctx: StoreContext,
  who: LockOwner,
  fn: (lock: HeldLock) => Promise<T>,
  internals?: StoreInternals,
): Promise<T> {
  return withLock(
    ctx.tokenDir,
    who,
    resolveInternals(internals),
    ctx.signal,
    fn,
  );
}

/**
 * Write the login of a key and replace all stored data of the key. It holds the lock of the key.
 * The login calls it after the new token passes the check.
 *
 * A file of the key that is corrupt is replaced. A file with a newer version is not changed: the
 * call fails with `unsupported-version`. A file that cannot be read safely (a link, or an owner or
 * mode that is not safe) is not changed either: the call fails with `storage-unsafe`, because its
 * version is not known. A file that holds the login of another key is not changed: the call
 * fails with `storage-failed` and the system code `EEXIST`. A file that the process cannot open or read (for example, the mode 0000) is
 * not changed either: the call fails with `storage-failed` and the system code. `logout` removes a
 * link or a file that is not safe, but keeps a file that it cannot read.
 */
export function saveLogin(
  ctx: StoreContext,
  file: TokenFile,
  internals?: StoreInternals,
): Promise<void> {
  return withLoginLock(
    ctx,
    ownerOf(file.key),
    (lock) => {
      refuseFileItCannotReplace(ctx, file.key, internals, lock);
      return writeLogin(lock, file, internals);
    },
    internals,
  );
}

/**
 * Fail when a save of the key cannot replace the file of its hash. A file with a newer version
 * gives `unsupported-version`. A file that holds the login of another key gives `storage-failed`
 * with the system code `EEXIST`. A file that cannot be read safely gives `storage-unsafe`, or
 * `storage-failed` with the system code. These files are refused, not replaced. Any other state
 * passes: a save replaces a corrupt file.
 */
export function refuseFileItCannotReplace(
  ctx: StoreContext,
  key: string,
  internals: StoreInternals | undefined,
  lock?: HeldLock,
): void {
  const hash = ownerOf(key).hash;
  const existing = readLogin(ctx, hash, internals, lock, key);
  if (existing.kind === "newer") {
    throw unsupportedVersion(existing.found);
  }
  if (existing.kind === "foreign") {
    // The file holds the login of another key. Its owner is unknown, so the call keeps it.
    throw failed(
      join(lock?.dir ?? ctx.tokenDir, tokenFileName(hash)),
      "write",
      {
        code: "EEXIST",
      },
    );
  }
}

function listNames(ctx: StoreContext, internals?: StoreInternals): string[] {
  const env = resolveInternals(internals);
  const dir = prepareDir(ctx.tokenDir, false, "read", env);
  if (dir === undefined) {
    return [];
  }
  try {
    return readdirSync(dir);
  } catch (cause) {
    throw failed(dir, "read", cause);
  }
}

/** The hashes of all token files. Lock files and temporary files do not count. Sorted. */
export function listHashes(
  ctx: StoreContext,
  internals?: StoreInternals,
): string[] {
  return listNames(ctx, internals)
    .filter((name) => FILE_NAME_PATTERN.test(name))
    .map((name) => name.slice(0, -".json".length))
    .sort();
}

/** The hashes that have at least one temporary file of an unfinished write. Sorted. */
export function listTempHashes(
  ctx: StoreContext,
  internals?: StoreInternals,
): string[] {
  const hashes = new Set<string>();
  for (const name of listNames(ctx, internals)) {
    const hash = TEMP_FILE_PATTERN.exec(name)?.[1];
    if (hash !== undefined) {
      hashes.add(hash);
    }
  }
  return [...hashes].sort();
}

/**
 * Remove the temporary files of a hash that did not finish, for example after a crash. The token
 * file of the hash is never touched. A
 * temporary file can hold tokens, and a crash before the first rename leaves one with no token
 * file. The function holds the lock of the key while it removes. It takes no lock, and it does not
 * create the directory, when there is nothing to remove.
 */
export async function removeOrphanTempFiles(
  ctx: StoreContext,
  who: LockOwner,
  internals?: StoreInternals,
): Promise<void> {
  if (!listTempHashes(ctx, internals).includes(who.hash)) {
    return;
  }
  await withLoginLock(
    ctx,
    who,
    async (lock) => {
      await removeTempFiles(
        lock,
        who.hash,
        resolveInternals(internals),
        ctx.signal,
      );
    },
    internals,
  );
}

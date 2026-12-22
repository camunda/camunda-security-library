/** `logout`, `logoutAll` and `listLogins`. See ADR-0060, decision D4. */
import type { AuthContext, AuthWarning } from "../context.ts";
import { type AnyAuthError, isAuthError, toAuthErrorData } from "../errors.ts";
import { throwIfAborted } from "../internal/abort.ts";
import { emit } from "../internal/events.ts";
import { revokeRefreshToken } from "../oidc/revoke.ts";
import {
  fileHashOf,
  type HeldLock,
  type LockOwner,
  listHashes,
  listTempHashes,
  readLogin,
  readLoginOrUnsafe,
  removeLogin,
  removeOrphanTempFiles,
  type StoreInternals,
  type TokenFile,
  unsupportedVersion,
  withLoginLock,
} from "../store/index.ts";
import { resolveInternals } from "../store/internals.ts";
import type {
  ListLoginsResult,
  LogoutAllResult,
  LogoutEntry,
  LogoutResult,
  StoredLogin,
} from "../types.ts";

type LogoutContext = Pick<
  AuthContext,
  "tokenDir" | "signal" | "fetch" | "onEvent"
>;

/** Revoke the refresh token. A failure is a warning, not an error. */
async function revoke(
  login: TokenFile,
  ctx: LogoutContext,
  internals: StoreInternals | undefined,
  lock: HeldLock,
): Promise<AuthWarning[]> {
  emit(ctx, { type: "progress", phase: "revocation" });
  // The event callback is host code and can take long. Send the token only while the lock is held.
  lock.assertHeld();
  const { requestTimeoutMs } = resolveInternals(internals);
  const message = await revokeRefreshToken(login, ctx, requestTimeoutMs);
  if (message === undefined) {
    return [];
  }
  const warning: AuthWarning = {
    code: "revocation-failed",
    key: login.key,
    message,
  };
  emit(ctx, { type: "warning", warning });
  return [warning];
}

/** The file of the key is corrupt or not safe. The package cannot revoke a token that it cannot read. */
function unreadableWarning(key: string, ctx: LogoutContext): AuthWarning {
  const warning: AuthWarning = {
    code: "revocation-failed",
    key,
    message: "The stored data cannot be read, so the token was not revoked.",
  };
  emit(ctx, { type: "warning", warning });
  return warning;
}

/**
 * Log out one file. The function holds the lock of the key from the read to the removal, so a
 * refresh cannot write the file back. It returns `undefined` when the file is gone, and
 * `"unreadable"` when it is corrupt and the caller must keep it.
 */
async function logoutFile(
  hash: string,
  key: string,
  ctx: LogoutContext,
  internals: StoreInternals | undefined,
  removeUnreadable: boolean,
): Promise<AuthWarning[] | "unreadable" | undefined> {
  const who: LockOwner = { hash, key };
  return withLoginLock(
    ctx,
    who,
    async (lock) => {
      const current = removeUnreadable
        ? readLoginOrUnsafe(ctx, hash, internals, lock, key)
        : readLogin(ctx, hash, internals, lock, key);
      if (current.kind === "newer") {
        throw unsupportedVersion(current.found);
      }
      if (
        (current.kind === "unreadable" || current.kind === "unsafe") &&
        removeUnreadable
      ) {
        const warning = unreadableWarning(key, ctx);
        // The host can cancel in the warning callback. A cancelled call must keep the file.
        throwIfAborted(ctx.signal);
        await removeLogin(lock, hash, internals, ctx.signal);
        return [warning];
      }
      if (
        current.kind === "unreadable" ||
        (current.kind === "foreign" && !removeUnreadable)
      ) {
        // Only `logoutAll` gets here. The file changed while the call waited for the lock.
        return "unreadable";
      }
      if (current.kind !== "ok") {
        return undefined;
      }
      const warnings = await revoke(current.file, ctx, internals, lock);
      // The host can cancel in the warning callback. A cancelled call must keep the file.
      throwIfAborted(ctx.signal);
      await removeLogin(lock, hash, internals, ctx.signal);
      return warnings;
    },
    internals,
  );
}

/**
 * Revoke the refresh token of a key and remove its file. An unknown key gives `not-found`. A file
 * of the key that is corrupt or not safe (a link, or an owner or mode that is not safe) cannot be
 * revoked. The call removes the file itself, never what a link points to, and reports a
 * `revocation-failed` warning. (`logoutAll` keeps such a file and reports it as `unreadable` or
 * `failed`.)
 *
 * @throws AuthError `unsupported-version`, `aborted`, `lock-timeout`, `storage-unsafe` or
 *   `storage-failed`.
 */
export async function logoutWith(
  input: { key: string },
  ctx: LogoutContext,
  internals?: StoreInternals,
): Promise<LogoutResult> {
  throwIfAborted(ctx.signal);
  const { key } = input;
  const hash = fileHashOf(key);
  if (
    readLoginOrUnsafe(ctx, hash, internals, undefined, key).kind === "missing"
  ) {
    // A temporary file of a crashed write can hold tokens. It is not a login, so the result stays.
    await removeOrphanTempFiles(ctx, { hash, key }, internals);
    return { key, status: "not-found", warnings: [] };
  }
  const warnings = await logoutFile(hash, key, ctx, internals, true);
  return Array.isArray(warnings)
    ? { key, status: "logged-out", warnings }
    : { key, status: "not-found", warnings: [] };
}

async function logoutEntry(
  hash: string,
  ctx: LogoutContext,
  internals: StoreInternals | undefined,
): Promise<LogoutEntry> {
  const first = readLogin(ctx, hash, internals);
  if (first.kind === "newer") {
    throw unsupportedVersion(first.found);
  }
  if (first.kind === "unreadable" || first.kind === "foreign") {
    return { fileHash: hash, status: "unreadable" };
  }
  if (first.kind === "missing") {
    // Another process removed the file after the list. The login is gone, as the call wants.
    return { fileHash: hash, status: "logged-out", warnings: [] };
  }
  const key = first.file.key;
  try {
    const warnings = await logoutFile(hash, key, ctx, internals, false);
    if (warnings === "unreadable") {
      return { fileHash: hash, status: "unreadable" };
    }
    return {
      fileHash: hash,
      key,
      status: "logged-out",
      warnings: warnings ?? [],
    };
  } catch (error) {
    return failedEntry(hash, error, key);
  }
}

/** Make the entry for a failure of one file. A cancel by the host stops the whole call. */
function failedEntry(hash: string, error: unknown, key?: string): LogoutEntry {
  if (!isAuthError(error) || error.code === "aborted") {
    throw error;
  }
  return {
    fileHash: hash,
    ...(key === undefined ? {} : { key }),
    status: "failed",
    error: toAuthErrorData(error as AnyAuthError),
  };
}

/**
 * Log out each stored login. A failure of one file does not stop the others.
 *
 * If the host cancels during the call, the logins that the call already processed stay logged out
 * and their files stay removed. The login in progress keeps its file, also when the host cancels
 * in the `revocation-failed` warning. The call then fails with `aborted`.
 *
 * @throws AuthError `aborted`, `storage-unsafe` or `storage-failed` for the directory.
 */
export async function logoutAllWith(
  _input: Record<string, never>,
  ctx: LogoutContext,
  internals?: StoreInternals,
): Promise<LogoutAllResult> {
  throwIfAborted(ctx.signal);
  const entries: LogoutEntry[] = [];
  const hashes = listHashes(ctx, internals);
  for (const hash of hashes) {
    throwIfAborted(ctx.signal);
    try {
      entries.push(await logoutEntry(hash, ctx, internals));
    } catch (error) {
      entries.push(failedEntry(hash, error));
    }
  }
  entries.push(...(await removeLeftoverTemps(entries, ctx, internals)));
  return { entries };
}

/**
 * Remove the temporary files that stay after the pass over the token files. They belong to keys
 * that have no token file, or whose token file is corrupt or newer. The function never touches a
 * token file. A temporary file is not a login, so only a failure makes an entry, and only when the
 * hash has no entry yet. The key is unknown, so the lock error has no key.
 */
async function removeLeftoverTemps(
  entries: LogoutEntry[],
  ctx: LogoutContext,
  internals: StoreInternals | undefined,
): Promise<LogoutEntry[]> {
  const failures: LogoutEntry[] = [];
  for (const hash of listTempHashes(ctx, internals)) {
    throwIfAborted(ctx.signal);
    try {
      await removeOrphanTempFiles(ctx, { hash }, internals);
    } catch (error) {
      const failure = failedEntry(hash, error);
      if (!entries.some((entry) => entry.fileHash === hash)) {
        failures.push(failure);
      }
    }
  }
  return failures;
}

const toStoredLogin = (file: TokenFile): StoredLogin => ({
  key: file.key,
  url: file.url,
  issuer: file.issuer,
  clientId: file.clientId,
  requestParameters: file.requestParameters,
  allowHttp: file.allowHttp,
  ...(file.port === undefined ? {} : { port: file.port }),
  identity: file.identity,
});

/**
 * List the stored logins, with no tokens and no endpoints. A file that is corrupt, too new or not
 * safe appears in `unreadable`.
 *
 * @throws AuthError `aborted`, `storage-unsafe` or `storage-failed` for the directory.
 */
export async function listLoginsWith(
  _input: Record<string, never>,
  ctx: Pick<AuthContext, "tokenDir" | "signal">,
  internals?: StoreInternals,
): Promise<ListLoginsResult> {
  throwIfAborted(ctx.signal);
  const result: ListLoginsResult = { logins: [], unreadable: [] };
  for (const hash of listHashes(ctx, internals)) {
    const read = readOrUnreadable(ctx, hash, internals);
    if (read.kind === "ok") {
      result.logins.push(toStoredLogin(read.file));
    } else if (read.kind !== "missing") {
      result.unreadable.push({ fileHash: hash });
    }
  }
  return result;
}

function readOrUnreadable(
  ctx: Pick<AuthContext, "tokenDir">,
  hash: string,
  internals: StoreInternals | undefined,
): ReturnType<typeof readLogin> {
  try {
    return readLogin(ctx, hash, internals);
  } catch (error) {
    if (isAuthError(error) && error.code !== "aborted") {
      return { kind: "unreadable" };
    }
    throw error;
  }
}

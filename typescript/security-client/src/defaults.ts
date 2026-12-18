/** The default token directory for host apps that have no directory of their own. */
import { userInfo } from "node:os";
import path from "node:path";
import { AuthError } from "./errors.ts";
import { codeOf } from "./internal/plain.ts";

/** The folder of the package inside the folder of the vendor. */
const SUB_PATH = ["camunda", "security-client"];

type Env = Record<string, string | undefined>;

/** An absolute path in the style of the platform. A Windows path starts with a drive or `\\`. */
function isAbsolute(
  platform: string,
  value: string | undefined,
): value is string {
  if (value === undefined || value === "") {
    return false;
  }
  return platform === "win32"
    ? /^([A-Za-z]:[\\/]|\\\\)/.test(value)
    : path.posix.isAbsolute(value);
}

/**
 * The home directory in the style of the platform. The system user database gives the home
 * directory only when `platform` is the platform of the process, because only then its path has
 * the right style.
 */
function homeOf(env: Env, platform: string): string {
  const fromEnv = platform === "win32" ? env.USERPROFILE : env.HOME;
  if (isAbsolute(platform, fromEnv)) {
    return fromEnv;
  }
  const failure = (cause?: unknown) =>
    new AuthError(
      "storage-failed",
      "The home directory is not known. Give `ctx.tokenDir` or set the home directory in the environment.",
      {
        path: "(home directory)",
        operation: "read",
        ...(codeOf(cause) ? { systemCode: codeOf(cause) as string } : {}),
      },
      cause === undefined ? undefined : { cause },
    );
  if (platform !== process.platform) {
    throw failure();
  }
  try {
    return userInfo().homedir;
  } catch (cause) {
    // `userInfo` throws when the user ID has no entry in the user database.
    throw failure(cause);
  }
}

/**
 * The directory for the token files, when the host has no directory of its own.
 *
 * - Windows: `%LOCALAPPDATA%\camunda\security-client`. `%APPDATA%` roams between machines, and
 *   two machines can then invalidate the rotated refresh tokens of each other.
 * - macOS: `~/Library/Application Support/camunda/security-client`.
 * - Other systems: `$XDG_DATA_HOME/camunda/security-client`, or `~/.local/share/camunda/security-client`.
 *   The function ignores an `XDG_DATA_HOME` that is not an absolute path, as the XDG
 *   specification says.
 *
 * The function uses `env` and `platform`. The path style follows `platform`, not the system that
 * runs the function. The home directory comes from `USERPROFILE` (Windows) or `HOME`. If that
 * value is missing or has the wrong style, and `platform` is the platform of the process, the
 * function asks the user database of the system. In any other case it cannot find a home.
 *
 * @throws AuthError `storage-failed` when no home directory is known.
 */
export function defaultTokenDir(env: Env, platform: string): string {
  const p = platform === "win32" ? path.win32 : path.posix;
  if (platform === "win32") {
    const base = isAbsolute(platform, env.LOCALAPPDATA)
      ? env.LOCALAPPDATA
      : p.join(homeOf(env, platform), "AppData", "Local");
    return p.join(base, ...SUB_PATH);
  }
  if (platform === "darwin") {
    return p.join(
      homeOf(env, platform),
      "Library",
      "Application Support",
      ...SUB_PATH,
    );
  }
  const data = isAbsolute(platform, env.XDG_DATA_HOME)
    ? env.XDG_DATA_HOME
    : p.join(homeOf(env, platform), ".local", "share");
  return p.join(data, ...SUB_PATH);
}

import {
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after } from "node:test";
import type { HeldLock } from "../../src/store/lock.ts";
import type { TokenFile } from "../../src/store/schema.ts";
import { fileHashOf, tokenFileNameOf } from "./names.ts";

export const isWindows = process.platform === "win32";
/** A test that needs mode bits or owners skips on Windows. */
export const posixOnly = {
  skip: isWindows ? "no mode bits on Windows" : false,
};

/** A fresh folder that the test removes at the end of the suite. */
export function tempRoot(): string {
  const root = mkdtempSync(join(tmpdir(), "csc-store-"));
  after(() => rmSync(root, { recursive: true, force: true }));
  return root;
}

/** A token directory inside a fresh root. The directory does not exist yet. */
export const freshTokenDir = (root = tempRoot()): string =>
  join(root, "tokens");

export const NOW = 1_700_000_000_000;

/**
 * The default `allowedHosts` of the token tests: it allows the target `http://localhost` for the
 * issuer of `loginFile`. The host check fails closed, so a context needs a list. Tests that check
 * the list pass their own.
 */
export const STORED_ALLOWED_HOSTS: Record<string, string[]> = {
  "https://idp.example.com": ["localhost"],
};

export function loginFile(
  key: string,
  overrides: Partial<TokenFile> = {},
): TokenFile {
  return {
    version: 1,
    key,
    url: "https://oc.example.com",
    issuer: "https://idp.example.com",
    clientId: "cli",
    requestParameters: { scope: "openid offline_access" },
    authorizationEndpoint: "https://idp.example.com/authorize",
    tokenEndpoint: "https://idp.example.com/token",
    revocationEndpoint: "https://idp.example.com/revoke",
    acceptedAudiences: ["aud"],
    allowHttp: false,
    identity: {
      issuer: "https://idp.example.com",
      subject: "sub-1",
      username: "ann",
    },
    tokens: {
      accessToken: "access-old",
      expiresAt: NOW + 3_600_000,
      refreshToken: "refresh-old",
    },
    ...overrides,
  };
}

/** Write the file by hand, as another process or an older client would. */
export function writeRaw(
  dir: string,
  key: string,
  content: string,
  mode = 0o600,
): string {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = join(dir, tokenFileNameOf(key));
  writeFileSync(file, content, { mode });
  return file;
}

export { fileHashOf, tokenFileNameOf };

/**
 * A lock that always counts as held, for a test that plays "another process that holds the lock".
 * It uses the canonical directory, as the real lock does.
 */
export function heldStub(tokenDir: string): HeldLock {
  mkdirSync(tokenDir, { recursive: true, mode: 0o700 });
  return { dir: realpathSync(tokenDir), assertHeld: () => undefined };
}

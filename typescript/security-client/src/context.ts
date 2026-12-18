/**
 * The context that the host gives to each function. It holds all host data. See ADR-0060,
 * decision D5.
 */

export interface AuthContext {
  /** Directory of the token files. */
  tokenDir: string;
  /** The host cancels the call. */
  signal?: AbortSignal;
  /** All HTTP requests go through it, for proxy and CA settings. */
  fetch?: typeof fetch;
  /** Progress, the login URL and warnings. */
  onEvent?: (event: AuthEvent) => void;
  /** Opens the browser. */
  openUrl?: (url: string) => void | Promise<void>;
  /**
   * Allowed hosts for each issuer. The issuer match is an exact string comparison. `login` fails
   * with `host-not-allowed` when this is absent or has no list for the issuer.
   */
  allowedHosts?: Record<string, string[]>;
  /** Clock in epoch milliseconds, for tests. */
  now?: () => number;
}

export type AuthPhase =
  | "discovery"
  | "openid-configuration"
  | "browser"
  | "code-exchange"
  | "refresh"
  | "revocation";

export type AuthEvent =
  /** Sent when the host gives no `openUrl`, or `openUrl` fails. */
  | { type: "login-url"; url: string }
  | { type: "progress"; phase: AuthPhase }
  | { type: "warning"; warning: AuthWarning };

export interface AuthWarning {
  code: "revocation-failed";
  key: string;
  message: string;
}

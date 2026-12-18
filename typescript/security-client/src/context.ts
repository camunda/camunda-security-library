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
   * Allowed hosts for each issuer. The issuer match is an exact string comparison. `login` checks
   * the host of the component URL and fails closed: with no `allowedHosts`, or with no entry for
   * the issuer, it fails with `host-not-allowed`. `getAccessToken` checks the host of `targetUrl`.
   * For `getAccessToken`, an issuer with no entry has no host check. An entry is one of these, in
   * any letter case:
   *
   * - an exact host: `oc.example.com`
   * - `*.` and a domain, for one or more leading labels: `*.example.com` matches `a.example.com`
   *   and `a.b.example.com`, but not `example.com` or `badexample.com`
   *
   * Each form can end with `:port`: `oc.example.com:8443`, `*.example.com:443`. An entry with a
   * port matches only that port, and a URL with no port has the default port of its protocol (443
   * for https, 80 for http). An entry with no port matches any port. A `*` in any other place
   * matches nothing, and a wildcard never matches an IP address.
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

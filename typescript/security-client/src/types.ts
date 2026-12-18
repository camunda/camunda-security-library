/** The results of the public functions. See ADR-0060, decision D4. All times are epoch milliseconds. */
import type { AuthWarning } from "./context.ts";
import type { AuthErrorData } from "./errors.ts";

/** A request parameter with a constant value: a string, or an array of strings. */
export type RequestParameters = Record<string, string | string[]>;

/**
 * Display only. The package does not verify these values. If no token has a `sub` claim, the
 * subject is the text `unknown`.
 */
export interface Identity {
  issuer: string;
  subject: string;
  username?: string;
}

/** The input of `getAccessToken`. */
export interface GetAccessTokenInput {
  /** The key of the stored login. */
  key: string;
  /** The base URL of the request that uses the token. */
  targetUrl: string;
  /**
   * Refresh the access token even if the stored one is still valid. Use it when a server answered
   * `401` to a token that the package counts as valid. The target-URL checks, the lock of the key
   * and the re-read of the token file under the lock apply as for any refresh. If another process
   * stored a new access token while this call waited for the lock, the call returns that token
   * and sends no request. Without a refresh token, the call fails with `login-required` and the
   * reason `no-refresh-token`, as for an expired token. The default is `false`.
   */
  forceRefresh?: boolean;
}

export type LoginInput =
  | {
      /** The component URL. The package reads its discovery document. */
      url: string;
      /** The key of the host. The default is the issuer, the client ID and the request parameters. */
      key?: string;
      /**
       * The ID of the CSL registration, not the OAuth client ID. It is the `id` member of a client
       * entry in the discovery document. It selects one advertised client.
       */
      discoveryClientId?: string;
      /** Allows http for hosts that are not loopback hosts. The stored data of the key keeps it. */
      allowHttp?: boolean;
      /** One fixed loopback port, for an IdP that needs it. The stored data of the key keeps it. */
      port?: number;
      /** Asks the IdP for credentials. It applies to this login only. */
      prompt?: "login";
    }
  /** Uses the stored data of the key. It sends no discovery request. */
  | { key: string; prompt?: "login" };

export interface LoginResult {
  key: string;
  identity: Identity;
  /** Epoch milliseconds. */
  expiresAt: number;
}

export interface AccessTokenResult {
  accessToken: string;
  expiresAt: number;
}

export interface LogoutResult {
  key: string;
  /** An unknown key is not an error. */
  status: "logged-out" | "not-found";
  warnings: AuthWarning[];
}

/** One entry for each token file. `fileHash` is the file name without the extension. */
export type LogoutEntry = { fileHash: string; key?: string } & (
  | { status: "logged-out"; warnings: AuthWarning[] }
  | { status: "failed"; error: AuthErrorData }
  /** A corrupt file. The package keeps it. */
  | { status: "unreadable" }
);

export interface LogoutAllResult {
  entries: LogoutEntry[];
}

/** A subset of the stored data of a key, with no tokens and no endpoints. */
export interface StoredLogin {
  key: string;
  url: string;
  issuer: string;
  clientId: string;
  requestParameters: RequestParameters;
  allowHttp: boolean;
  port?: number;
  identity: Identity;
}

export interface ListLoginsResult {
  logins: StoredLogin[];
  /** Reported, never skipped silently. */
  unreadable: { fileHash: string }[];
}

/** The rules for http and https URLs. See ADR-0060, error `insecure-url`. */
import { AuthError } from "../errors.ts";

const LOOPBACK_HOSTS: ReadonlySet<string> = new Set([
  "localhost",
  "127.0.0.1",
  "[::1]",
]);

export const isLoopbackHost = (hostname: string): boolean =>
  LOOPBACK_HOSTS.has(hostname.toLowerCase());

/**
 * Fail with `insecure-url` for an http URL to a host that is not a loopback host, unless
 * `allowHttp` is set. A URL that is not a URL, or that does not use http, passes: the caller
 * checks the form of the URL. `details.url` holds no user name, password, query or fragment.
 */
export function assertSecureUrl(
  value: string,
  role: "component" | "issuer" | "target",
  allowHttp: boolean,
): void {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return;
  }
  if (url.protocol !== "http:" || allowHttp || isLoopbackHost(url.hostname)) {
    return;
  }
  const safe = `${url.origin}${url.pathname}`;
  throw new AuthError(
    "insecure-url",
    `The ${role} URL ${safe} uses http, and its host is not a loopback host.`,
    { url: safe, role },
  );
}

/** True for a URL that uses http or https. */
export function isHttpUrl(value: unknown): value is string {
  if (typeof value !== "string") {
    return false;
  }
  try {
    const { protocol } = new URL(value);
    return protocol === "https:" || protocol === "http:";
  } catch {
    return false;
  }
}

/**
 * Fail with `discovery-failed` for an issuer that has a user name, a password, a query or a
 * fragment. The rules are those of the component URL of the discovery. An issuer URL has none of
 * them, and each one can hold a secret that must not reach a message or a request. The error
 * never echoes the input.
 */
export function assertPlainIssuer(issuer: string): void {
  let url: URL;
  try {
    url = new URL(issuer);
  } catch {
    return;
  }
  if (
    url.username !== "" ||
    url.password !== "" ||
    url.search !== "" ||
    url.hash !== ""
  ) {
    throw new AuthError(
      "discovery-failed",
      "The issuer URL must not contain a user name, a password, a query or a fragment.",
      { url: "(invalid URL)" },
    );
  }
}

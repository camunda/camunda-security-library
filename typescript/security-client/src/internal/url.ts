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
 * True for an http or https URL that equals its own normalized form (the WHATWG serialization)
 * without a query or a fragment. An issuer has this form. The normalized form of an http(s) URL
 * is printable ASCII. So a kept string cannot carry a user name, a password, a default port, an
 * upper case host, a dot segment, a backslash or a hidden character. The issuer must also match
 * the `issuer` of the identity provider exactly, so a string that the provider never sends is no
 * loss. The discovery reader and the token file check use this rule for each issuer.
 */
export function isPlainHttpUrl(value: unknown): value is string {
  if (typeof value !== "string") {
    return false;
  }
  const url = URL.parse(value);
  if (url === null || (url.protocol !== "https:" && url.protocol !== "http:")) {
    return false;
  }
  const plain = `${url.origin}${url.pathname}`;
  return value === plain || (url.pathname === "/" && `${value}/` === plain);
}

/**
 * Fail with `discovery-failed` for an issuer that {@link isPlainHttpUrl} refuses. An issuer URL
 * has no user name, password, query or fragment, and each one can hold a secret that must not
 * reach a message or a request. The error never echoes the input.
 */
export function assertPlainIssuer(issuer: string): void {
  if (!isPlainHttpUrl(issuer)) {
    throw new AuthError(
      "discovery-failed",
      "The issuer URL must be an http or https URL in its normalized form, with no user name, password, query or fragment.",
      { url: "(invalid URL)" },
    );
  }
}

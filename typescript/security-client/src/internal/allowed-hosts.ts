/**
 * The check of a host against the allowed hosts of an issuer. `login` and `getAccessToken` share
 * it. See ADR-0060, error `host-not-allowed`.
 */
import type { AuthContext } from "../context.ts";
import { AuthError } from "../errors.ts";

const DEFAULT_PORTS_OF_PROTOCOL: Readonly<Record<string, string>> = {
  "https:": "443",
  "http:": "80",
};

const PORT_SUFFIX = /^(.*):(\d+)$/;
const IP_ADDRESS = /^(?:[\d.]+|\[.*\])$/;
/** A URL delimiter, a space or a control character. No host name has one. */
// biome-ignore lint/suspicious/noControlCharactersInRegex: the check is for control characters.
const FORBIDDEN_CHARACTER = /[/?#@\\\s\u0000-\u001f\u007f]/;
const BRACKETED = /\[[^\]]*\]/;

interface Entry {
  wildcard: boolean;
  /** The host as the URL parser writes it, with no trailing dot. */
  host: string;
  port?: string;
}

const withoutTrailingDot = (host: string): string =>
  host.endsWith(".") ? host.slice(0, -1) : host;

/**
 * The host of a bare host name, as the URL parser writes it (lower case, punycode, compressed
 * IPv6). It returns undefined for text that is more than a host: a user name, a path, a query,
 * a port or a space. It refuses a colon outside the brackets of an IPv6 address, because the URL
 * parser drops a default port such as 443 and the text would pass as a plain host.
 */
function normalizeHost(text: string): string | undefined {
  if (
    text === "" ||
    text.includes("*") ||
    text.replace(BRACKETED, "").includes(":")
  ) {
    return undefined;
  }
  try {
    const url = new URL(`https://${text}`);
    const plain =
      url.username === "" &&
      url.password === "" &&
      url.port === "" &&
      url.search === "" &&
      url.hash === "" &&
      url.pathname === "/";
    return plain && url.hostname !== ""
      ? withoutTrailingDot(url.hostname)
      : undefined;
  } catch {
    return undefined;
  }
}

/**
 * True if the base host of a wildcard has two or more labels and is not an IP address. A wildcard
 * on one label, such as `*.com` or `*.local`, would allow every host under a top-level domain or
 * a public suffix, so it does not parse. The package has no list of public suffixes.
 */
const isValidWildcardBase = (host: string): boolean =>
  !IP_ADDRESS.test(host) && host.includes(".");

/**
 * The parts of a list entry, or undefined for an entry that does not parse. The host part is
 * normalized like the host of a URL. The port is decimal text without leading zeros, so `0443`
 * equals `443`. An entry with a URL delimiter, a space or a control
 * character does not parse, because the rest of the entry would lose its meaning (for example
 * `oc.example.com:443/` would lose its port). A wildcard entry whose base host has fewer than two
 * labels does not parse (see `isValidWildcardBase`).
 */
function parseEntry(entry: unknown): Entry | undefined {
  if (typeof entry !== "string" || FORBIDDEN_CHARACTER.test(entry)) {
    return undefined;
  }
  const match = PORT_SUFFIX.exec(entry);
  const hostPart = match?.[1] ?? entry;
  const portNumber = match === null ? undefined : Number(match[2]);
  if (portNumber !== undefined && portNumber > 65535) {
    return undefined;
  }
  const port = portNumber === undefined ? undefined : String(portNumber);
  const wildcard = hostPart.startsWith("*.");
  const host = normalizeHost(wildcard ? hostPart.slice(2) : hostPart);
  if (host === undefined || (wildcard && !isValidWildcardBase(host))) {
    return undefined;
  }
  return port === undefined ? { wildcard, host } : { wildcard, host, port };
}

/**
 * True if the host matches the entry. An exact entry equals the host. A wildcard entry stands
 * for one or more leading labels, so `*.example.com` matches `a.example.com` and
 * `a.b.example.com`, but not `example.com` or `badexample.com`. A wildcard never matches an IP
 * address or a host with an empty label.
 */
function hostMatches(entry: Entry, hostname: string): boolean {
  if (!entry.wildcard) {
    return entry.host === hostname;
  }
  const suffix = `.${entry.host}`;
  if (IP_ADDRESS.test(hostname) || !hostname.endsWith(suffix)) {
    return false;
  }
  return hostname
    .split(".")
    .every((label) => label !== "" && !label.includes("*"));
}

/**
 * The host of the URL must be on the list of the issuer. The check fails closed: a context
 * with no `allowedHosts`, or with no entry for the issuer, allows no host. The issuer match is
 * exact. An entry is a host or a wildcard host (see `hostMatches`), with an optional port. An
 * entry that does not parse as a host matches nothing, and a list that is not an array allows no
 * host. An entry with no port matches the host on any port. An entry with a port matches the host on that port only, also
 * for a wildcard: `*.example.com:443` matches `https://a.example.com`. A URL with no port has the
 * default port of its protocol, so `oc.example.com:443` matches `https://oc.example.com`. The
 * letter case does not matter. The caller gives a URL that it has checked as an http or https
 * URL.
 */
export function assertHostAllowed(
  url: string,
  issuer: string,
  allowedHosts: AuthContext["allowedHosts"],
): void {
  const { host, hostname, port, protocol } = new URL(url);
  const effective = port || DEFAULT_PORTS_OF_PROTOCOL[protocol] || "";
  const list: unknown =
    allowedHosts !== undefined && Object.hasOwn(allowedHosts, issuer)
      ? allowedHosts[issuer]
      : undefined;
  const target = withoutTrailingDot(hostname);
  const matches = (Array.isArray(list) ? list : []).some((item) => {
    const entry = parseEntry(item);
    return (
      entry !== undefined &&
      hostMatches(entry, target) &&
      (entry.port === undefined || entry.port === effective)
    );
  });
  if (!matches) {
    throw new AuthError(
      "host-not-allowed",
      `The host ${host} is not on the list of allowed hosts for the issuer ${issuer}.`,
      { host, issuer },
    );
  }
}

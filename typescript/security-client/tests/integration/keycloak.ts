/**
 * Keycloak in a container, for the integration test. It uses the `docker` command, so the package
 * needs no extra dependency. The image is the one that the Java tests of CSL use.
 */
import { execFileSync } from "node:child_process";
import { dirname, join } from "node:path";
import { setTimeout as pause } from "node:timers/promises";
import { fileURLToPath } from "node:url";

export const IMAGE = "quay.io/keycloak/keycloak:26.4";
export const REALM = "csl-discovery";
export const CLIENT_ID = "c8ctl";
export const USER = { name: "alice", password: "s3cret" };

/** The folder with the realm file. Keycloak imports each file of its import folder. */
const REALM_DIR = join(dirname(fileURLToPath(import.meta.url)), "import");
const STARTUP_LIMIT_MS = 240_000;

const docker = (...args: string[]): string =>
  execFileSync("docker", args, { encoding: "utf8" }).trim();

export interface Keycloak {
  /** The issuer of the realm. */
  issuer: string;
  stop(): void;
}

/** Start Keycloak with the realm and wait until the realm answers. */
export async function startKeycloak(): Promise<Keycloak> {
  const id = docker(
    "create",
    "--rm",
    "-p",
    "127.0.0.1::8080",
    IMAGE,
    "start-dev",
    "--import-realm",
  );
  const stop = () => {
    try {
      docker("rm", "-f", id);
    } catch {
      // The container is gone already.
    }
  };
  try {
    docker("cp", `${REALM_DIR}/.`, `${id}:/opt/keycloak/data/import`);
    docker("start", id);
    const mapped = docker("port", id, "8080/tcp").split("\n")[0] ?? "";
    const port = mapped.slice(mapped.lastIndexOf(":") + 1);
    const issuer = `http://127.0.0.1:${port}/realms/${REALM}`;
    await waitUntilReady(`${issuer}/.well-known/openid-configuration`);
    return { issuer, stop };
  } catch (error) {
    stop();
    throw error;
  }
}

async function waitUntilReady(url: string): Promise<void> {
  const deadline = Date.now() + STARTUP_LIMIT_MS;
  while (Date.now() < deadline) {
    try {
      // A server that accepts the connection and stalls must not outlive the startup limit.
      const response = await fetch(url, {
        signal: AbortSignal.timeout(Math.max(1, deadline - Date.now())),
      });
      if (response.ok) {
        return;
      }
    } catch {
      // The port is open before Keycloak listens, or the request hit the limit. Try again.
    }
    await pause(500);
  }
  throw new Error(`Keycloak did not answer ${url} in ${STARTUP_LIMIT_MS} ms.`);
}

/** Keep the cookies of one browser session. */
class CookieJar {
  private readonly cookies = new Map<string, string>();

  store(response: Response): void {
    for (const line of response.headers.getSetCookie()) {
      const [pair] = line.split(";");
      const [name, ...value] = (pair ?? "").split("=");
      if (name) {
        this.cookies.set(name.trim(), value.join("="));
      }
    }
  }

  header(): string {
    return [...this.cookies].map(([n, v]) => `${n}=${v}`).join("; ");
  }
}

const decodeHtml = (text: string): string =>
  text
    .replaceAll("&amp;", "&")
    .replaceAll("&quot;", '"')
    .replaceAll("&#x3D;", "=");

/**
 * Do what a browser does: open the authorization URL, post the credentials to the login form of
 * Keycloak, and follow the redirect to the loopback callback of the client.
 *
 * @returns the status of the answer of the loopback listener.
 */
export async function signIn(authorizationUrl: string): Promise<number> {
  const jar = new CookieJar();
  const page = await fetch(authorizationUrl, { redirect: "manual" });
  jar.store(page);
  const html = await page.text();
  const action = /<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"/.exec(
    html,
  )?.[1];
  if (action === undefined) {
    throw new Error(
      `No login form in the page of Keycloak (status ${page.status}).`,
    );
  }
  const submitted = await fetch(decodeHtml(action), {
    method: "POST",
    redirect: "manual",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      cookie: jar.header(),
    },
    body: new URLSearchParams({
      username: USER.name,
      password: USER.password,
      credentialId: "",
    }),
  });
  const location = submitted.headers.get("location");
  if (location === null) {
    throw new Error(
      `Keycloak did not redirect after the login (status ${submitted.status}).`,
    );
  }
  return (await fetch(location, { redirect: "manual" })).status;
}

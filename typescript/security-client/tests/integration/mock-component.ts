/**
 * A mock component for the integration test. It serves the discovery document and protects
 * `/api` like a real component: it checks the signature, `iss` and `aud` of the bearer token with
 * the keys of the issuer.
 */
import { createPublicKey, verify } from "node:crypto";
import { createServer, type Server } from "node:http";

export const ACCEPTED_AUDIENCE = "camunda-api";

export interface MockComponent {
  /** The base URL, for example `http://127.0.0.1:41234`. */
  url: string;
  /** The `authorization_request` of the document. A test can change it. */
  authorizationRequest: Record<string, string | string[]>;
  close(): Promise<void>;
}

interface Jwk {
  kid?: string;
  use?: string;
  kty: string;
  [name: string]: unknown;
}

const part = (token: string, index: number): Record<string, unknown> =>
  JSON.parse(
    Buffer.from(token.split(".")[index] ?? "", "base64url").toString("utf8"),
  );

/** @returns the reason for a refusal, or `undefined` when the token is valid. */
async function refusal(
  token: string,
  issuer: string,
): Promise<string | undefined> {
  const jwks = (await (
    await fetch(`${issuer}/protocol/openid-connect/certs`)
  ).json()) as {
    keys: Jwk[];
  };
  const header = part(token, 0);
  const key = jwks.keys.find((k) => k.kid === header.kid && k.use !== "enc");
  if (key === undefined || header.alg !== "RS256") {
    return "no key for the token";
  }
  const [head, body, signature] = token.split(".");
  const valid = verify(
    "RSA-SHA256",
    Buffer.from(`${head}.${body}`),
    createPublicKey({ key: key as never, format: "jwk" }),
    Buffer.from(signature ?? "", "base64url"),
  );
  if (!valid) {
    return "bad signature";
  }
  const claims = part(token, 1);
  const audiences = ([] as unknown[]).concat(claims.aud);
  if (claims.iss !== issuer) {
    return "bad issuer";
  }
  if (!audiences.includes(ACCEPTED_AUDIENCE)) {
    return "bad audience";
  }
  if (typeof claims.exp !== "number" || claims.exp * 1000 < Date.now()) {
    return "expired";
  }
  return undefined;
}

export async function startMockComponent(
  issuer: string,
  clientId: string,
): Promise<MockComponent> {
  const component: MockComponent = {
    url: "",
    authorizationRequest: {
      scope: "openid profile email camunda-api",
      clusterid: "cluster-7",
      resource: "https://api.example.com/",
    },
    close: () => Promise.resolve(),
  };
  const server: Server = createServer((req, res) => {
    const send = (status: number, body: unknown) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(body));
    };
    if (req.url === "/.well-known/camunda-auth") {
      send(200, {
        version: 1,
        clients: [
          {
            id: "oc",
            issuer,
            client_id: clientId,
            authorization_request: component.authorizationRequest,
            accepted_audiences: [ACCEPTED_AUDIENCE],
          },
        ],
      });
      return;
    }
    if (req.url === "/api") {
      const token = /^Bearer (.+)$/.exec(req.headers.authorization ?? "")?.[1];
      if (token === undefined) {
        send(401, { reason: "no token" });
        return;
      }
      refusal(token, issuer).then(
        (reason) =>
          reason === undefined
            ? send(200, { ok: true })
            : send(401, { reason }),
        () => send(500, { reason: "the check failed" }),
      );
      return;
    }
    send(404, {});
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  component.url = `http://127.0.0.1:${typeof address === "object" && address ? address.port : 0}`;
  component.close = () =>
    new Promise<void>((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections();
    });
  return component;
}

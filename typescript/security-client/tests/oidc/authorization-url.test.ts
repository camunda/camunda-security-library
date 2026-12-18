import assert from "node:assert";
import { describe, test } from "node:test";
import { buildAuthorizationUrl } from "../../src/oidc/authorization-url.ts";

const BASE = {
  clientId: "client",
  redirectUri: "http://127.0.0.1:28160/callback",
  state: "s",
  codeChallenge: "c",
};

describe("buildAuthorizationUrl", () => {
  test("an advertised parameter replaces the same key of the endpoint URL", () => {
    const url = new URL(
      buildAuthorizationUrl({
        ...BASE,
        endpoint: "https://idp.example/auth?scope=old&clusterid=old&keep=1",
        parameters: { scope: "openid", clusterid: ["a", "b"] },
      }),
    );
    assert.deepStrictEqual(url.searchParams.getAll("scope"), ["openid"]);
    assert.deepStrictEqual(url.searchParams.getAll("clusterid"), ["a", "b"]);
    assert.deepStrictEqual(url.searchParams.getAll("keep"), ["1"]);
  });

  test("a parameter that the client owns still comes from the client", () => {
    const url = new URL(
      buildAuthorizationUrl({
        ...BASE,
        endpoint: "https://idp.example/auth?state=x&client_id=y",
        parameters: { state: "evil", client_id: "evil" },
      }),
    );
    assert.deepStrictEqual(url.searchParams.getAll("state"), ["s"]);
    assert.deepStrictEqual(url.searchParams.getAll("client_id"), ["client"]);
  });
});

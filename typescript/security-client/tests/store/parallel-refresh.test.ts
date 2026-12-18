/**
 * Acceptance test: several real processes refresh one login at the same time. Only one refresh
 * request must reach the IdP, and each process must get the same token.
 *
 * The test needs no sleep. The endpoint holds the answer to the first request until each other
 * process reports that it waits for the lock (or, if the lock does not work, until a second
 * request arrives). While the first request is held, no process can see a fresh token, so
 * without the lock each process would send a request.
 */
import assert from "node:assert";
import { type ChildProcess, spawn } from "node:child_process";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { createInterface } from "node:readline";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";
import { ownerOf, readLogin, saveLogin } from "../../src/store/index.ts";
import { deferred } from "../helpers/deferred.ts";
import { makeJwt } from "../helpers/fake-idp.ts";
import { freshTokenDir, loginFile } from "../helpers/store.ts";

const CHILD = fileURLToPath(
  new URL("../helpers/refresh-child.ts", import.meta.url),
);
const PROCESSES = 4;
const KEY = "profile-1";
/** The `iss` and `aud` are those of `loginFile`. The refresh checks them. */
const FRESH = makeJwt({ iss: "https://idp.example.com", aud: ["aud"] });

interface Endpoint {
  server: Server;
  url: string;
  requests: string[];
  /** Resolves with the number of requests when the endpoint has the second request. */
  secondRequest: Promise<void>;
  release: () => void;
}

async function startEndpoint(): Promise<Endpoint> {
  const requests: string[] = [];
  const gate = deferred();
  const second = deferred();
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
    });
    req.on("end", async () => {
      requests.push(body);
      const form = new URLSearchParams(body);
      if (requests.length === 1) {
        await gate.promise;
      } else {
        second.resolve();
      }
      const valid =
        form.get("refresh_token") === "refresh-old" && requests.length === 1;
      res.writeHead(valid ? 200 : 400, { "content-type": "application/json" });
      res.end(
        JSON.stringify(
          valid
            ? {
                access_token: FRESH,
                token_type: "Bearer",
                expires_in: 3600,
                refresh_token: "refresh-rotated",
              }
            : { error: "invalid_grant" },
        ),
      );
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    server,
    url: `http://127.0.0.1:${port}/token`,
    requests,
    secondRequest: second.promise,
    release: gate.resolve,
  };
}

interface Child {
  process: ChildProcess;
  ready: Promise<void>;
  contended: Promise<void>;
  outcome: Promise<string>;
}

function startChild(tokenDir: string): Child {
  const child = spawn(process.execPath, [CHILD, tokenDir, KEY], {
    stdio: ["pipe", "pipe", "ignore"],
  });
  const ready = deferred();
  const contended = deferred();
  const outcome = deferred<string>();
  createInterface({ input: child.stdout }).on("line", (line) => {
    if (line === "ready") ready.resolve();
    else if (line === "contended") contended.resolve();
    else outcome.resolve(line);
  });
  child.on("close", (code) => outcome.resolve(`exit ${code}`));
  return {
    process: child,
    ready: ready.promise,
    contended: contended.promise,
    outcome: outcome.promise,
  };
}

/** Resolves when `count` processes have reported that they wait for the lock. */
function contendedCount(children: Child[], count: number): Promise<void> {
  return new Promise((resolve) => {
    let seen = 0;
    for (const child of children) {
      child.contended.then(() => {
        if (++seen === count) resolve();
      });
    }
  });
}

describe("parallel refresh from several processes", () => {
  test("only one refresh request reaches the IdP and all processes get the same token", {
    timeout: 60_000,
  }, async () => {
    const endpoint = await startEndpoint();
    const children: Child[] = [];
    try {
      const tokenDir = freshTokenDir();
      await saveLogin(
        { tokenDir },
        loginFile(KEY, {
          tokenEndpoint: endpoint.url,
          acceptedAudiences: ["aud"],
          tokens: {
            accessToken: "access-old",
            expiresAt: Date.now() - 1000,
            refreshToken: "refresh-old",
          },
        }),
      );
      for (let i = 0; i < PROCESSES; i++) children.push(startChild(tokenDir));
      await Promise.all(children.map((c) => c.ready));
      for (const c of children) c.process.stdin?.write("go\n");

      // One process wins the lock. Each of the others reports that it waits. Then the first request
      // can end. If the lock does not work, a second request shows it, and the test fails below.
      await Promise.race([
        contendedCount(children, PROCESSES - 1),
        endpoint.secondRequest,
      ]);
      endpoint.release();

      const outcomes = await Promise.all(children.map((c) => c.outcome));
      // One process holds the lock and does not wait. All others report that they waited.
      const results = outcomes.map((line) => line.replace(/^done /, ""));
      assert.strictEqual(
        endpoint.requests.length,
        1,
        `requests: ${endpoint.requests.length}`,
      );
      for (const outcome of outcomes) {
        assert.ok(outcome.startsWith("done "), outcome);
      }
      assert.strictEqual(
        new Set(results).size,
        1,
        `results differ: ${results.join(" | ")}`,
      );
      assert.strictEqual(JSON.parse(results[0] ?? "{}").accessToken, FRESH);
      const stored = readLogin({ tokenDir }, ownerOf(KEY).hash);
      assert.ok(stored.kind === "ok");
      assert.strictEqual(stored.file.tokens.refreshToken, "refresh-rotated");
    } finally {
      for (const c of children) c.process.kill();
      endpoint.server.closeAllConnections();
      endpoint.server.close();
    }
  });
});

/**
 * A child process for the test of the parallel refresh. It runs `getAccessTokenCore` against the
 * real source and the real file system. Arguments: the token directory and the key.
 *
 * It writes one line for each step: `ready`, then (after `go` on stdin) `contended` when it
 * finds the lock taken, then `done <json>` or `failed <json>`.
 */
import { createInterface } from "node:readline";
import { isAuthError, toAuthErrorData } from "../../src/errors.ts";
import { getAccessTokenCore } from "../../src/services/get-access-token.ts";

const [tokenDir, key] = process.argv.slice(2) as [string, string];
const send = (line: string) => process.stdout.write(`${line}\n`);

async function run(): Promise<void> {
  try {
    const result = await getAccessTokenCore(
      { key, targetUrl: "http://localhost" },
      // The same list as `STORED_ALLOWED_HOSTS`. This child process does not load the test helpers.
      { tokenDir, allowedHosts: { "https://idp.example.com": ["localhost"] } },
      {
        lockPollMs: 5,
        lockTimeoutMs: 20_000,
        onLockContended: () => send("contended"),
      },
    );
    send(`done ${JSON.stringify(result)}`);
  } catch (error) {
    const data = isAuthError(error)
      ? toAuthErrorData(error)
      : { message: String(error) };
    send(`failed ${JSON.stringify(data)}`);
  }
}

const lines = createInterface({ input: process.stdin });
lines.once("line", () => {
  lines.close();
  run();
});
send("ready");

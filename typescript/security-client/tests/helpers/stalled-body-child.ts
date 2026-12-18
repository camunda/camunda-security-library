/**
 * A child process for the test of the time limit of a body read. The fetch gives the headers at
 * once and then a body that never sends a byte. Nothing else holds the event loop, so the process
 * ends silently if the package does not keep the loop alive until the body is read.
 */
import { postForm, readLimitedText } from "../../src/internal/http.ts";

const stalled = (() =>
  Promise.resolve(
    new Response(new ReadableStream<Uint8Array>({})),
  )) as typeof fetch;

const answer = await postForm(
  "https://x.example/token",
  {},
  { fetch: stalled },
  100,
);
try {
  await readLimitedText(answer.response, answer.signal);
  process.stdout.write("resolved\n");
} catch (error) {
  process.stdout.write(`rejected ${(error as Error).name}\n`);
}

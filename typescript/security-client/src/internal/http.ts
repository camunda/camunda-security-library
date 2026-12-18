/**
 * Small requests with a size limit and a time limit: a form POST for the token and revocation
 * endpoints, and a GET of a JSON document.
 */
import type { AuthContext } from "../context.ts";
import { throwIfAborted } from "./abort.ts";
import { safeCause } from "./plain.ts";

/**
 * The time limit of one request to the IdP. A holder of a lock sends at most one request, so it
 * holds the lock a little longer than this limit. `staleLockMs` is longer by a safe margin.
 */
export const REQUEST_TIMEOUT_MS = 10_000;

/** The largest answer that the package reads: a token response, or a discovery or OpenID document. */
export const MAX_BODY_BYTES = 1024 * 1024;

export interface FormAnswer {
  response: Response;
  /**
   * Fires on the time limit only. A cancel by the host ends the request until the answer has
   * arrived, and no longer after that. Use this signal for the read of the body, so that a cancel
   * by the host cannot cut off an answer that holds a rotated refresh token. A caller that must
   * not cancel the request at all passes no host signal to {@link postForm}.
   */
  signal: AbortSignal;
}

/**
 * The timers that keep the event loop alive for the answers that the package has not read yet. The
 * read of the body ({@link readLimitedText}) or {@link discard} clears the timer of its answer.
 */
const KEEP_ALIVE = new WeakMap<Response, () => void>();

function releaseLoop(response: Response): void {
  KEEP_ALIVE.get(response)?.();
  KEEP_ALIVE.delete(response);
}

/**
 * Wait for the answer of `fetch`, or for `signal`. A `fetch` that ignores the signal cannot hang
 * the call. If the answer arrives late, the function drops it.
 */
async function raceWithSignal(
  pending: Promise<Response>,
  signal: AbortSignal,
): Promise<Response> {
  let onAbort: (() => void) | undefined;
  const aborted = new Promise<never>((_, reject) => {
    onAbort = () => reject(signal.reason);
    if (signal.aborted) {
      onAbort();
    } else {
      signal.addEventListener("abort", onAbort, { once: true });
    }
  });
  try {
    return await Promise.race([pending, aborted]);
  } catch (error) {
    // The race failed, so nobody reads a late answer. A response that wins the race stays whole,
    // even when the signal fires in the same turn.
    pending.then(discard, () => undefined);
    throw error;
  } finally {
    if (onAbort) {
      signal.removeEventListener("abort", onAbort);
    }
  }
}

/** An array value gives one parameter for each element, as RFC 8707 does for `resource`. */
function encodeForm(form: Record<string, string | string[]>): string {
  const params = new URLSearchParams();
  for (const [name, value] of Object.entries(form)) {
    for (const v of Array.isArray(value) ? value : [value]) {
      params.append(name, v);
    }
  }
  return params.toString();
}

/**
 * Send one request with a time limit. A redirect is an error, because it could send the request
 * to another host. The request gets no `Authorization` header (the client is public). A `fetch`
 * that ignores its signal cannot hang the call.
 */
async function fetchBounded(
  url: string,
  init: Pick<RequestInit, "method" | "headers" | "body">,
  ctx: Pick<AuthContext, "fetch" | "signal">,
  timeoutMs: number,
): Promise<FormAnswer> {
  const timeout = AbortSignal.timeout(timeoutMs);
  const host = new AbortController();
  const onHost = () => host.abort(ctx.signal?.reason);
  if (ctx.signal?.aborted) {
    onHost();
  }
  ctx.signal?.addEventListener("abort", onHost, { once: true });
  const request = AbortSignal.any([host.signal, timeout]);
  const doFetch = ctx.fetch ?? globalThis.fetch;
  // `AbortSignal.timeout` does not keep the event loop alive. A `fetch` that ignores its signal,
  // or a body that stalls, would then leave the call pending when the loop runs empty. This timer
  // keeps the loop alive until the call fails, or until the body is read or discarded.
  const keepAlive = setTimeout(() => undefined, timeoutMs);
  let answered = false;
  try {
    const response = await raceWithSignal(
      doFetch(url, { ...init, redirect: "error", signal: request }),
      request,
    );
    KEEP_ALIVE.set(response, () => clearTimeout(keepAlive));
    answered = true;
    return { response, signal: timeout };
  } finally {
    if (!answered) {
      clearTimeout(keepAlive);
    }
    ctx.signal?.removeEventListener("abort", onHost);
  }
}

/** Send a form. See {@link fetchBounded}. */
export function postForm(
  url: string,
  form: Record<string, string | string[]>,
  ctx: Pick<AuthContext, "fetch" | "signal">,
  timeoutMs: number,
): Promise<FormAnswer> {
  return fetchBounded(
    url,
    {
      method: "POST",
      headers: {
        accept: "application/json",
        "content-type": "application/x-www-form-urlencoded",
      },
      body: encodeForm(form),
    },
    ctx,
    timeoutMs,
  );
}

/**
 * Free the connection of an answer that the package does not read. The cancel starts but nothing
 * waits for it: the cancel of one branch of a tee waits for the other branch, so it can never
 * settle.
 */
export function discard(response: Response): void {
  releaseLoop(response);
  // The answer is dropped. A failed cancel changes nothing for the caller.
  response.body?.cancel().catch(() => undefined);
}

/** The text of a body. `cutOff` is true when the signal fired before the stream ended. */
export interface LimitedBody {
  /** `undefined` when the body is too large. */
  text: string | undefined;
  cutOff: boolean;
}

async function readChunks(
  reader: ReadableStreamDefaultReader<Uint8Array>,
  signal: AbortSignal | undefined,
): Promise<LimitedBody> {
  const fired = () => signal?.aborted === true;
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    let chunk: Awaited<ReturnType<typeof reader.read>>;
    try {
      chunk = await reader.read();
    } catch (error) {
      // A `fetch` can fail the stream when the time limit or a cancel fires. The bytes so far can
      // be a complete answer, so the caller decides. A failure with no signal is an error.
      if (!fired()) {
        throw error;
      }
      break;
    }
    const { done, value } = chunk;
    if (done) {
      break;
    }
    size += value.byteLength;
    if (size > MAX_BODY_BYTES) {
      reader.cancel().catch(() => undefined);
      return { text: undefined, cutOff: false };
    }
    chunks.push(value);
  }
  // A cancel of the reader ends a pending read with `done`. The bytes so far can be incomplete.
  return {
    // TextDecoder strips a leading byte-order mark, like Response.json().
    text: new TextDecoder("utf-8").decode(Buffer.concat(chunks)),
    cutOff: fired(),
  };
}

/**
 * Read the body up to {@link MAX_BODY_BYTES}. A fired signal cancels the reader, so a stream that
 * ignores the signal cannot hang the call. The function then returns the bytes so far with
 * `cutOff` set, so the caller decides if they are enough. The same holds when the stream fails
 * after `signal` fired. It throws when the stream fails with no signal fired.
 */
export async function readLimitedBody(
  response: Response,
  signal: AbortSignal | undefined,
): Promise<LimitedBody> {
  const declared = Number(response.headers.get("content-length"));
  if (declared > MAX_BODY_BYTES) {
    discard(response);
    return { text: undefined, cutOff: false };
  }
  const reader = response.body?.getReader();
  if (!reader) {
    releaseLoop(response);
    return { text: "", cutOff: false };
  }
  const onAbort = () => {
    reader.cancel().catch(() => undefined);
  };
  signal?.addEventListener("abort", onAbort, { once: true });
  try {
    if (signal?.aborted) {
      onAbort();
    }
    return await readChunks(reader, signal);
  } finally {
    signal?.removeEventListener("abort", onAbort);
    releaseLoop(response);
  }
}

/**
 * Read the body up to {@link MAX_BODY_BYTES}. It returns `undefined` for a body that is too large.
 * The function throws the reason of the signal when the signal fired before the stream ended, even
 * when the bytes so far look complete. It also throws when the stream fails.
 */
export async function readLimitedText(
  response: Response,
  signal: AbortSignal | undefined,
): Promise<string | undefined> {
  const body = await readLimitedBody(response, signal);
  if (body.cutOff) {
    signal?.throwIfAborted();
  }
  return body.text;
}

/** Why {@link getJson} could not give a document. `cause` is a safe summary, never the raw error. */
export type JsonFailure =
  | { kind: "request"; cause: Error }
  | { kind: "status"; status: number }
  | { kind: "unreadable"; status: number; cause: Error }
  | { kind: "too-large"; status: number }
  | { kind: "not-json"; status: number };

async function readJsonText(
  response: Response,
  signal: AbortSignal,
  host: AbortSignal | undefined,
  fail: (failure: JsonFailure) => Error,
): Promise<string> {
  let text: string | undefined;
  try {
    text = await readLimitedText(response, signal);
  } catch (cause) {
    throwIfAborted(host);
    throw fail({
      kind: "unreadable",
      status: response.status,
      cause: safeCause(cause),
    });
  }
  throwIfAborted(host);
  if (text === undefined) {
    throw fail({ kind: "too-large", status: response.status });
  }
  return text;
}

/**
 * Get a JSON document, with the status of the answer. The request has no `Authorization` header
 * and no redirect. The body has a size limit and the time limit. The function throws `aborted` when the host signal fires, in
 * every step, before it reports another failure. Any other failure goes through `fail`, which
 * returns the error that the caller wants. The response text never reaches `fail`, because the
 * message of a JSON error can hold a part of it.
 */
export async function getJson(
  url: string,
  ctx: Pick<AuthContext, "fetch" | "signal">,
  timeoutMs: number,
  fail: (failure: JsonFailure) => Error,
): Promise<{ body: unknown; status: number }> {
  throwIfAborted(ctx.signal);
  let answer: FormAnswer;
  try {
    answer = await fetchBounded(
      url,
      { headers: { accept: "application/json" } },
      ctx,
      timeoutMs,
    );
  } catch (cause) {
    throwIfAborted(ctx.signal);
    throw fail({ kind: "request", cause: safeCause(cause) });
  }
  const { response } = answer;
  if (!response.ok || ctx.signal?.aborted) {
    discard(response);
    throwIfAborted(ctx.signal);
    throw fail({ kind: "status", status: response.status });
  }
  const signal = ctx.signal
    ? AbortSignal.any([ctx.signal, answer.signal])
    : answer.signal;
  const text = await readJsonText(response, signal, ctx.signal, fail);
  // A cancel can come after the body read checked the signal and before this step resumes.
  throwIfAborted(ctx.signal);
  try {
    return { body: JSON.parse(text), status: response.status };
  } catch {
    throw fail({ kind: "not-json", status: response.status });
  }
}

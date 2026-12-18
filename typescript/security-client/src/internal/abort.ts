/** Helpers for the cancel of a call by the host (`ctx.signal`). */
import { AuthError, type AuthErrorDetails } from "../errors.ts";
import { safeCause } from "./plain.ts";

/**
 * The error for a cancel. The reason of the host is not copied: a host `fetch` wrapper can abort
 * with an error that holds the request data. `safeCause` keeps a fixed name, for example
 * `AbortError` or `TimeoutError`.
 */
export const aborted = (
  cause?: unknown,
  details: AuthErrorDetails["aborted"] = {},
): AuthError<"aborted"> =>
  new AuthError(
    "aborted",
    "The call was cancelled.",
    details,
    cause === undefined ? undefined : { cause: safeCause(cause) },
  );

export function throwIfAborted(
  signal: AbortSignal | undefined,
  details?: AuthErrorDetails["aborted"],
): void {
  if (signal?.aborted) {
    throw aborted(signal.reason, details);
  }
}

/** Wait for `ms` milliseconds. It rejects with `aborted` when the signal fires. */
export function sleep(
  ms: number,
  signal: AbortSignal | undefined,
): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(aborted(signal.reason));
      return;
    }
    const onAbort = () => {
      clearTimeout(timer);
      reject(aborted(signal?.reason));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

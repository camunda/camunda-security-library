/** Helpers for the cancel of a call by the host (`ctx.signal`). */
import { AuthError } from "../errors.ts";

export const aborted = (cause?: unknown): AuthError<"aborted"> =>
  new AuthError("aborted", "The call was cancelled.", {}, { cause });

export function throwIfAborted(signal: AbortSignal | undefined): void {
  if (signal?.aborted) {
    throw aborted(signal.reason);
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

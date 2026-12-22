import type { AuthContext, AuthEvent } from "../context.ts";

/**
 * Send an event to the host. A callback of the host that fails must not break a call that holds
 * a lock or has rotated a refresh token. So the function drops an error that the callback throws.
 * The type of the callback allows an `async` function. If the callback returns a promise, the
 * function also drops the rejection. Without this, Node.js ends the process of the host.
 */
export function emit(
  ctx: Pick<AuthContext, "onEvent">,
  event: AuthEvent,
): void {
  try {
    const result: unknown = ctx.onEvent?.(event);
    dropRejection(result);
  } catch {
    // The host owns the callback. Its failure is not a failure of the call.
  }
}

function dropRejection(result: unknown): void {
  if (typeof result !== "object" && typeof result !== "function") {
    return;
  }
  if (result === null) {
    return;
  }
  const then = (result as { then?: unknown }).then;
  if (typeof then === "function") {
    // `then` of a foreign thenable can throw. The caller of this function catches that.
    then.call(result, undefined, () => undefined);
  }
}

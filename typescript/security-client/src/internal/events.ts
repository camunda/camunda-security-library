import type { AuthContext, AuthEvent } from "../context.ts";

/**
 * Send an event to the host. A callback of the host that throws must not break a call that holds
 * a lock or has rotated a refresh token, so the function drops the error of the callback.
 */
export function emit(
  ctx: Pick<AuthContext, "onEvent">,
  event: AuthEvent,
): void {
  try {
    ctx.onEvent?.(event);
  } catch {
    // The host owns the callback. Its failure is not a failure of the call.
  }
}

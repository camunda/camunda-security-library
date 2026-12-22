import { isAuthError, toAuthErrorData } from "../../src/errors.ts";

/** Everything that an error shows: its fields, its plain data and its whole chain of causes. */
export function chainDump(error: unknown): string {
  const seen: unknown[] = [];
  for (let e = error, i = 0; e !== undefined && i < 20; i++) {
    const own = e as Error;
    seen.push(own.name, own.message, own.stack, Object.entries(own));
    if (isAuthError(e)) {
      seen.push(toAuthErrorData(e));
    }
    e = own.cause;
  }
  return JSON.stringify(seen, (_k, v) => (v instanceof Error ? String(v) : v));
}

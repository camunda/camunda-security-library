import { fileHashOf } from "../../src/store/key.ts";

export { fileHashOf };
export const tokenFileNameOf = (key: string): string =>
  `${fileHashOf(key)}.json`;

/** PKCE (RFC 7636) with the method `S256`, and the random values of a login. */
import { createHash, randomBytes } from "node:crypto";

export interface Pkce {
  verifier: string;
  challenge: string;
}

/** A random text of 256 bits in base64url, for the verifier and the state. */
export const randomToken = (): string => randomBytes(32).toString("base64url");

export function createPkce(): Pkce {
  const verifier = randomToken();
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  return { verifier, challenge };
}

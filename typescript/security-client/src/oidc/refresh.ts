/** The refresh at the token endpoint. See ADR-0060, decisions D4 and D6. */
import type { AuthContext } from "../context.ts";
import { AuthError } from "../errors.ts";
import { throwIfAborted } from "../internal/abort.ts";
import { discard, postForm, readLimitedBody } from "../internal/http.ts";
import { isPlain, safeCause } from "../internal/plain.ts";
import type { TokenFile } from "../store/schema.ts";
import { expiryOf } from "./expiry.ts";
import { oauthErrorOf } from "./oauth-error.ts";

export interface RefreshedTokens {
  accessToken: string;
  /** Epoch milliseconds. */
  expiresAt: number;
  /** Epoch milliseconds: the time that the expiry is counted from. */
  obtainedAt: number;
  /** Only when the IdP sends a new one. */
  refreshToken?: string;
  idToken?: string;
  /**
   * Set when the answer was complete and valid, but the stream did not end before the time limit.
   * The caller stores the tokens first, because the answer can hold a rotated refresh token, and
   * then throws this error.
   */
  lateFailure?: AuthError<"refresh-failed">;
}

type RefreshContext = Pick<AuthContext, "fetch" | "signal" | "now">;

const refreshFailed = (
  key: string,
  message: string,
  status?: number,
  cause?: unknown,
): AuthError<"refresh-failed"> =>
  new AuthError(
    "refresh-failed",
    message,
    { key, ...(status === undefined ? {} : { status }) },
    // The raw cause of a host `fetch` or of a stream can hold the refresh token.
    cause === undefined ? undefined : { cause: safeCause(cause) },
  );

const cutOffError = (
  key: string,
  status: number,
): AuthError<"refresh-failed"> =>
  refreshFailed(
    key,
    "The answer of the token endpoint did not end before the time limit.",
    status,
  );

/**
 * Read the JSON body. A body that is not JSON gives `undefined`. A body that cannot be read, or
 * that is too large, gives `refresh-failed`. `cutOff` is true when the time limit or a cancel
 * ended the read early. The body is then what was read so far.
 */
async function readJson(
  response: Response,
  signal: AbortSignal | undefined,
  key: string,
): Promise<{ body: unknown; cutOff: boolean }> {
  let read: Awaited<ReturnType<typeof readLimitedBody>>;
  try {
    read = await readLimitedBody(response, signal);
  } catch (cause) {
    throw refreshFailed(
      key,
      "The answer of the token endpoint cannot be read.",
      response.status,
      cause,
    );
  }
  if (read.text === undefined) {
    throw refreshFailed(
      key,
      "The answer of the token endpoint is too large.",
      response.status,
    );
  }
  try {
    return { body: JSON.parse(read.text), cutOff: read.cutOff };
  } catch {
    // No cause: the message of a JSON error holds a part of the response text.
    return { body: undefined, cutOff: read.cutOff };
  }
}

/** Make the tokens of a 2xx answer, or fail with `refresh-failed`. */
function readTokens(
  body: unknown,
  status: number,
  key: string,
  now: number,
): RefreshedTokens {
  const invalid = () =>
    refreshFailed(
      key,
      "The token endpoint answered with data that is not a token response.",
      status,
    );
  if (!isPlain(body)) {
    throw invalid();
  }
  const access = body.access_token;
  const type = body.token_type;
  const expiresAt =
    typeof access === "string" && access !== ""
      ? expiryOf(body.expires_in, access, now)
      : undefined;
  if (
    typeof access !== "string" ||
    expiresAt === undefined ||
    (type !== undefined &&
      (typeof type !== "string" || type.toLowerCase() !== "bearer"))
  ) {
    throw invalid();
  }
  const refresh = body.refresh_token;
  const id = body.id_token;
  if (
    !(refresh === undefined || typeof refresh === "string") ||
    !(id === undefined || typeof id === "string")
  ) {
    throw invalid();
  }
  return {
    accessToken: access,
    expiresAt,
    obtainedAt: now,
    ...(refresh ? { refreshToken: refresh } : {}),
    ...(id ? { idToken: id } : {}),
  };
}

/**
 * A 4xx answer with an OAuth error means that the login is gone. Any other 4xx answer does not.
 * An answer outside 4xx (a redirect, which the package does not follow) never does.
 */
function rejection(body: unknown, key: string, status: number): AuthError {
  const error = isPlain(body) ? body.error : undefined;
  const clientError = status >= 400 && status < 500;
  if (!clientError || typeof error !== "string" || error === "") {
    return refreshFailed(
      key,
      `The token endpoint answered with the status ${status}.`,
      status,
    );
  }
  // Only a fixed OAuth label reaches `details`. Any other text of the IdP is dropped.
  const label = oauthErrorOf(error);
  return new AuthError(
    "login-required",
    `The IdP rejected the refresh with the status ${status}. Log in again.`,
    {
      key,
      reason: "refresh-rejected",
      ...(label === undefined ? {} : { error: label }),
    },
  );
}

/**
 * Exchange the refresh token for new tokens. The client is public: the request has the client ID
 * and no secret.
 *
 * The host signal is checked before the send. After the send, it does not cancel the request:
 * only the time limit `timeoutMs` bounds it. A cancel by the host during the request takes effect
 * when the request ends, so after at most `timeoutMs`. The caller stores the tokens of a 2xx
 * answer first, and then fails with `aborted`. The cost is a wait of up to `timeoutMs` for the
 * cancel. The gain is that a cancel cannot lose the rotated refresh token.
 *
 * Residual risk: if the time limit fires in the same turn as a complete answer, the rotated
 * refresh token can be lost. The effect is one extra login, as for a time limit just before the
 * headers arrive.
 *
 * @throws AuthError `refresh-failed`, `login-required` or `aborted`.
 */
export async function refreshTokens(
  login: TokenFile,
  refreshToken: string,
  ctx: RefreshContext,
  timeoutMs: number,
): Promise<RefreshedTokens> {
  const key = login.key;
  throwIfAborted(ctx.signal);
  // The time of issue is the time before the request. A slow answer must not make the token look
  // valid longer than it is.
  const sentAt = (ctx.now ?? Date.now)();
  let answer: Awaited<ReturnType<typeof postForm>>;
  try {
    answer = await postForm(
      login.tokenEndpoint,
      {
        grant_type: "refresh_token",
        refresh_token: refreshToken,
        client_id: login.clientId,
      },
      // The host signal does not cancel the request. Only the time limit bounds it. The caller
      // checks the host signal again when the request has ended.
      { fetch: ctx.fetch },
      timeoutMs,
    );
  } catch (cause) {
    throwIfAborted(ctx.signal);
    throw refreshFailed(
      key,
      "The request to the token endpoint failed.",
      undefined,
      cause,
    );
  }
  const { status } = answer.response;
  if (status >= 500 || status === 429) {
    // The status decides first, whatever the body says.
    discard(answer.response);
    throwIfAborted(ctx.signal);
    throw refreshFailed(
      key,
      `The token endpoint answered with the status ${status}.`,
      status,
    );
  }
  if (status >= 200 && status < 300) {
    // A cancel by the host does not cut off this read. The answer can hold a rotated refresh
    // token, and the caller must store it. The caller checks for the cancel after the write. A
    // complete answer that the time limit cut off is stored first too.
    try {
      const { body, cutOff } = await readJson(
        answer.response,
        answer.signal,
        key,
      );
      const tokens = readTokens(body, status, key, sentAt);
      return cutOff
        ? { ...tokens, lateFailure: cutOffError(key, status) }
        : tokens;
    } catch (error) {
      // No tokens can be stored, so a cancel by the host decides.
      throwIfAborted(ctx.signal);
      throw error;
    }
  }
  const { body, cutOff } = await readJson(
    answer.response,
    answer.signal,
    key,
  ).catch((error: unknown) => {
    throwIfAborted(ctx.signal);
    throw error;
  });
  throwIfAborted(ctx.signal);
  if (cutOff) {
    throw cutOffError(key, status);
  }
  throw rejection(body, key, status);
}

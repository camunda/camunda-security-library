/** The code exchange at the token endpoint. See ADR-0060, error `idp-request-failed`. */
import type { AuthContext } from "../context.ts";
import { AuthError } from "../errors.ts";
import { throwIfAborted } from "../internal/abort.ts";
import { discard, postForm, readLimitedText } from "../internal/http.ts";
import { isPlain, safeCause } from "../internal/plain.ts";
import { oauthErrorOf } from "./oauth-error.ts";
import { type ParsedTokens, parseTokenResponse } from "./token-response.ts";

export type ExchangedTokens = ParsedTokens;

export interface CodeExchange {
  tokenEndpoint: string;
  clientId: string;
  code: string;
  verifier: string;
  redirectUri: string;
  /** The `resource` of the request parameters, if any (RFC 8707). */
  resource?: string | string[];
}

type ExchangeContext = Pick<AuthContext, "fetch" | "signal" | "now">;

const failed = (
  message: string,
  status?: number,
  error?: string,
  cause?: unknown,
): AuthError<"idp-request-failed"> =>
  new AuthError(
    "idp-request-failed",
    message,
    {
      step: "code-exchange",
      ...(status === undefined ? {} : { status }),
      ...(error === undefined ? {} : { error }),
    },
    // A host error can hold the request data, so only a safe summary stays.
    cause === undefined ? undefined : { cause: safeCause(cause) },
  );

async function readBody(
  response: Response,
  signal: AbortSignal,
  ctx: ExchangeContext,
): Promise<unknown> {
  let text: string | undefined;
  try {
    text = await readLimitedText(response, signal);
  } catch (cause) {
    throwIfAborted(ctx.signal);
    throw failed(
      "The answer of the token endpoint cannot be read.",
      response.status,
      undefined,
      cause,
    );
  }
  if (text === undefined) {
    // A declared size above the limit gives no read, so a cancel is not seen by the read.
    throwIfAborted(ctx.signal);
    throw failed(
      "The answer of the token endpoint is too large.",
      response.status,
    );
  }
  try {
    return JSON.parse(text);
  } catch {
    // No cause: the message of a JSON error holds a part of the response text.
    return undefined;
  }
}

function readTokens(
  body: unknown,
  status: number,
  now: number,
): ExchangedTokens {
  const tokens = parseTokenResponse(body, now);
  if (tokens === undefined) {
    throw failed(
      "The token endpoint answered with data that is not a token response.",
      status,
    );
  }
  return tokens;
}

/**
 * Exchange the code for tokens. The client is public: the request has the client ID, the PKCE
 * verifier and no secret. `resource` goes on this request only, as RFC 8707 asks. The refresh
 * sends no parameters.
 *
 * @throws AuthError `idp-request-failed` or `aborted`.
 */
export async function exchangeCode(
  exchange: CodeExchange,
  ctx: ExchangeContext,
  timeoutMs: number,
): Promise<ExchangedTokens> {
  throwIfAborted(ctx.signal);
  // The time of issue is the time before the request. A slow answer must not make the token look
  // valid longer than it is.
  const sentAt = (ctx.now ?? Date.now)();
  let answer: Awaited<ReturnType<typeof postForm>>;
  try {
    answer = await postForm(
      exchange.tokenEndpoint,
      {
        grant_type: "authorization_code",
        code: exchange.code,
        redirect_uri: exchange.redirectUri,
        client_id: exchange.clientId,
        code_verifier: exchange.verifier,
        ...(exchange.resource === undefined
          ? {}
          : { resource: exchange.resource }),
      },
      ctx,
      timeoutMs,
    );
  } catch (cause) {
    throwIfAborted(ctx.signal);
    throw failed(
      "The request to the token endpoint failed.",
      undefined,
      undefined,
      cause,
    );
  }
  const { response } = answer;
  // postForm stops the cancel of the host after the headers. The body read must still see it.
  const readSignal = ctx.signal
    ? AbortSignal.any([ctx.signal, answer.signal])
    : answer.signal;
  if (response.status >= 200 && response.status < 300) {
    const body = await readBody(response, readSignal, ctx);
    throwIfAborted(ctx.signal);
    return readTokens(body, response.status, sentAt);
  }
  if (response.status >= 500) {
    discard(response);
    // A cancel that came with the answer wins over the error of the IdP.
    throwIfAborted(ctx.signal);
    throw failed(
      `The token endpoint answered with the status ${response.status}.`,
      response.status,
    );
  }
  const body = await readBody(response, readSignal, ctx);
  throwIfAborted(ctx.signal);
  const error = isPlain(body) ? body.error : undefined;
  throw failed(
    `The token endpoint answered with the status ${response.status}.`,
    response.status,
    oauthErrorOf(error),
  );
}

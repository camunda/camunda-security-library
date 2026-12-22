/**
 * The loopback listener of the login (RFC 8252, section 7.3). It listens on `127.0.0.1` only and
 * serves the path `/callback`. It accepts one callback with the `state` that the client sent.
 */

import { timingSafeEqual } from "node:crypto";
import {
  createServer,
  type IncomingMessage,
  type RequestListener,
  type Server,
  type ServerResponse,
} from "node:http";
import { AuthError } from "../errors.ts";
import { plainText, safeCause } from "../internal/plain.ts";
import { oauthErrorOf } from "../oidc/oauth-error.ts";
import { ERROR_PAGE, NOT_FOUND_PAGE, SUCCESS_PAGE } from "./pages.ts";

export const LOOPBACK_ADDRESS = "127.0.0.1";
export const CALLBACK_PATH = "/callback";
/** The ports of the built-in range. They have no IANA assignment and are outside the ephemeral ranges. */
export const DEFAULT_PORTS: readonly number[] = [
  28160, 28161, 28162, 28163, 28164,
];

/** The part of the redirect that the login needs. The values are from the IdP: they are data. */
export type CallbackResult =
  | { kind: "code"; code: string; iss?: string }
  | { kind: "error"; error: string; errorDescription?: string };

export interface LoopbackListener {
  port: number;
  redirectUri: string;
  /** Settles once, with the first callback that has the right `state`. It never rejects. */
  result: Promise<CallbackResult>;
  /**
   * Rejects once with `port-unavailable` when the server fails after the bind, for example when
   * `accept` fails because the process has no free file descriptor. The listener closes itself
   * then. The login must wait on this promise too, or the error would end the host process.
   */
  failure: Promise<never>;
  /**
   * Answers the browser that sent the accepted callback: the success page or the error page. The
   * listener holds that answer until the login knows the outcome. It does nothing after the first
   * call, and also when the callback was an error, which the listener answered at once.
   */
  respond(success: boolean): Promise<void>;
  /**
   * Stops the listener and drops open connections. A held answer gets the error page first. It is
   * safe to call more than once.
   */
  close(): Promise<void>;
}

const sameText = (a: string, b: string): boolean => {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
};

function respond(res: ServerResponse, status: number, html: string): void {
  res.writeHead(status, {
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store",
    // The URL holds the code.
    "referrer-policy": "no-referrer",
    connection: "close",
  });
  res.end(html);
}

/** Read the callback. `undefined` means that the request is not a callback for this login. */
function readCallback(
  req: IncomingMessage,
  state: string,
): CallbackResult | undefined {
  let url: URL;
  try {
    url = new URL(req.url ?? "/", `http://${LOOPBACK_ADDRESS}`);
  } catch {
    // A request target such as `//` is not a URL. Any local process can send one, so it must not
    // throw out of the request handler.
    return undefined;
  }
  if (url.pathname !== CALLBACK_PATH || req.method !== "GET") {
    return undefined;
  }
  const given = url.searchParams.get("state");
  if (given === null || !sameText(given, state)) {
    return undefined;
  }
  const error = url.searchParams.get("error");
  if (error !== null) {
    const description = url.searchParams.get("error_description");
    return {
      kind: "error",
      // `details.error` is a required text. An unknown label becomes an empty text.
      error: oauthErrorOf(error) ?? "",
      ...(description === null
        ? {}
        : { errorDescription: plainText(description) }),
    };
  }
  const code = url.searchParams.get("code");
  if (code === null || code === "") {
    return { kind: "error", error: "invalid_request" };
  }
  // RFC 9207: the issuer that sent the code. The login checks it before the code exchange.
  const iss = url.searchParams.get("iss");
  return iss === null ? { kind: "code", code } : { kind: "code", code, iss };
}

function listen(server: Server, port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const onError = () => resolve(false);
    server.once("error", onError);
    try {
      server.listen(port, LOOPBACK_ADDRESS, () => {
        server.off("error", onError);
        resolve(true);
      });
    } catch {
      // A port that is not valid throws at once. No port is free then.
      resolve(false);
    }
  });
}

/**
 * Listen on the first free port of `ports`, in order.
 *
 * @returns the listener, or `undefined` when no port is free.
 */
export async function startListener(
  ports: readonly number[],
  state: string,
  makeServer: (handler: RequestListener) => Server = createServer,
): Promise<LoopbackListener | undefined> {
  let settle!: (result: CallbackResult) => void;
  const result = new Promise<CallbackResult>((resolve) => {
    settle = resolve;
  });
  let accepted = false;
  /** The answer to the accepted callback of a code. It waits for the outcome of the login. */
  let held: ServerResponse | undefined;
  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    const callback = accepted ? undefined : readCallback(req, state);
    if (callback === undefined) {
      // A wrong path, a wrong state or a second call. The login goes on.
      respond(res, accepted ? 410 : 404, NOT_FOUND_PAGE);
      return;
    }
    accepted = true;
    if (callback.kind === "code") {
      held = res;
    } else {
      respond(res, 400, ERROR_PAGE);
    }
    settle(callback);
  };
  const answer = (success: boolean): Promise<void> => {
    const res = held;
    held = undefined;
    if (res === undefined) {
      return Promise.resolve();
    }
    if (res.closed || res.destroyed) {
      // The browser closed the connection. The `close` event is gone, so waiting for it would
      // never end, and the login would keep the port bound.
      return Promise.resolve();
    }
    return new Promise((resolve) => {
      res.once("close", resolve);
      respond(res, success ? 200 : 400, success ? SUCCESS_PAGE : ERROR_PAGE);
    });
  };
  for (const port of ports) {
    const server = makeServer(handler);
    if (await listen(server, port)) {
      const address = server.address();
      const bound =
        typeof address === "object" && address ? address.port : port;
      let fail!: (error: AuthError<"port-unavailable">) => void;
      const failure = new Promise<never>((_, reject) => {
        fail = reject;
      });
      // The login can end before it reads `failure`. That is not an unhandled rejection.
      failure.catch(() => undefined);
      // The bind removed the listener of `listen`. A server without an `error` listener would
      // end the process on the first error.
      server.on("error", (cause) => {
        fail(
          new AuthError(
            "port-unavailable",
            "The loopback listener failed after it started.",
            { ports: [bound] },
            { cause: safeCause(cause) },
          ),
        );
        server.close();
        server.closeAllConnections();
      });
      return {
        port: bound,
        failure,
        redirectUri: `http://${LOOPBACK_ADDRESS}:${bound}${CALLBACK_PATH}`,
        result,
        respond: answer,
        close: async () => {
          await answer(false);
          if (!server.listening) {
            return;
          }
          await new Promise<void>((resolve) => {
            server.close(() => resolve());
            server.closeAllConnections();
          });
        },
      };
    }
    server.close();
  }
  return undefined;
}

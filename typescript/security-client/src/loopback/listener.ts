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
import {
  alreadyHandledPage,
  CONTENT_SECURITY_POLICY,
  cancelPage,
  failurePage,
  genericFailurePage,
  notFoundPage,
  successPage,
} from "./pages.ts";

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

/**
 * What the login tells the browser at its end. The values are for display. The listener escapes
 * them. The component is an origin, and the user is a name. A reason is one plain sentence.
 */
export type LoginOutcome =
  | { ok: true; component?: string; user?: string }
  | { ok: false; reason?: string };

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
   * Answers the browser that sent the accepted callback: the success page or the failure page,
   * with the details of the outcome. The listener holds that answer until the login knows the
   * outcome. It does nothing after the first call, and also when the callback was an error, which
   * the listener answered at once.
   */
  respond(outcome: LoginOutcome): Promise<void>;
  /**
   * Stops the listener and drops open connections. A held answer gets the failure page first. It
   * is safe to call more than once.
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
    "content-security-policy": CONTENT_SECURITY_POLICY,
    "x-content-type-options": "nosniff",
    // A fallback of `frame-ancestors` for old browsers.
    "x-frame-options": "DENY",
    connection: "close",
  });
  res.end(html);
}

/**
 * What a request is. `not-found` is a request for any other address. `bad-state` is a request for
 * the callback with a `state` that is wrong or missing: it is not from this login, so the listener
 * shows nothing of its content. `no-code` is a callback with the right `state` and no code. The
 * login sees it as the error `invalid_request`, and the page says what is missing.
 */
type Read = CallbackResult | "not-found" | "bad-state" | "no-code";

/** Read the callback. */
function readCallback(req: IncomingMessage, state: string): Read {
  let url: URL;
  try {
    url = new URL(req.url ?? "/", `http://${LOOPBACK_ADDRESS}`);
  } catch {
    // A request target such as `//` is not a URL. Any local process can send one, so it must not
    // throw out of the request handler.
    return "not-found";
  }
  if (url.pathname !== CALLBACK_PATH || req.method !== "GET") {
    return "not-found";
  }
  const given = url.searchParams.get("state");
  if (given === null || !sameText(given, state)) {
    return "bad-state";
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
    return "no-code";
  }
  // RFC 9207: the issuer that sent the code. The login checks it before the code exchange.
  const iss = url.searchParams.get("iss");
  return iss === null ? { kind: "code", code } : { kind: "code", code, iss };
}

const NO_CODE_REASON =
  "The answer from the identity provider had no authorization code.";

/** The page for an error of the IdP. The `state` matched, so the text of the IdP is shown. */
function errorPage(callback: {
  error: string;
  errorDescription?: string;
}): string {
  if (callback.error === "access_denied") {
    return cancelPage();
  }
  return failurePage({
    reason: "The identity provider refused the login.",
    idpMessage: callback.errorDescription,
  });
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
    const callback = readCallback(req, state);
    if (callback === "not-found") {
      respond(res, 404, notFoundPage());
      return;
    }
    if (accepted) {
      // A second call, for example a reload while the login still runs. It is not a failure.
      respond(res, 410, alreadyHandledPage());
      return;
    }
    if (callback === "bad-state") {
      // The page has no text of the request. The login goes on.
      respond(res, 400, genericFailurePage());
      return;
    }
    accepted = true;
    if (callback === "no-code") {
      respond(res, 400, failurePage({ reason: NO_CODE_REASON }));
      settle({ kind: "error", error: "invalid_request" });
      return;
    }
    if (callback.kind === "code") {
      held = res;
    } else {
      respond(res, 400, errorPage(callback));
    }
    settle(callback);
  };
  const answer = (outcome: LoginOutcome): Promise<void> => {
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
      respond(
        res,
        outcome.ok ? 200 : 400,
        outcome.ok ? successPage(outcome) : failurePage(outcome),
      );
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
          await answer({ ok: false });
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

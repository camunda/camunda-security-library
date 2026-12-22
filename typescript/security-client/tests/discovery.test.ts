import assert from "node:assert";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, test } from "node:test";
import { Ajv2020 } from "ajv/dist/2020.js";
import addFormatsModule from "ajv-formats";
import { discoverClient } from "../src/discovery/index.ts";
import {
  type AnyAuthError,
  type AuthErrorCode,
  isAuthError,
} from "../src/errors.ts";
import { MAX_BODY_BYTES } from "../src/internal/http.ts";
import {
  fakeFetch,
  jsonResponse,
  type Responder,
} from "./helpers/fake-fetch.ts";
import { SCHEMAS_DIR } from "./helpers/paths.ts";

const SCHEMA_DIR = join(SCHEMAS_DIR, "camunda-auth", "v1");
const EXAMPLES_DIR = join(SCHEMA_DIR, "examples");
interface ExampleClient {
  id: string;
  name?: string;
  issuer: string;
  client_id: string;
  authorization_request?: Record<string, string | string[]>;
  accepted_audiences?: string[];
}
interface ExampleDoc {
  version: number;
  clients: ExampleClient[];
}
const readJson = (path: string): ExampleDoc =>
  JSON.parse(readFileSync(path, "utf8"));
const example = (name: string): ExampleDoc =>
  readJson(join(EXAMPLES_DIR, `${name}.json`));

const URL_OF_COMPONENT = "https://oc.example.com";
const DISCOVERY_URL = "https://oc.example.com/.well-known/camunda-auth";

const doc = (clients: unknown[], extra: object = {}) => ({
  version: 1,
  clients,
  ...extra,
});
const client = (extra: object = {}) => ({
  id: "a",
  issuer: "https://idp.example.com",
  client_id: "cli",
  ...extra,
});

async function discover(
  responder: Responder,
  input: { url?: string; discoveryClientId?: string } = {},
  signal?: AbortSignal,
) {
  const fake = fakeFetch(responder);
  const promise = discoverClient(
    { url: URL_OF_COMPONENT, ...input },
    { fetch: fake.fetch, signal },
  );
  return { promise, calls: fake.calls };
}

async function rejection(promise: Promise<unknown>): Promise<AnyAuthError> {
  try {
    await promise;
  } catch (error) {
    assert.ok(isAuthError(error), `not an AuthError: ${String(error)}`);
    return error;
  }
  throw new assert.AssertionError({ message: "The promise did not reject." });
}

async function failsWith(
  responder: Responder,
  code: AuthErrorCode,
  input: { url?: string; discoveryClientId?: string } = {},
): Promise<AnyAuthError> {
  const { promise } = await discover(responder, input);
  const error = await rejection(promise);
  assert.strictEqual(error.code, code);
  return error;
}

const answer = (body: unknown) => () => jsonResponse(body);

/** A stream that sends one chunk, then runs `later` on the next pull: during the read. */
const streamWithLater = (
  first: Uint8Array,
  later: (
    stream: ReadableStreamDefaultController<Uint8Array>,
  ) => void | PromiseLike<void>,
) => {
  let pulls = 0;
  return new ReadableStream<Uint8Array>({
    pull(stream) {
      pulls += 1;
      if (pulls === 1) {
        stream.enqueue(first);
        return;
      }
      return later(stream);
    },
  });
};
const bytes = (text: string) => new TextEncoder().encode(text);

describe("discovery: request", () => {
  test("appends the well-known path", async () => {
    const { promise, calls } = await discover(answer(doc([client()])));
    await promise;
    assert.deepStrictEqual(
      calls.map((c) => c.url),
      [DISCOVERY_URL],
    );
  });

  test("removes a trailing slash", async () => {
    const { promise, calls } = await discover(answer(doc([client()])), {
      url: "https://oc.example.com/base/",
    });
    const result = await promise;
    assert.strictEqual(
      calls[0]?.url,
      "https://oc.example.com/base/.well-known/camunda-auth",
    );
    assert.strictEqual(result.componentUrl, "https://oc.example.com/base");
  });

  test("keeps a path without a trailing slash", async () => {
    const { promise, calls } = await discover(answer(doc([client()])), {
      url: "https://oc.example.com/physical-tenants/t1",
    });
    await promise;
    assert.strictEqual(
      calls[0]?.url,
      "https://oc.example.com/physical-tenants/t1/.well-known/camunda-auth",
    );
  });

  test("sends no Authorization header and passes the signal", async () => {
    const controller = new AbortController();
    const { promise, calls } = await discover(
      answer(doc([client()])),
      {},
      controller.signal,
    );
    await promise;
    const headers = new Headers(calls[0]?.init?.headers);
    assert.strictEqual(headers.has("authorization"), false);
    // The request signal also holds the time limit, so it is not the signal of the host.
    assert.ok(calls[0]?.init?.signal instanceof AbortSignal);
  });

  test("uses the global fetch when the context has none", async () => {
    const original = globalThis.fetch;
    globalThis.fetch = (async () =>
      jsonResponse(doc([client()]))) as typeof fetch;
    try {
      const result = await discoverClient({ url: URL_OF_COMPONENT }, {});
      assert.strictEqual(result.client.discoveryClientId, "a");
    } finally {
      globalThis.fetch = original;
    }
  });
});

describe("discovery: URL of the component", () => {
  const requested = async (url: string): Promise<string | undefined> => {
    const { promise, calls } = await discover(answer(doc([client()])), { url });
    const result = await promise;
    assert.strictEqual(
      result.discoveryUrl,
      calls[0]?.url,
      "the result names the URL that was requested",
    );
    return calls[0]?.url;
  };

  test("strips a fragment", async () => {
    assert.strictEqual(
      await requested("https://oc.example.com/base#section"),
      "https://oc.example.com/base/.well-known/camunda-auth",
    );
  });

  test("treats the part before /.well-known/camunda-auth as the component URL", async () => {
    for (const url of [
      "https://oc.example.com/base/.well-known/camunda-auth",
      "https://oc.example.com/base/.well-known/camunda-auth/",
    ]) {
      const { promise, calls } = await discover(answer(doc([client()])), {
        url,
      });
      const result = await promise;
      assert.strictEqual(
        calls[0]?.url,
        "https://oc.example.com/base/.well-known/camunda-auth",
      );
      assert.strictEqual(result.componentUrl, "https://oc.example.com/base");
    }
  });

  test("accepts http, a port and an origin without a path", async () => {
    assert.strictEqual(
      await requested("http://localhost:8080/"),
      "http://localhost:8080/.well-known/camunda-auth",
    );
  });

  const rejected: [string, string][] = [
    ["a user name and a password", "https://user:s3cret@oc.example.com"],
    ["a user name", "https://token@oc.example.com/base"],
    ["a query", "https://oc.example.com/base?access_token=s3cret"],
    ["ftp", "ftp://oc.example.com"],
    ["file", "file:///etc/passwd"],
    ["javascript", "javascript:alert(1)"],
    ["not a URL", "oc.example.com"],
    ["an empty string", ""],
  ];
  for (const [name, url] of rejected) {
    test(`rejects ${name} before any request, and does not echo secrets`, async () => {
      const { promise, calls } = await discover(answer(doc([client()])), {
        url,
      });
      const error = await rejection(promise);
      assert.strictEqual(error.code, "discovery-failed");
      assert.strictEqual(calls.length, 0);
      const text = JSON.stringify({ m: error.message, d: error.details });
      for (const secret of ["s3cret", "user:", "token@", "access_token"]) {
        assert.ok(!text.includes(secret), `${secret} in ${text}`);
      }
    });
  }

  test("an error names the cleaned URL", async () => {
    const error = await failsWith(
      () => new Response("", { status: 500 }),
      "discovery-failed",
      { url: "https://oc.example.com/base#frag" },
    );
    assert.deepStrictEqual(error.details, {
      url: "https://oc.example.com/base/.well-known/camunda-auth",
      status: 500,
    });
  });
});

describe("discovery: redirects, body and abort", () => {
  test("asks fetch to fail on a redirect", async () => {
    const { promise, calls } = await discover(answer(doc([client()])));
    await promise;
    assert.strictEqual(calls[0]?.init?.redirect, "error");
  });

  test("a redirect that fetch refuses gives discovery-failed", async () => {
    const cause = new TypeError("fetch failed");
    const error = await failsWith(({ init }) => {
      assert.strictEqual(init?.redirect, "error");
      throw cause;
    }, "discovery-failed");
    // Only a safe summary stays. The raw error of a host `fetch` is not kept.
    assert.notStrictEqual(error.cause, cause);
    assert.strictEqual((error.cause as Error).message, "TypeError");
  });

  const oneMiB = 1024 * 1024;
  const padded = (bytes: number): string =>
    JSON.stringify({ version: 1, clients: [client()], pad: "x".repeat(bytes) });

  test("reads a body just under the limit", async () => {
    const text = padded(oneMiB - 1000);
    assert.ok(text.length < oneMiB);
    const { promise } = await discover(() => new Response(text));
    assert.strictEqual((await promise).client.discoveryClientId, "a");
  });

  test("reads a body that starts with a byte-order mark split over two chunks", async () => {
    const json = bytes(JSON.stringify(doc([client()])));
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array([0xef]));
        controller.enqueue(new Uint8Array([0xbb, 0xbf, ...json]));
        controller.close();
      },
    });
    const { promise } = await discover(() => new Response(body));
    assert.strictEqual((await promise).client.discoveryClientId, "a");
  });

  test("discovery-failed for a content-length above the limit, without a read", async () => {
    // The body is a small valid document, so only the header can make this fail.
    let cancelled = false;
    const valid = new TextEncoder().encode(padded(10));
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(valid);
        controller.close();
      },
      cancel() {
        cancelled = true;
      },
    });
    const error = await failsWith(
      () =>
        new Response(body, {
          headers: { "content-length": String(oneMiB + 1) },
        }),
      "discovery-failed",
    );
    assert.ok(error.message.includes("larger"));
    assert.ok(cancelled, "the stream is cancelled");
  });

  test("discovery-failed for a stream above the limit, with no content-length", async () => {
    let cancelled = false;
    const chunk = new Uint8Array(64 * 1024).fill(32);
    let sent = 0;
    const body = new ReadableStream<Uint8Array>({
      pull(controller) {
        // The stream ends after 4 MiB, so a missing limit fails the test and does not hang it.
        if (sent >= 4 * oneMiB) {
          controller.close();
          return;
        }
        sent += chunk.byteLength;
        controller.enqueue(chunk);
      },
      cancel() {
        cancelled = true;
      },
    });
    const error = await failsWith(() => new Response(body), "discovery-failed");
    assert.ok(error.message.includes("larger"));
    assert.ok(cancelled, "the stream is cancelled");
  });

  test("aborted when the abort happens while the body is read", async () => {
    const controller = new AbortController();
    const body = new ReadableStream<Uint8Array>({
      start(stream) {
        controller.signal.addEventListener("abort", () =>
          stream.error(new DOMException("aborted", "AbortError")),
        );
      },
      pull() {
        controller.abort();
        return new Promise(() => undefined);
      },
    });
    const { promise } = await discover(
      () => new Response(body),
      {},
      controller.signal,
    );
    const error = await rejection(promise);
    assert.strictEqual(error.code, "aborted");
  });

  test("aborted when the stream ignores the signal and never ends", async () => {
    const controller = new AbortController();
    const body = streamWithLater(bytes("{"), () => {
      controller.abort();
      return new Promise(() => undefined);
    });
    const { promise } = await discover(
      () => new Response(body),
      {},
      controller.signal,
    );
    assert.strictEqual((await rejection(promise)).code, "aborted");
  });

  test("aborted when the stream ends with invalid JSON after the abort", async () => {
    const controller = new AbortController();
    const body = streamWithLater(bytes("<html>"), (stream) => {
      controller.abort();
      stream.close();
    });
    const { promise } = await discover(
      () => new Response(body),
      {},
      controller.signal,
    );
    assert.strictEqual((await rejection(promise)).code, "aborted");
  });

  test("aborted when an oversized stream ends after the abort", async () => {
    const controller = new AbortController();
    const body = streamWithLater(new Uint8Array(MAX_BODY_BYTES), (stream) => {
      stream.enqueue(bytes("x"));
      controller.abort();
      stream.close();
    });
    const { promise } = await discover(
      () => new Response(body),
      {},
      controller.signal,
    );
    assert.strictEqual((await rejection(promise)).code, "aborted");
  });

  test("removes its abort listener after a read", async () => {
    const bodies: Array<[string, () => Response]> = [
      ["success", () => jsonResponse(doc([client()]))],
      ["invalid JSON", () => new Response("<html>")],
      [
        "stream error",
        () =>
          new Response(
            new ReadableStream<Uint8Array>({
              pull(stream) {
                stream.error(new Error("broken"));
              },
            }),
          ),
      ],
    ];
    for (const [name, make] of bodies) {
      const controller = new AbortController();
      const live = new Set<unknown>();
      const { signal } = controller;
      const add = signal.addEventListener.bind(signal);
      const remove = signal.removeEventListener.bind(signal);
      let added = 0;
      signal.addEventListener = ((type: string, listener: never, o: never) => {
        added += 1;
        live.add(listener);
        add(type, listener, o);
      }) as typeof signal.addEventListener;
      signal.removeEventListener = ((type: string, listener: never) => {
        live.delete(listener);
        remove(type, listener);
      }) as typeof signal.removeEventListener;
      const { promise } = await discover(make, {}, signal);
      await promise.catch(() => undefined);
      assert.ok(added > 0, `${name}: a listener was added`);
      assert.strictEqual(live.size, 0, `${name}: no listener is left`);
    }
  });

  test("aborted when the fetch resolves a 404 or a 500 after the abort", async () => {
    for (const status of [404, 500]) {
      const controller = new AbortController();
      let cancelled = false;
      const body = new ReadableStream<Uint8Array>({
        cancel() {
          cancelled = true;
        },
      });
      const { promise } = await discover(
        () => {
          controller.abort();
          return new Response(body, { status });
        },
        {},
        controller.signal,
      );
      assert.strictEqual(
        (await rejection(promise)).code,
        "aborted",
        `${status}`,
      );
      assert.ok(cancelled, `status ${status}: the body is cancelled`);
    }
  });

  test("aborted when the abort happens while an error body is discarded", async () => {
    for (const status of [404, 500]) {
      const controller = new AbortController();
      const body = new ReadableStream<Uint8Array>({
        cancel() {
          controller.abort();
        },
      });
      const { promise } = await discover(
        () => new Response(body, { status }),
        {},
        controller.signal,
      );
      assert.strictEqual(
        (await rejection(promise)).code,
        "aborted",
        `${status}`,
      );
    }
  });

  test("cancels the body of a 404 and of a non-2xx answer", async () => {
    for (const status of [404, 500]) {
      let cancelled = false;
      const body = new ReadableStream<Uint8Array>({
        cancel() {
          cancelled = true;
        },
      });
      await failsWith(
        () => new Response(body, { status }),
        status === 404 ? "discovery-not-found" : "discovery-failed",
      );
      assert.ok(cancelled, `status ${status}`);
    }
  });
});

describe("discovery: a body that is one branch of a tee", () => {
  // Cancelling one branch of a tee does not settle until the other branch is cancelled too.
  // The sibling stays unread here, so an awaited cancel would never settle.
  const teeBranch = (
    source: ReadableStream<Uint8Array>,
  ): ReadableStream<Uint8Array> => source.tee()[0];

  const settlesWithin = async <T>(promise: Promise<T>): Promise<T> => {
    // Everything here is in memory, so a settled call needs only microtasks and a few turns
    // of the event loop. A call that waits on the sibling never settles.
    const hung = Symbol("hung");
    let turns = 0;
    const turnsPassed = (async () => {
      while (turns < 20) {
        await new Promise<void>((resolve) => setImmediate(resolve));
        turns += 1;
      }
      return hung;
    })();
    const result = await Promise.race([promise, turnsPassed]);
    assert.notStrictEqual(result, hung, "the call did not settle");
    return result as T;
  };

  const oneMiB = 1024 * 1024;

  const failsFast = async (
    responder: Responder,
    code: AuthErrorCode,
  ): Promise<void> => {
    const { promise } = await discover(responder);
    const error = await settlesWithin(rejection(promise));
    assert.strictEqual(error.code, code);
  };

  test("a 404 gives discovery-not-found", async () => {
    await failsFast(
      () =>
        new Response(teeBranch(new ReadableStream<Uint8Array>({})), {
          status: 404,
        }),
      "discovery-not-found",
    );
  });

  test("a 500 gives discovery-failed", async () => {
    await failsFast(
      () =>
        new Response(teeBranch(new ReadableStream<Uint8Array>({})), {
          status: 500,
        }),
      "discovery-failed",
    );
  });

  test("a declared content-length above the limit gives discovery-failed", async () => {
    await failsFast(
      () =>
        new Response(teeBranch(new ReadableStream<Uint8Array>({})), {
          headers: { "content-length": String(oneMiB + 1) },
        }),
      "discovery-failed",
    );
  });

  test("a stream above the limit gives discovery-failed", async () => {
    const chunk = new Uint8Array(64 * 1024).fill(32);
    let sent = 0;
    const source = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (sent >= 4 * oneMiB) {
          controller.close();
          return;
        }
        sent += chunk.byteLength;
        controller.enqueue(chunk);
      },
    });
    await failsFast(() => new Response(teeBranch(source)), "discovery-failed");
  });
});

describe("discovery: errors", () => {
  test("discovery-not-found for 404", async () => {
    const error = await failsWith(
      () => new Response("", { status: 404 }),
      "discovery-not-found",
    );
    assert.deepStrictEqual(error.details, { url: DISCOVERY_URL });
  });

  test("discovery-failed for a network error keeps a safe cause", async () => {
    const cause = new TypeError("fetch failed");
    const error = await failsWith(() => {
      throw cause;
    }, "discovery-failed");
    assert.deepStrictEqual(error.details, { url: DISCOVERY_URL });
    // Only a safe summary stays. The raw error of a host `fetch` is not kept.
    assert.notStrictEqual(error.cause, cause);
    assert.strictEqual((error.cause as Error).message, "TypeError");
  });

  for (const status of [500, 503, 401, 403]) {
    test(`discovery-failed for status ${status}`, async () => {
      const error = await failsWith(
        () => new Response("", { status }),
        "discovery-failed",
      );
      assert.deepStrictEqual(error.details, { url: DISCOVERY_URL, status });
    });
  }

  test("discovery-failed for invalid JSON, with the status", async () => {
    const error = await failsWith(
      () => new Response("<html>", { status: 200 }),
      "discovery-failed",
    );
    assert.deepStrictEqual(error.details, { url: DISCOVERY_URL, status: 200 });
  });

  test("invalid JSON keeps the response text out of the error", async () => {
    const error = await failsWith(
      () => new Response("eyJsecret-token-text", { status: 200 }),
      "discovery-failed",
    );
    const cause = error.cause as { message?: string } | undefined;
    const seen = [
      error.message,
      JSON.stringify(error.details),
      String(error.cause),
      cause?.message ?? "",
    ].join("\n");
    assert.ok(!seen.includes("secret-token-text"), seen);
  });

  for (const [name, body] of [
    ["null", null],
    ["an array", []],
    ["a string", "x"],
    ["an object without clients", { version: 1 }],
    ["clients that is not an array", { version: 1, clients: {} }],
    ["no version", { clients: [] }],
    ["a version that is not a whole number", { version: "1", clients: [] }],
    ["a version of 1.5", { version: 1.5, clients: [] }],
    ["a version of 0", { version: 0, clients: [] }],
  ] as const) {
    test(`discovery-failed for a body that is ${name}`, async () => {
      await failsWith(answer(body), "discovery-failed");
    });
  }

  test("no-clients for an empty list", async () => {
    const error = await failsWith(answer(doc([])), "no-clients");
    assert.deepStrictEqual(error.details, { url: DISCOVERY_URL });
  });

  test("unsupported-version for a version above 1, before the clients check", async () => {
    const error = await failsWith(
      answer({ version: 2, shape: "new" }),
      "unsupported-version",
    );
    assert.deepStrictEqual(error.details, {
      source: "discovery",
      found: 2,
      supported: 1,
    });
  });

  test("multiple-clients lists the clients", async () => {
    const error = await failsWith(
      answer(
        doc([client({ name: "One" }), client({ id: "b", client_id: "other" })]),
      ),
      "multiple-clients",
    );
    assert.deepStrictEqual(error.details, {
      clients: [
        {
          discoveryClientId: "a",
          name: "One",
          issuer: "https://idp.example.com",
          clientId: "cli",
        },
        {
          discoveryClientId: "b",
          issuer: "https://idp.example.com",
          clientId: "other",
        },
      ],
    });
  });

  test("client-not-found lists the available ids (two clients)", async () => {
    const error = await failsWith(
      answer(doc([client(), client({ id: "b" })])),
      "client-not-found",
      { discoveryClientId: "zzz" },
    );
    assert.deepStrictEqual(error.details, {
      discoveryClientId: "zzz",
      available: ["a", "b"],
    });
  });

  test("client-not-found for one client and a wrong id", async () => {
    await failsWith(answer(doc([client()])), "client-not-found", {
      discoveryClientId: "x",
    });
  });

  test("aborted when the signal is aborted before the call", async () => {
    const controller = new AbortController();
    controller.abort();
    const { promise, calls } = await discover(
      answer(doc([client()])),
      {},
      controller.signal,
    );
    assert.strictEqual((await rejection(promise)).code, "aborted");
    assert.strictEqual(calls.length, 0);
  });

  test("aborted when the abort happens during the fetch", async () => {
    const controller = new AbortController();
    const { promise } = await discover(
      ({ init }) =>
        new Promise<Response>((_, reject) => {
          init?.signal?.addEventListener("abort", () =>
            reject(new DOMException("aborted", "AbortError")),
          );
          controller.abort();
        }),
      {},
      controller.signal,
    );
    const error = await rejection(promise);
    assert.strictEqual(error.code, "aborted");
    // The reason is not copied. Only its fixed name is kept.
    assert.strictEqual((error.cause as Error).message, "AbortError");
  });

  test("aborted when a fetch ignores the signal and the abort comes first", async () => {
    const controller = new AbortController();
    const { promise } = await discover(
      () => {
        controller.abort();
        return jsonResponse(doc([client()]));
      },
      {},
      controller.signal,
    );
    assert.strictEqual((await rejection(promise)).code, "aborted");
  });
});

describe("discovery: selection and normalization", () => {
  test("one client and no id gives that client", async () => {
    const { promise } = await discover(
      answer(
        doc([
          client({
            name: "N",
            authorization_request: { scope: "openid", audience: "x" },
            accepted_audiences: ["x"],
          }),
        ]),
      ),
    );
    const result = await promise;
    assert.deepStrictEqual(result, {
      componentUrl: URL_OF_COMPONENT,
      discoveryUrl: DISCOVERY_URL,
      client: {
        discoveryClientId: "a",
        name: "N",
        issuer: "https://idp.example.com",
        clientId: "cli",
        authorizationRequest: { scope: "openid", audience: "x" },
        acceptedAudiences: ["x"],
      },
    });
  });

  test("defaults for missing optional members", async () => {
    const { promise } = await discover(answer(doc([client()])));
    const { client: selected } = await promise;
    assert.deepStrictEqual(selected, {
      discoveryClientId: "a",
      issuer: "https://idp.example.com",
      clientId: "cli",
      authorizationRequest: {},
      acceptedAudiences: [],
    });
    assert.ok(!("name" in selected));
  });

  test("a discoveryClientId selects one of several clients", async () => {
    const { promise } = await discover(
      answer(doc([client(), client({ id: "b", client_id: "second" })])),
      { discoveryClientId: "b" },
    );
    assert.strictEqual((await promise).client.clientId, "second");
  });

  test("ignores unknown members at each level", async () => {
    const { promise } = await discover(
      answer({
        ...doc([client({ future: { x: 1 } })]),
        extra: true,
      }),
    );
    assert.strictEqual((await promise).client.discoveryClientId, "a");
  });
});

describe("discovery: skip rule", () => {
  /** Invisible characters that `new URL` percent-encodes, so the raw string must be rejected. */
  const invisibleGroups: [string, number[]][] = [
    ["a C1 control", [0x80, 0x85, 0x9f]],
    ["a line or paragraph separator", [0x2028, 0x2029]],
    ["a bidirectional mark", [0x200e, 0x200f, 0x061c]],
    ["a zero width character", [0x200b, 0x200c, 0x200d, 0xfeff]],
    [
      "a bidirectional embedding or override",
      [0x202a, 0x202b, 0x202c, 0x202d, 0x202e],
    ],
    ["a bidirectional isolate", [0x2066, 0x2067, 0x2068, 0x2069]],
  ];
  const invisibleIssuers = (): [string, unknown][] =>
    invisibleGroups.flatMap(([group, points]) =>
      points.map((point): [string, unknown] => [
        `an issuer with ${group} (U+${point.toString(16).toUpperCase().padStart(4, "0")})`,
        {
          id: "x",
          issuer: `https://idp.example.com/${String.fromCodePoint(point)}`,
          client_id: "c",
        },
      ]),
    );

  const invalid: [string, unknown][] = [
    ["no id", { issuer: "https://i", client_id: "c" }],
    ["no issuer", { id: "x", client_id: "c" }],
    ["no client_id", { id: "x", issuer: "https://i" }],
    [
      "an id that is not a string",
      { id: 1, issuer: "https://i", client_id: "c" },
    ],
    ["an issuer that is not a string", { id: "x", issuer: 1, client_id: "c" }],
    [
      "a client_id that is not a string",
      { id: "x", issuer: "https://i", client_id: {} },
    ],
    ["an empty id", { id: "", issuer: "https://i", client_id: "c" }],
    ["an empty issuer", { id: "x", issuer: "", client_id: "c" }],
    ["an empty client_id", { id: "x", issuer: "https://i", client_id: "" }],
    ["an issuer that is not a URL", { id: "x", issuer: "idp", client_id: "c" }],
    [
      "an issuer with another scheme",
      { id: "x", issuer: "ftp://idp.example.com", client_id: "c" },
    ],
    [
      "an issuer with a user name",
      { id: "x", issuer: "https://user@idp.example.com", client_id: "c" },
    ],
    [
      "an issuer with a password",
      { id: "x", issuer: "https://:secret@idp.example.com", client_id: "c" },
    ],
    [
      "an issuer with a query",
      { id: "x", issuer: "https://idp.example.com/?a=b", client_id: "c" },
    ],
    [
      "an issuer with a fragment",
      { id: "x", issuer: "https://idp.example.com/#f", client_id: "c" },
    ],
    [
      "an issuer with an empty fragment",
      { id: "x", issuer: "https://idp.example.com/#", client_id: "c" },
    ],
    [
      "an issuer with a CR and LF",
      { id: "x", issuer: "https://idp.example.com/\r\n", client_id: "c" },
    ],
    [
      "an issuer with a tab",
      { id: "x", issuer: "https://idp.example.com/\t", client_id: "c" },
    ],
    [
      "an issuer with a space",
      { id: "x", issuer: "https://idp.example.com/ ", client_id: "c" },
    ],
    [
      "an issuer with a NUL",
      { id: "x", issuer: "https://idp.example.com/\u0000", client_id: "c" },
    ],
    [
      "an issuer with a DEL",
      { id: "x", issuer: "https://idp.example.com/\u007f", client_id: "c" },
    ],
    [
      "an issuer with a tab inside",
      { id: "x", issuer: "https://idp.\texample.com", client_id: "c" },
    ],
    [
      "an issuer with a backslash",
      { id: "x", issuer: "https://idp.example.com\\realm", client_id: "c" },
    ],
    [
      "an issuer with a backslash before an at sign",
      { id: "x", issuer: "https://evil.com\\@idp.example.com", client_id: "c" },
    ],
    [
      "an issuer with an uppercase host",
      { id: "x", issuer: "https://IDP.example.com/x", client_id: "c" },
    ],
    [
      "an issuer with the default https port",
      { id: "x", issuer: "https://idp.example.com:443/x", client_id: "c" },
    ],
    [
      "an issuer with the default http port",
      { id: "x", issuer: "http://idp.example.com:80/x", client_id: "c" },
    ],
    [
      "an issuer with dot segments",
      { id: "x", issuer: "https://idp.example.com/a/../b", client_id: "c" },
    ],
    [
      "an issuer with a Unicode host",
      { id: "x", issuer: "https://bücher.example/x", client_id: "c" },
    ],
    [
      "an issuer with an unencoded space in the path",
      { id: "x", issuer: "https://idp.example.com/a b", client_id: "c" },
    ],
    ...invisibleIssuers(),
    ["a null entry", null],
    ["a string entry", "x"],
    ["an array entry", []],
  ];

  for (const [name, entry] of invalid) {
    test(`skips an entry with ${name}`, async () => {
      const { promise } = await discover(
        answer(doc([entry, client({ id: "good" })])),
      );
      assert.strictEqual((await promise).client.discoveryClientId, "good");
    });

    test(`gives no-clients when the only entry has ${name}`, async () => {
      await failsWith(answer(doc([entry])), "no-clients");
    });
  }

  const normalizedIssuers = [
    "https://host/realms/x",
    "https://tenant.auth0.com/",
    "https://tenant.auth0.com",
    "https://login.microsoftonline.com/0f0b8d1e-3c1a-4d5b-9a6e-1c2d3e4f5a6b/v2.0",
    "https://sts.windows.net/0f0b8d1e-3c1a-4d5b-9a6e-1c2d3e4f5a6b/",
    "https://x.okta.com/oauth2/default",
    "https://cognito-idp.eu-west-1.amazonaws.com/eu-west-1_abc",
    "https://accounts.google.com",
    "http://localhost:8080/realms/x",
    "http://[::1]:8080/x",
    "https://idp.example.com/realms/My%20Realm",
  ];
  for (const issuer of normalizedIssuers) {
    test(`keeps an entry with the normalized issuer ${issuer}`, async () => {
      const { promise } = await discover(answer(doc([client({ issuer })])));
      assert.strictEqual((await promise).client.issuer, issuer);
    });
  }

  for (const issuer of [
    "https://user:secret@idp.example.com",
    "https://idp.example.com/?token=secret",
    "https://idp.example.com/#secret",
    "ftp://secret@idp.example.com",
    "not a url secret",
  ]) {
    test(`an entry with the issuer ${issuer} is skipped and never shows in an error`, async () => {
      const bad = client({ id: "bad", issuer });
      const error = await failsWith(
        answer(doc([bad, client(), client({ id: "b" })])),
        "multiple-clients",
      );
      assert.doesNotMatch(
        `${error.message} ${JSON.stringify(error.details)}`,
        /secret/,
      );
      await failsWith(answer(doc([bad, client()])), "client-not-found", {
        discoveryClientId: "bad",
      });
      assert.strictEqual(
        (await (await discover(answer(doc([bad, client()])))).promise).client
          .discoveryClientId,
        "a",
      );
    });
  }

  test("a skipped entry does not count for multiple-clients or the available list", async () => {
    const { promise } = await discover(
      answer(doc([{ issuer: "https://i", client_id: "c" }, client()])),
    );
    assert.strictEqual((await promise).client.discoveryClientId, "a");
    const error = await failsWith(
      answer(doc([{ issuer: "https://i", client_id: "c" }, client()])),
      "client-not-found",
      { discoveryClientId: "x" },
    );
    assert.deepStrictEqual(error.details, {
      discoveryClientId: "x",
      available: ["a"],
    });
  });

  test("an unsafe issuer never appears in multiple-clients details", async () => {
    const error = await failsWith(
      answer(
        doc([
          client({ id: "a" }),
          client({ id: "b", issuer: "https://user:secret@idp.example.com" }),
          client({ id: "c" }),
        ]),
      ),
      "multiple-clients",
    );
    assert.doesNotMatch(JSON.stringify(error.details), /secret/);
    assert.deepStrictEqual(
      (
        error.details as { clients: { discoveryClientId: string }[] }
      ).clients.map((c) => c.discoveryClientId),
      ["a", "c"],
    );
  });

  test("keeps the issuer string of a safe entry unchanged", async () => {
    const { promise } = await discover(
      answer(doc([client({ issuer: "https://idp.example.com/realm/" })])),
    );
    assert.strictEqual(
      (await promise).client.issuer,
      "https://idp.example.com/realm/",
    );
  });

  test("keeps the first entry when two entries share an id", async () => {
    const { promise } = await discover(
      answer(
        doc([client({ client_id: "first" }), client({ client_id: "second" })]),
      ),
    );
    assert.strictEqual((await promise).client.clientId, "first");
  });
});

describe("discovery: authorization_request", () => {
  const request = async (authorization_request: unknown) => {
    const { promise } = await discover(
      answer(doc([client({ authorization_request })])),
    );
    return (await promise).client.authorizationRequest;
  };

  test("keeps strings and arrays of strings", async () => {
    assert.deepStrictEqual(
      await request({
        scope: "openid offline_access",
        resource: ["https://a.example.com", "https://b.example.com"],
        audience: "api",
        clusterid: "c1",
        empty: [],
      }),
      {
        scope: "openid offline_access",
        resource: ["https://a.example.com", "https://b.example.com"],
        audience: "api",
        clusterid: "c1",
        empty: [],
      },
    );
  });

  test("drops a key with another value type and keeps the client", async () => {
    assert.deepStrictEqual(
      await request({
        scope: "openid",
        num: 1,
        flag: true,
        nothing: null,
        map: { a: "b" },
        mixed: ["a", 1],
      }),
      { scope: "openid" },
    );
  });

  test("scope is always a string: an array scope is dropped", async () => {
    assert.deepStrictEqual(
      await request({ scope: ["openid"], audience: "a" }),
      {
        audience: "a",
      },
    );
  });

  test("a value that is not an object gives an empty request", async () => {
    for (const value of [null, "x", ["scope"], 5]) {
      assert.deepStrictEqual(await request(value), {});
    }
  });

  test("a key named __proto__ stays plain data", async () => {
    const { promise } = await discover(
      () =>
        new Response(
          '{"version":1,"clients":[{"id":"a","issuer":"https://i","client_id":"c","authorization_request":{"__proto__":"x","scope":"s"}}]}',
        ),
    );
    const parsed = (await promise).client.authorizationRequest;
    assert.strictEqual(Object.getPrototypeOf(parsed), Object.prototype);
    assert.deepStrictEqual(Object.keys(parsed).sort(), ["__proto__", "scope"]);
  });

  test("drops the parameters that the client owns", async () => {
    const owned = [
      "response_type",
      "client_id",
      "redirect_uri",
      "state",
      "nonce",
      "code_challenge",
      "code_challenge_method",
      "response_mode",
      "request",
      "request_uri",
      "prompt",
    ];
    const params = Object.fromEntries(owned.map((k) => [k, "evil"]));
    assert.deepStrictEqual(
      await request({
        ...params,
        scope: "openid",
        audience: "a",
        prompt_x: "ok",
      }),
      { scope: "openid", audience: "a", prompt_x: "ok" },
    );
  });

  test("accepted_audiences keeps only strings", async () => {
    const { promise } = await discover(
      answer(doc([client({ accepted_audiences: ["a", 1, "b"] })])),
    );
    assert.deepStrictEqual((await promise).client.acceptedAudiences, [
      "a",
      "b",
    ]);
    const { promise: other } = await discover(
      answer(doc([client({ accepted_audiences: "a" })])),
    );
    assert.deepStrictEqual((await other).client.acceptedAudiences, []);
  });

  test("name that is not a string is left out", async () => {
    const { promise } = await discover(answer(doc([client({ name: 5 })])));
    assert.ok(!("name" in (await promise).client));
  });
});

describe("discovery: the examples of the schema", () => {
  const names = readdirSync(EXAMPLES_DIR)
    .filter((n) => n.endsWith(".json"))
    .map((n) => n.slice(0, -".json".length));

  test("there are examples", () => {
    assert.ok(names.length >= 4);
  });

  const expectedIds: Record<string, string[]> = {
    "public-client": ["oidc"],
    "shared-saas-client": ["saas"],
    "two-clients-same-issuer": ["cli", "modeler"],
    "no-clients": [],
  };

  for (const name of names) {
    test(`${name}: the parser gives the documented result`, async () => {
      const body = example(name);
      const ids: string[] =
        expectedIds[name] ?? assert.fail(`no expectation for ${name}`);
      if (ids.length === 0) {
        await failsWith(answer(body), "no-clients");
        return;
      }
      if (ids.length > 1) {
        const error = await failsWith(answer(body), "multiple-clients");
        assert.deepStrictEqual(
          (
            error.details as { clients: { discoveryClientId: string }[] }
          ).clients.map((c) => c.discoveryClientId),
          ids,
        );
      }
      for (const id of ids) {
        const { promise } = await discover(answer(body), {
          discoveryClientId: id,
        });
        const { client: selected } = await promise;
        const source =
          body.clients.find((c) => c.id === id) ?? assert.fail(`no ${id}`);
        assert.strictEqual(selected.discoveryClientId, source.id);
        assert.strictEqual(selected.name, source.name);
        assert.strictEqual(selected.issuer, source.issuer);
        assert.strictEqual(selected.clientId, source.client_id);
        assert.deepStrictEqual(
          selected.authorizationRequest,
          source.authorization_request,
        );
        assert.deepStrictEqual(
          selected.acceptedAudiences,
          source.accepted_audiences,
        );
      }
    });
  }

  test("a single-client example needs no discoveryClientId", async () => {
    const { promise } = await discover(answer(example("public-client")));
    assert.strictEqual((await promise).client.discoveryClientId, "oidc");
  });
});

describe("discovery: the JSON Schema", () => {
  // The CommonJS export of ajv-formats lands in `default` under Node.js ESM.
  const addFormats = ((addFormatsModule as unknown as { default?: unknown })
    .default ?? addFormatsModule) as (ajv: Ajv2020) => Ajv2020;
  // Format assertion is on, so that a resource that is not an absolute URI fails.
  const ajv = addFormats(new Ajv2020({ strict: true, validateFormats: true }));
  const validate = ajv.compile(readJson(join(SCHEMA_DIR, "schema.json")));

  for (const file of readdirSync(EXAMPLES_DIR).filter((n) =>
    n.endsWith(".json"),
  )) {
    test(`${file} is valid`, () => {
      const ok = validate(readJson(join(EXAMPLES_DIR, file)));
      assert.ok(ok, JSON.stringify(validate.errors));
    });
  }

  test("a resource that is not an absolute URI is invalid", () => {
    const bad = doc([
      client({ authorization_request: { resource: ["not a uri"] } }),
    ]);
    assert.strictEqual(validate(bad), false);
    assert.ok(
      validate.errors?.some((e) => e.keyword === "format"),
      JSON.stringify(validate.errors),
    );
  });

  test("a client with no id is invalid", () => {
    const { id: _id, ...withoutId } = client();
    assert.strictEqual(validate(doc([withoutId])), false);
    assert.ok(
      validate.errors?.some(
        (e) => e.keyword === "required" && e.params.missingProperty === "id",
      ),
      JSON.stringify(validate.errors),
    );
    assert.strictEqual(validate(doc([client()])), true);
  });

  test("a relative resource is invalid", () => {
    assert.strictEqual(
      validate(
        doc([client({ authorization_request: { resource: ["/api"] } })]),
      ),
      false,
    );
  });
});

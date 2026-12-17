export interface RecordedCall {
  url: string;
  init: RequestInit | undefined;
}

export type Responder = (call: RecordedCall) => Response | Promise<Response>;

export interface FakeFetch {
  fetch: typeof fetch;
  calls: RecordedCall[];
}

/** A `fetch` that records each call and answers with the result of `responder`. */
export function fakeFetch(responder: Responder): FakeFetch {
  const calls: RecordedCall[] = [];
  const fake = (input: string | URL | Request, init?: RequestInit) => {
    const call = { url: String(input), init };
    calls.push(call);
    return Promise.resolve(responder(call));
  };
  return { fetch: fake as typeof fetch, calls };
}

export const jsonResponse = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });

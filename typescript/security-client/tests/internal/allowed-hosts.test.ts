import assert from "node:assert";
import { describe, test } from "node:test";
import { isAuthError } from "../../src/errors.ts";
import { assertHostAllowed } from "../../src/internal/allowed-hosts.ts";

const ISSUER = "https://idp.example.com/realms/csl";

const allowed = (url: string, entries: string[]): boolean => {
  try {
    assertHostAllowed(url, ISSUER, { [ISSUER]: entries });
    return true;
  } catch (error) {
    assert.ok(isAuthError(error) && error.code === "host-not-allowed");
    return false;
  }
};

describe("assertHostAllowed: wildcard patterns", () => {
  test("a wildcard matches one or more leading labels", () => {
    assert.ok(allowed("https://a.example.com", ["*.example.com"]));
    assert.ok(allowed("https://a.b.example.com/x", ["*.example.com"]));
  });

  test("a wildcard matches on a label boundary only", () => {
    assert.ok(!allowed("https://example.com", ["*.example.com"]));
    assert.ok(!allowed("https://badexample.com", ["*.example.com"]));
    assert.ok(!allowed("https://a.example.com.evil.net", ["*.example.com"]));
    assert.ok(!allowed("https://a.badexample.com", ["*.example.com"]));
  });

  test("the letter case does not matter", () => {
    assert.ok(allowed("https://A.Example.COM", ["*.eXample.com"]));
  });

  test("a wildcard with a port uses the effective port", () => {
    assert.ok(allowed("https://a.example.com", ["*.example.com:443"]));
    assert.ok(allowed("https://a.example.com:443", ["*.example.com:443"]));
    assert.ok(allowed("https://a.example.com:8443", ["*.example.com:8443"]));
    assert.ok(!allowed("https://a.example.com:8443", ["*.example.com:443"]));
    assert.ok(!allowed("https://a.example.com", ["*.example.com:8443"]));
    assert.ok(allowed("https://a.example.com:8443", ["*.example.com"]));
  });

  test("a bare star, a star inside a label or a star at the end matches nothing", () => {
    for (const entry of [
      "*",
      "*.",
      "foo.*",
      "*example.com",
      "a.*.example.com",
    ]) {
      assert.ok(!allowed("https://a.example.com", [entry]), entry);
      assert.ok(!allowed("https://example.com", [entry]), entry);
    }
  });

  test("a wildcard does not match an IP address", () => {
    assert.ok(!allowed("https://127.0.0.1", ["*.0.0.1"]));
    assert.ok(!allowed("https://[::1]", ["*.1]"]));
  });

  test("a star in the host of the URL is not a label", () => {
    assert.ok(!allowed("https://*.example.com", ["*.example.com"]));
  });

  test("an exact entry still matches only that host", () => {
    assert.ok(allowed("https://example.com", ["example.com"]));
    assert.ok(!allowed("https://a.example.com", ["example.com"]));
    assert.ok(allowed("https://[::1]:8443", ["[::1]:8443"]));
  });

  test("a list of entries passes if one entry matches", () => {
    assert.ok(allowed("https://x.org", ["a.com", "*.b.com", "x.org"]));
  });

  test("an entry is normalized like the host of the URL", () => {
    assert.ok(allowed("https://bücher.example", ["BÜCHER.example"]));
    assert.ok(allowed("https://xn--bcher-kva.example", ["bücher.example"]));
    assert.ok(allowed("https://a.bücher.example", ["*.bücher.example"]));
    assert.ok(allowed("https://example.com", ["example.com."]));
    assert.ok(allowed("https://[::1]:8443", ["[0:0:0:0:0:0:0:1]:8443"]));
    assert.ok(allowed("https://127.0.0.1", ["127.1"]));
  });

  test("an entry that does not parse matches nothing", () => {
    for (const entry of [
      "",
      " ",
      "a b.com",
      "exa/mple.com",
      "ex@mple.com",
      "a.com:99999",
      "a.com:",
      "*.",
      "*.*.com",
      "https://a.com",
    ]) {
      assert.ok(!allowed("https://a.com", [entry]), entry);
      assert.ok(!allowed("https://x.a.com", [entry]), entry);
    }
  });

  test("a list that is not an array allows no host", () => {
    assert.ok(!allowed("https://a.com", "a.com" as never));
  });

  test("a host with an empty label matches no wildcard", () => {
    assert.ok(!allowed("https://a..example.com", ["*.example.com"]));
    assert.ok(!allowed("https://..example.com", ["*.example.com"]));
  });

  test("a host with an empty label inside the suffix matches no wildcard", () => {
    assert.ok(!allowed("https://a.example..com", ["*.example..com"]));
    assert.ok(!allowed("https://a.b.example..com", ["*.example..com"]));
    assert.ok(!allowed("https://a.example..com", ["*.com"]));
  });
});

describe("assertHostAllowed: malformed entries", () => {
  const malformed = [
    "oc.example.com:443/",
    "*.example.com:443?",
    "oc.example.com:443#x",
    "oc.example.com /",
    "oc.example.com\t",
    "oc.example.com\u0000",
    "oc.example.com\u007f",
    "user@oc.example.com:443",
    "oc.example.com:443\\",
    "oc.example.com:443:8443",
    "oc.example.com:443:443",
  ];

  for (const entry of malformed) {
    test(`the entry ${JSON.stringify(entry)} matches nothing`, () => {
      assert.ok(!allowed("https://oc.example.com:8443", [entry]));
      assert.ok(!allowed("https://oc.example.com", [entry]));
    });
  }
});

describe("assertHostAllowed: wildcard on a host with one label", () => {
  const refused: ReadonlyArray<[string, string]> = [
    ["*.com", "https://evil.com"],
    ["*.com", "https://a.evil.com"],
    ["*.com.", "https://evil.com"],
    ["*.com:443", "https://evil.com"],
    ["*.local", "https://evil.local"],
    ["*.internal", "https://evil.internal"],
    ["*.localhost", "https://evil.localhost"],
  ];

  for (const [entry, url] of refused) {
    test(`the entry ${entry} does not allow ${url}`, () => {
      assert.ok(!allowed(url, [entry]));
    });
  }

  test("a refused wildcard does not stop the other entries of the list", () => {
    assert.ok(allowed("https://oc.example.com", ["*.com", "oc.example.com"]));
    assert.ok(!allowed("https://evil.com", ["*.com", "oc.example.com"]));
  });

  test("a wildcard on a host with two labels is valid", () => {
    assert.ok(allowed("https://a.example.com", ["*.example.com"]));
    assert.ok(allowed("https://oc.camunda.local", ["*.camunda.local"]));
  });

  test("an exact host with one label is valid", () => {
    assert.ok(allowed("http://localhost:8080", ["localhost"]));
  });
});

describe("assertHostAllowed: leading zeros in a port", () => {
  test("a port with leading zeros equals the same port without them", () => {
    assert.ok(allowed("https://oc.example.com", ["oc.example.com:0443"]));
    assert.ok(allowed("https://oc.example.com:443", ["oc.example.com:0443"]));
    assert.ok(!allowed("https://oc.example.com:8444", ["oc.example.com:0443"]));
  });

  test("a wildcard port with leading zeros equals the same port without them", () => {
    assert.ok(allowed("https://a.example.com:8443", ["*.example.com:08443"]));
    assert.ok(!allowed("https://a.example.com:8444", ["*.example.com:08443"]));
  });
});

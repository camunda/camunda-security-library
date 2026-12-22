import assert from "node:assert";
import { createHash } from "node:crypto";
import { describe, test } from "node:test";
import {
  alreadyHandledPage,
  CONTENT_SECURITY_POLICY,
  cancelPage,
  escapeHtml,
  failurePage,
  genericFailurePage,
  notFoundPage,
  successPage,
} from "../../src/loopback/pages.ts";

const HOSTILE = `<script>alert(1)</script><img src=x onerror=alert(1)>"'&`;

const pages: [string, string][] = [
  ["success, no slots", successPage({})],
  [
    "success, all slots",
    successPage({
      component: "https://oc.example.com/a?b=c",
      user: "jane@example.com",
    }),
  ],
  ["failure, no slots", failurePage({})],
  [
    "failure, all slots",
    failurePage({ reason: "A reason.", idpMessage: "Denied & <b>bold</b>" }),
  ],
  ["generic failure", genericFailurePage()],
  ["cancel", cancelPage()],
  ["already handled", alreadyHandledPage()],
  ["not found", notFoundPage()],
];

describe("escapeHtml", () => {
  test("escapes the five characters of HTML", () => {
    assert.strictEqual(escapeHtml(`& < > " '`), "&amp; &lt; &gt; &quot; &#39;");
  });

  test("escapes an ampersand once, not again", () => {
    assert.strictEqual(escapeHtml("&lt;"), "&amp;lt;");
  });

  test("leaves a plain text as it is", () => {
    assert.strictEqual(escapeHtml("jane@example.com"), "jane@example.com");
  });
});

describe("pages load nothing", () => {
  for (const [name, html] of pages) {
    test(`${name}: no tag, attribute or CSS that loads or runs anything (a URL as escaped text is allowed)`, () => {
      assert.match(html, /^<!DOCTYPE html>/);
      for (const forbidden of [
        /<script/i,
        /<link/i,
        /<img/i,
        /<iframe/i,
        /<object/i,
        /<embed/i,
        /<form/i,
        /<base/i,
        /<a[\s>]/i,
        /<meta[^>]*http-equiv/i,
        /\ssrc\s*=/i,
        /\shref\s*=/i,
        /url\(/i,
        /@import/i,
        /\sstyle\s*=/i,
        /\son[a-z]+\s*=/i,
        /javascript:/i,
      ]) {
        assert.doesNotMatch(html, forbidden, String(forbidden));
      }
    });
  }

  test("the hostile text is escaped in every slot, and no raw tag comes out", () => {
    for (const html of [
      successPage({ component: HOSTILE, user: HOSTILE }),
      failurePage({ reason: HOSTILE, idpMessage: HOSTILE }),
    ]) {
      assert.ok(html.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));
      assert.doesNotMatch(html, /<script|<img/i);
    }
  });
});

describe("content security policy", () => {
  test("the style hash equals the hash of the served style", () => {
    for (const [name, html] of pages) {
      const style = /<style>([\s\S]*?)<\/style>/.exec(html)?.[1];
      assert.ok(style, name);
      const hash = createHash("sha256").update(style, "utf8").digest("base64");
      assert.ok(CONTENT_SECURITY_POLICY.includes(`'sha256-${hash}'`), name);
    }
  });

  test("it blocks everything except that style", () => {
    assert.match(CONTENT_SECURITY_POLICY, /default-src 'none'/);
    assert.match(CONTENT_SECURITY_POLICY, /style-src 'sha256-[A-Za-z0-9+/=]+'/);
    assert.doesNotMatch(CONTENT_SECURITY_POLICY, /unsafe/);
    assert.match(CONTENT_SECURITY_POLICY, /frame-ancestors 'none'/);
  });
});

describe("page content", () => {
  test("success page shows no list when no slot has a value", () => {
    assert.doesNotMatch(successPage({}), /<dl>/);
    assert.match(successPage({}), /Login complete/);
  });

  test("success page shows the component and the user", () => {
    const html = successPage({
      component: "https://oc.example.com",
      user: "jane",
    });
    assert.match(
      html,
      /<dt>Logged in to<\/dt><dd>https:\/\/oc\.example\.com<\/dd>/,
    );
    assert.match(html, /<dt>User<\/dt><dd>jane<\/dd>/);
  });

  test("success page shows only the slot that has a value", () => {
    const html = successPage({ user: "jane" });
    assert.doesNotMatch(html, /Logged in to/);
    assert.match(html, /User/);
  });

  test("failure page shows the reason and the IdP message in its own box", () => {
    const html = failurePage({ reason: "R.", idpMessage: "M" });
    assert.match(html, /<dt>Reason<\/dt><dd>R\.<\/dd>/);
    assert.match(
      html,
      /<dt>Message from the identity provider<\/dt><dd class="idp">M<\/dd>/,
    );
    assert.doesNotMatch(genericFailurePage(), /<dl>/);
  });

  test("cancel and not-found pages have their own text and no list", () => {
    assert.match(cancelPage(), /Login cancelled/);
    assert.match(notFoundPage(), /Not found/);
    assert.match(alreadyHandledPage(), /Login already handled/);
    assert.doesNotMatch(alreadyHandledPage(), /Login failed/);
    assert.doesNotMatch(cancelPage() + notFoundPage(), /<dl>/);
  });
});

/**
 * The pages that the loopback listener shows after the login. Each page is a complete HTML text
 * with one inline style, no script and no external asset. The design uses the tokens of the
 * Camunda Design System (#928).
 *
 * Every text that comes from outside goes through `escapeHtml`. The page has no `style`
 * attribute, because the hash of the content security policy does not cover it.
 */

import { createHash } from "node:crypto";

/** The values of the Camunda Design System, as CSS custom properties. Light and dark. */
const STYLE = `
:root{color-scheme:light dark;
/* Primitives: tailwindcss 4.3.5 theme.css, the version of the DS. */
--color-white:#ffffff;
--color-zinc-50:oklch(98.5% 0 none);--color-zinc-100:oklch(96.7% 0.001 286.375);--color-zinc-200:oklch(92% 0.004 286.32);
--color-zinc-300:oklch(87.1% 0.006 286.286);--color-zinc-400:oklch(70.5% 0.015 286.067);--color-zinc-600:oklch(44.2% 0.017 285.786);
--color-zinc-700:oklch(37% 0.013 285.805);--color-zinc-800:oklch(27.4% 0.006 286.033);--color-zinc-900:oklch(21% 0.006 285.885);
--color-zinc-950:oklch(14.1% 0.005 285.823);
--color-green-400:oklch(79.2% 0.209 151.711);--color-green-700:oklch(52.7% 0.154 150.069);
--color-red-400:oklch(70.4% 0.191 22.216);--color-red-700:oklch(50.5% 0.213 27.518);
--color-sky-300:oklch(82.8% 0.111 230.318);--color-sky-700:oklch(50% 0.134 242.749);
/* Semantic tokens: DS src/index.css, .c4-ui. */
--background:var(--color-zinc-50);--foreground:var(--color-zinc-900);
--border:color-mix(in srgb,var(--color-zinc-400) 20%,transparent);--radius:0.5rem;
--neutral-background-subtle:var(--color-white);
--neutral-background-medium:color-mix(in srgb,var(--color-zinc-100) 80%,var(--color-zinc-200));
--neutral-foreground-subtle:var(--color-zinc-600);--neutral-foreground-strong:var(--color-zinc-800);
--neutral-border-subtle:var(--color-zinc-200);
--success-foreground-subtle:var(--color-green-700);--danger-foreground-subtle:var(--color-red-700);
--info-foreground-subtle:var(--color-sky-700);
--elevation-sm:0 1px 3px rgba(0,0,0,0.06),0 1px 2px rgba(0,0,0,0.04);
/* The DS font is "Geist Sans". The page does not load it, so it adds system fonts. */
--font-sans:"Geist Sans",system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
@media (prefers-color-scheme:dark){:root{
/* Semantic tokens: DS src/index.css, .dark .c4-ui. */
--background:var(--color-zinc-950);--foreground:var(--color-zinc-50);
--border:color-mix(in srgb,var(--color-white) 10%,transparent);
--neutral-background-subtle:var(--color-zinc-900);--neutral-background-medium:var(--color-zinc-800);
--neutral-foreground-subtle:var(--color-zinc-300);--neutral-foreground-strong:var(--color-zinc-50);
--neutral-border-subtle:var(--color-zinc-700);
--success-foreground-subtle:var(--color-green-400);--danger-foreground-subtle:var(--color-red-400);
--info-foreground-subtle:var(--color-sky-300);--elevation-sm:0 0 #0000}}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%;text-size-adjust:100%}
body{margin:0;min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:16px;padding:24px 16px;background:var(--background);color:var(--foreground);font-family:var(--font-sans);font-size:14px;line-height:20px}
main{width:100%;max-width:28rem;padding:24px;background:var(--neutral-background-subtle);color:var(--neutral-foreground-strong);border-radius:calc(var(--radius) + 4px);box-shadow:0 0 0 1px var(--border),var(--elevation-sm)}
svg{display:block;width:32px;height:32px;margin-bottom:16px}
.success svg{color:var(--success-foreground-subtle)}.danger svg{color:var(--danger-foreground-subtle)}.info svg{color:var(--info-foreground-subtle)}
h1{margin:0 0 8px;font-size:20px;line-height:28px;font-weight:600}
p{margin:0;font-size:16px;line-height:24px}
dl{margin:24px 0 0;padding-top:16px;border-top:1px solid var(--neutral-border-subtle);display:grid;gap:12px}
dt{font-size:12px;line-height:16px;color:var(--neutral-foreground-subtle)}
dd{margin:4px 0 0;overflow-wrap:anywhere}
.idp{padding:12px;white-space:pre-wrap;background:var(--neutral-background-medium);border-radius:calc(var(--radius) - 2px)}
footer{font-size:12px;line-height:16px;color:var(--neutral-foreground-subtle)}
`;

/**
 * Blocks everything except the one inline style, which it names by its hash. A change of the style
 * changes the hash too.
 */
export const CONTENT_SECURITY_POLICY = [
  "default-src 'none'",
  `style-src 'sha256-${createHash("sha256").update(STYLE, "utf8").digest("base64")}'`,
  "img-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
].join("; ");

const ICONS = {
  success: '<circle cx="12" cy="12" r="10"/><path d="m9 12 2 2 4-4"/>',
  danger:
    '<circle cx="12" cy="12" r="10"/><path d="m15 9-6 6"/><path d="m9 9 6 6"/>',
  info: '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/>',
};

type Tone = keyof typeof ICONS;

/** Escape a text for HTML: the five characters `& < > " '`. */
export function escapeHtml(text: string): string {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

/** A line of the list. `undefined` gives no line. */
function row(
  label: string,
  value: string | undefined,
  cssClass?: string,
): string {
  if (value === undefined) {
    return "";
  }
  const attribute = cssClass === undefined ? "" : ` class="${cssClass}"`;
  return `<div><dt>${label}</dt><dd${attribute}>${escapeHtml(value)}</dd></div>\n`;
}

interface Layout {
  tone: Tone;
  title: string;
  text: string;
  rows?: string;
}

function layout({ tone, title, text, rows = "" }: Layout): string {
  const list = rows === "" ? "" : `<dl>\n${rows}</dl>\n`;
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="referrer" content="no-referrer">
<title>${title} \u00b7 Camunda</title>
<style>${STYLE}</style>
</head>
<body>
<main class="${tone}">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">${ICONS[tone]}</svg>
<h1>${title}</h1>
<p>${text}</p>
${list}</main>
<footer>Camunda</footer>
</body>
</html>
`;
}

/** The values that the success page can show. The page leaves out a value that is missing. */
export interface SuccessDetails {
  component?: string | undefined;
  user?: string | undefined;
}

export function successPage({ component, user }: SuccessDetails): string {
  return layout({
    tone: "success",
    title: "Login complete",
    text: "You can close this tab and go back to the application.",
    rows: row("Logged in to", component) + row("User", user),
  });
}

/** The values that the failure page can show. The page leaves out a value that is missing. */
export interface FailureDetails {
  reason?: string | undefined;
  /** The text of the IdP. The caller must send it only after the `state` matched. */
  idpMessage?: string | undefined;
}

export function failurePage({ reason, idpMessage }: FailureDetails): string {
  return layout({
    tone: "danger",
    title: "Login failed",
    text: "The login did not finish. Go back to the application and try again.",
    rows:
      row("Reason", reason) +
      row("Message from the identity provider", idpMessage, "idp"),
  });
}

/** The failure page with no detail. The listener shows it when the `state` does not match. */
export const genericFailurePage = (): string => failurePage({});

export function cancelPage(): string {
  return layout({
    tone: "info",
    title: "Login cancelled",
    text: "The login was cancelled. Go back to the application to start again.",
  });
}

/** The page for a second request to the callback. The first request may still be in progress. */
export function alreadyHandledPage(): string {
  return layout({
    tone: "info",
    title: "Login already handled",
    text: "This login already got its answer. Look at the application to see the result.",
  });
}

export function notFoundPage(): string {
  return layout({
    tone: "info",
    title: "Not found",
    text: "This address is not used.",
  });
}

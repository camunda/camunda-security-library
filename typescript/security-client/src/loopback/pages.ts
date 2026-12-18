/** The plain pages that the loopback listener shows. The design belongs to #928. */

const page = (title: string, text: string): string =>
  `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${title}</title></head>` +
  `<body><h1>${title}</h1><p>${text}</p></body></html>`;

export const SUCCESS_PAGE = page(
  "Login complete",
  "You are logged in. You can close this window.",
);

export const ERROR_PAGE = page(
  "Login failed",
  "The login did not finish. Go back to the program and try again.",
);

export const NOT_FOUND_PAGE = page("Not found", "This address is not used.");

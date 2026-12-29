# Output encoding and XSS prevention

## Default: let the framework escape
React, Vue, Jinja2 and most template engines escape interpolated values by default. Keep it that way.

## Dangerous sinks (SEC-XSS-001)
Do not pass untrusted data to: `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`,
`dangerouslySetInnerHTML`, `v-html`, or `|safe` / `Markup()` in templates.

If rich HTML is truly required, sanitise it with a maintained sanitiser (for example DOMPurify) using a
restrictive allowlist, and render Markdown without raw HTML support.

## URLs
Validate URL schemes before placing user data in `href`/`src`; reject `javascript:` and `data:` URLs.

## Defence in depth
Send a Content-Security-Policy without `unsafe-inline` scripts. CSP reduces impact but does not replace
correct encoding.

## Stored text and links (SEC-XSS-002)
Names, categories and comments, including bulk-uploaded ones, are text. Keep auto-escaping on, never wrap them
in `Markup()` or `mark_safe()`, do not auto-link them, and accept a user link only after checking that its
scheme is `http` or `https`.

## Spreadsheet formulas in exports (SEC-CSV-001)
A cell starting with `=`, `+`, `-`, `@`, tab or carriage return is a formula to Excel. Prefix such text cells with
`'` in every CSV or Excel export and leave real numbers untouched, so an exported `=HYPERLINK(...)` shows as text.

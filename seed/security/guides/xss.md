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

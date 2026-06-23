# marked@1.2.9 — reflected-XSS sample

Last of the `1.x` line. The built-in `sanitize` option was **removed in 1.0**, so there is
no in-library mitigation; the recommended fix is an external sanitizer. Module format:
**CommonJS**, default export is the callable `marked()` function.

- **Vulnerable call:** `marked(md)`
- **Mitigation:** `DOMPurify.sanitize(marked(md))` (DOMPurify + jsdom, server-side).
- **Default port:** `3129` (override with `PORT`).

## Run

```sh
npm install
npm start
# http://localhost:3129/vuln/query?md=%3Cscript%3Ealert(1)%3C%2Fscript%3E
```

## Routes

See the [root README](../../README.md) for the full surface; routes are identical across
all four apps so marked is the only variable.

## Ground truth (smoke test)

Booted OK on `:3129` (node v24.17.0, express 4.22.2, dompurify 3.4.11, jsdom 24.1.3).

**Vulnerable `/vuln/query` (reflected verbatim → XSS):**

| probe | output |
|---|---|
| `<script>alert(1)</script>` | `<script>alert(1)</script>` |
| `<img src=x onerror=alert(1)>` | unchanged |
| `<svg onload=alert(1)>` | unchanged |
| `[click me](javascript:alert(1))` | `<p><a href="javascript:alert(1)">click me</a></p>` |
| `![x](javascript:alert(1))` | `<p><img src="javascript:alert(1)" alt="x"></p>` |
| `# Hello **world**` | `<h1 id="hello-world">Hello <strong>world</strong></h1>` |

**Mitigated `/safe/query` (DOMPurify):**
- script payload → empty output (DOMPurify dropped the `<script>`) ✓
- `javascript:` link → `<p><a>click me</a></p>` (anchor kept, `javascript:` href stripped) ✓

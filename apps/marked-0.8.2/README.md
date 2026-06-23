# marked@0.8.2 — reflected-XSS sample

Last of the `0.x` line, where marked still ships a **built-in `sanitize` option**
(deprecated in 0.7, removed in 1.0). Module format: **CommonJS**, default export is the
callable `marked()` function.

- **Vulnerable call:** `marked(md)`
- **Mitigation (era-appropriate):** `marked(md, { sanitize: true })` — no external sanitizer.
  Note: 0.8.x prints a deprecation warning the first time `sanitize` is used.
- **Default port:** `3082` (override with `PORT`).

## Run

```sh
npm install
npm start
# http://localhost:3082/vuln/query?md=%3Cscript%3Ealert(1)%3C%2Fscript%3E
```

## Routes

See the [root README](../../README.md) for the full surface; routes are identical across
all four apps so marked is the only variable.

## Ground truth (smoke test)

Booted OK on `:3082` (node v24.17.0, express 4.22.2).

**Vulnerable `/vuln/query` (reflected verbatim → XSS):**

| probe | output |
|---|---|
| `<script>alert(1)</script>` | `<script>alert(1)</script>` |
| `<img src=x onerror=alert(1)>` | unchanged |
| `<svg onload=alert(1)>` | unchanged |
| `[click me](javascript:alert(1))` | `<p><a href="javascript:alert(1)">click me</a></p>` |
| `![x](javascript:alert(1))` | `<p><img src="javascript:alert(1)" alt="x"></p>` |
| `# Hello **world**` | `<h1 id="hello-world">Hello <strong>world</strong></h1>` |

**Mitigated `/safe/query` (built-in `sanitize: true`):**
- script payload → `<p>&lt;script&gt;alert(1)&lt;/script&gt;</p>` (HTML-escaped) ✓
- `javascript:` link → `<p>click me</p>` (link removed) ✓

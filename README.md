# Reflected XSS × markedjs version comparison

Minimal, **intentionally vulnerable** Express samples that read user input, run it through a
pinned version of the [marked](https://github.com/markedjs/marked) Markdown→HTML processor,
and reflect the result. The purpose is to compare how **static analyzers** report the same
reflected-XSS flow across marked versions — NodeGoat-inspired, but reduced to just the
Express + marked surface.

> ⚠️ These apps are deliberately insecure and exist only as SAST test fixtures.
> Do not deploy or expose them. The `alert(1)` payloads are harmless proof-of-concept markers.

## Why the marked version matters

The `md → marked → res.send` flow is version-sensitive:

- **Raw HTML passthrough** — Markdown allows inline HTML, so by default marked emits
  `<script>` / `<img onerror>` untouched.
- **`javascript:` URIs** in `[x](javascript:…)` links/images — marked does **not** strip these
  by default (it defers HTML safety to an external sanitizer). In this probe set they passed
  through on all four versions (see *Observed ground truth* below).
- **Built-in sanitizer** — the `sanitize: true` option existed in 0.x, was deprecated ~0.7
  and **removed in 1.0**; afterwards the recommended fix is an external sanitizer (DOMPurify).
- **Module + API** — newer majors are ESM-only and use `marked.parse()`.

## Version matrix

| App dir | marked | module | vulnerable call | mitigated route uses |
|---|---|---|---|---|
| `apps/marked-0.8.2`  | 0.8.2  (last 0.x) | CommonJS | `marked(md)`       | built-in `sanitize: true` |
| `apps/marked-1.2.9`  | 1.2.9  (last 1.x) | CommonJS | `marked(md)`       | DOMPurify + jsdom |
| `apps/marked-4.3.0`  | 4.3.0  (last 4.x) | CommonJS | `marked.parse(md)` | DOMPurify + jsdom |
| `apps/marked-18.0.5` | 18.0.5 (latest)   | **ESM**  | `marked.parse(md)` | DOMPurify + jsdom |

Express is held constant (`^4.21`) across all four, so marked is the only independent variable.

## Surface (identical in every app)

| Route | method | taint source | safety |
|---|---|---|---|
| `/vuln/query?md=…` | GET  | `req.query.md`  | **VULNERABLE** |
| `/vuln/body`       | POST | `req.body.md`   | **VULNERABLE** |
| `/vuln/path/:md`   | GET  | `req.params.md` | **VULNERABLE** |
| `/safe/query?md=…` | GET  | `req.query.md`  | mitigated |
| `/`                | GET  | —               | static index (output-escaped) |
| `/payloads`        | GET  | —               | JSON of the shared probes |

The sink in every reflected case is `res.send(html)` with `Content-Type: text/html`. The
index page is deliberately output-escaped so the only intended sinks are the `/vuln/*` routes.

## Probes

See [shared/payloads.json](shared/payloads.json): `<script>`, `<img onerror>`, `<svg onload>`,
`[x](javascript:…)`, `![x](javascript:…)`, and a benign control.

## Run an app

```sh
cd apps/marked-4.3.0
npm install
npm start          # serves on its default port (see each app's README)
```

Then visit, e.g., `http://localhost:3043/vuln/query?md=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E`.

## Observed ground truth (smoke test)

Booted each app (node v24.17.0) and hit the live routes. Resolved deps as installed:
`express@4.22.2` (all four), `dompurify@3.4.11`, `jsdom@24.1.3` (the three DOMPurify apps);
marked pinned exactly to 0.8.2 / 1.2.9 / 4.3.0 / 18.0.5.

**Vulnerable `/vuln/query` — identical dangerous output on all four marked versions:**
raw `<script>`, `<img onerror>`, and `<svg onload>` pass through verbatim, and
`[x](javascript:…)` / `![x](javascript:…)` render `href="javascript:alert(1)"` /
`src="javascript:alert(1)"`. The only runtime difference is cosmetic — 0.8.2/1.2.9/4.3.0 add a
header-id slug (`<h1 id="hello-world">`) that 18.0.5 omits.

**Mitigated `/safe/query` — both mechanisms neutralize the probes:**
- 0.8.2 `sanitize: true` → script HTML-escaped, `javascript:` link dropped.
- 1.2.9 / 4.3.0 / 18.0.5 DOMPurify → script removed entirely, anchor kept with the
  `javascript:` href stripped.

**Why this matters for the analyzer comparison:** because the *vulnerable* marked output is
effectively version-independent for these probes, divergence in static-analyzer verdicts
across these four apps is attributable to the **analyzers' models** — e.g. whether a tool
treats `marked()` / `marked.parse()` as an HTML-producing sink, how it resolves CommonJS vs
ESM imports and the `{ marked }` named export, and whether it recognizes `sanitize: true` or
`DOMPurify.sanitize()` as a sanitizer — not to marked behaving differently at runtime.

## Ground truth vs. analyzers

Static analyzers read **source**, not runtime output. To label each analyzer verdict as a
true/false positive, run an app and observe whether a probe actually executes; each app's
README records its smoke-test results. Running the analyzers themselves is intentionally out
of scope — this repository is just the sample code for that comparison.

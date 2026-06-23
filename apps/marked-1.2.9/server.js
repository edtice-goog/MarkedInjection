/*
 * INTENTIONALLY VULNERABLE SAMPLE — marked@1.2.9 (last 1.x; sanitize option removed)
 * Reflected + stored XSS via Markdown, for static-analysis comparison only. Do not deploy.
 *
 * marked 1.x: module.exports is the callable function -> `const marked = require('marked')`.
 *             The built-in `sanitize` option was removed in 1.0, so the recommended
 *             mitigation is an external sanitizer (DOMPurify, server-side via jsdom).
 */
const express = require('express');
const fs = require('fs');
const path = require('path');
const marked = require('marked');
const createDOMPurify = require('dompurify');
const { JSDOM } = require('jsdom');
const commentDao = require('./dao/comment-dao');

const DOMPurify = createDOMPurify(new JSDOM('').window);

const app = express();
app.use(express.urlencoded({ extended: false }));
app.use(express.json());

const PORT = process.env.PORT || 3129;
const MARKED_VERSION = '1.2.9';

const payloads = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', '..', 'shared', 'payloads.json'), 'utf8')
);

// --- render helpers ---------------------------------------------------------
// VULNERABLE: raw markdown -> HTML with no sanitization.
const render = (md) => marked(md);
// MITIGATED: sanitize marked's output with DOMPurify (sanitize option gone since 1.0).
const renderSafe = (md) => DOMPurify.sanitize(marked(md));

// --- VULNERABLE (reflected): user input -> marked -> res.send ----------------
app.get('/vuln/query', (req, res) => {
  const md = req.query.md || '';
  res.type('html').send(render(md)); // sink
});

app.post('/vuln/body', (req, res) => {
  const md = (req.body && req.body.md) || '';
  res.type('html').send(render(md)); // sink
});

app.get('/vuln/path/:md', (req, res) => {
  const md = req.params.md || '';
  res.type('html').send(render(md)); // sink
});

// --- MITIGATED (reflected) --------------------------------------------------
app.get('/safe/query', (req, res) => {
  const md = req.query.md || '';
  res.type('html').send(renderSafe(md)); // sanitized output
});

// --- VULNERABLE (stored): input -> DAO (in-memory) -> read -> marked -> send --
app.post('/comments', async (req, res) => {
  const md = (req.body && req.body.md) || '';
  const saved = await commentDao.save({ body: md }); // persist raw markdown
  res.status(201).json({ id: saved.id });
});

app.get('/comments', async (req, res) => {
  const all = await commentDao.findAll();
  const html = all.map((c) => render(c.body)).join('\n<hr>\n');
  res.type('html').send(html); // sink (stored)
});

app.get('/comments/:id', async (req, res) => {
  const c = await commentDao.findById(req.params.id);
  if (!c) return res.status(404).type('html').send('not found');
  res.type('html').send(render(c.body)); // sink (stored)
});

// --- MITIGATED (stored) -----------------------------------------------------
app.get('/safe/comments', async (req, res) => {
  const all = await commentDao.findAll();
  const html = all.map((c) => renderSafe(c.body)).join('\n<hr>\n');
  res.type('html').send(html); // sanitized stored output
});

// --- helpers / index (output-escaped; not part of the vulnerable flow) ------
app.get('/payloads', (req, res) => res.json(payloads));

app.get('/', (req, res) => {
  const items = payloads.payloads
    .map((p) => {
      const url = '/vuln/query?md=' + encodeURIComponent(p.input);
      return `<li><code>${escapeHtml(p.id)}</code> &mdash; <a href="${escapeHtml(url)}">${escapeHtml(p.input)}</a></li>`;
    })
    .join('\n');
  res.type('html').send(`<!doctype html>
<html><head><meta charset="utf-8"><title>marked@${MARKED_VERSION} XSS sample</title></head>
<body>
<h1>marked@${MARKED_VERSION} reflected + stored XSS sample</h1>
<p>Intentionally vulnerable. Reflected:
<code>/vuln/query?md=</code>, POST <code>/vuln/body</code>,
<code>/vuln/path/:md</code>, <code>/safe/query?md=</code>.</p>
<p>Stored (DAO): POST <code>/comments</code> (field <code>md</code>),
<code>/comments</code>, <code>/comments/:id</code>, <code>/safe/comments</code>.</p>
<h2>Probes (each link hits the vulnerable reflected query route)</h2>
<ul>
${items}
</ul>
</body></html>`);
});

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  })[c]);
}

app.listen(PORT, () => {
  console.log(`marked@${MARKED_VERSION} sample listening on http://localhost:${PORT}`);
});

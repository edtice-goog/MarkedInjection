/*
 * INTENTIONALLY VULNERABLE SAMPLE — marked@0.8.2 (last 0.x; built-in sanitizer present)
 * Reflected + stored XSS via Markdown, for static-analysis comparison only. Do not deploy.
 *
 * marked 0.x: module.exports is the callable function -> `const marked = require('marked')`.
 *             The built-in `sanitize: true` option (deprecated in 0.7, removed in 1.0) is
 *             the era-appropriate mitigation.
 */
const express = require('express');
const fs = require('fs');
const path = require('path');
const marked = require('marked');
const commentDao = require('./dao/comment-dao');

const app = express();
app.use(express.urlencoded({ extended: false }));
app.use(express.json());

const PORT = process.env.PORT || 3082;
const MARKED_VERSION = '0.8.2';

const payloads = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', '..', 'shared', 'payloads.json'), 'utf8')
);

// --- render helpers ---------------------------------------------------------
// VULNERABLE: raw markdown -> HTML with no sanitization.
const render = (md) => marked(md);
// MITIGATED (era-appropriate): marked's built-in sanitizer (removed in 1.0).
const renderSafe = (md) => marked(md, { sanitize: true });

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

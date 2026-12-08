// Simple self-hosted web proxy. Requires Node 18+ (built-in fetch). No dependencies.
// Set the PASSWORD environment variable before running.
const http = require('http');
const crypto = require('crypto');

const PASSWORD = process.env.PASSWORD;
const PORT = process.env.PORT || 8080;
if (!PASSWORD) {
  console.error('Set the PASSWORD environment variable first.');
  process.exit(1);
}

const TOKEN = crypto.createHmac('sha256', PASSWORD).update('proxy-session').digest('hex');

const page = (body) => `<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Web Proxy</title>
<style>
  body{font-family:system-ui,sans-serif;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0;background:#f4f4f6}
  form{background:#fff;padding:2rem;border-radius:12px;box-shadow:0 2px 12px #0002;width:min(92vw,420px)}
  input{width:100%;box-sizing:border-box;padding:.7rem;margin:.5rem 0;font-size:1rem;border:1px solid #bbb;border-radius:8px}
  button{width:100%;padding:.7rem;font-size:1rem;border:0;border-radius:8px;background:#2b59ff;color:#fff;cursor:pointer}
</style></head><body>${body}</body></html>`;

const loginPage = (err) => page(`<form method="POST" action="/login">
  <h2>Sign in</h2>${err ? '<p style="color:#c00">Wrong password</p>' : ''}
  <input type="password" name="password" placeholder="Password" autofocus>
  <button>Enter</button></form>`);

const homePage = () => page(`<form method="GET" action="/go">
  <h2>Web Proxy</h2>
  <input name="u" placeholder="example.com" autofocus>
  <button>Go</button></form>`);

function isAuthed(req) {
  const m = /(?:^|;\s*)auth=([a-f0-9]+)/.exec(req.headers.cookie || '');
  return !!m && m[1].length === TOKEN.length &&
    crypto.timingSafeEqual(Buffer.from(m[1]), Buffer.from(TOKEN));
}

function readBody(req) {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (c) => { data += c; if (data.length > 10000) req.destroy(); });
    req.on('end', () => resolve(data));
  });
}

// Block requests to localhost / private networks so the proxy can't be used to probe the host.
function isPrivateHost(hostname) {
  const h = hostname.toLowerCase();
  if (h === 'localhost' || h.endsWith('.local') || h.endsWith('.internal')) return true;
  if (h.includes(':')) return h === '::1' || h.startsWith('fc') || h.startsWith('fd') || h.startsWith('fe80');
  const p = h.split('.').map(Number);
  if (p.length === 4 && p.every((n) => n >= 0 && n <= 255)) {
    return p[0] === 10 || p[0] === 127 || p[0] === 0 ||
      (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
      (p[0] === 192 && p[1] === 168) || (p[0] === 169 && p[1] === 254);
  }
  return false;
}

const proxify = (abs) => '/go?u=' + encodeURIComponent(abs);

function resolveUrl(raw, base) {
  const t = raw.trim();
  if (!t || t.startsWith('#') || /^(javascript|data|mailto|tel|blob|about):/i.test(t)) return null;
  try { return proxify(new URL(t, base).href); } catch { return null; }
}

function rewriteHtml(html, base) {
  // Remove <base> tags, then rewrite common URL attributes.
  html = html.replace(/<base\b[^>]*>/gi, '');
  html = html.replace(/\b(href|src|action|poster)=("([^"]*)"|'([^']*)')/gi, (m, attr, q, dq, sq) => {
    const val = dq !== undefined ? dq : sq;
    const out = resolveUrl(val.replace(/&amp;/g, '&'), base);
    return out ? `${attr}="${out}"` : m;
  });
  return rewriteCss(html, base);
}

function rewriteCss(css, base) {
  return css.replace(/url\(\s*(['"]?)([^'")]+)\1\s*\)/gi, (m, q, val) => {
    const out = resolveUrl(val, base);
    return out ? `url("${out}")` : m;
  });
}

async function handleProxy(req, res, urlObj) {
  let target = urlObj.searchParams.get('u') || '';
  if (!/^https?:\/\//i.test(target)) target = 'https://' + target;

  let t;
  try { t = new URL(target); } catch {
    res.writeHead(400); return res.end('Invalid URL');
  }
  if (isPrivateHost(t.hostname)) { res.writeHead(403); return res.end('Blocked host'); }

  try {
    const upstream = await fetch(t.href, {
      redirect: 'follow',
      headers: {
        'user-agent': req.headers['user-agent'] || 'Mozilla/5.0',
        'accept': req.headers['accept'] || '*/*',
        'accept-language': req.headers['accept-language'] || 'en-US,en;q=0.9',
      },
    });

    const finalUrl = upstream.url;
    const type = upstream.headers.get('content-type') || 'application/octet-stream';
    const headers = { 'content-type': type };

    if (/text\/html/i.test(type)) {
      const html = rewriteHtml(await upstream.text(), finalUrl);
      res.writeHead(upstream.status, headers);
      return res.end(html);
    }
    if (/text\/css/i.test(type)) {
      const css = rewriteCss(await upstream.text(), finalUrl);
      res.writeHead(upstream.status, headers);
      return res.end(css);
    }
    const buf = Buffer.from(await upstream.arrayBuffer());
    res.writeHead(upstream.status, headers);
    res.end(buf);
  } catch (e) {
    res.writeHead(502, { 'content-type': 'text/plain' });
    res.end('Could not fetch that page: ' + e.message);
  }
}

http.createServer(async (req, res) => {
  const urlObj = new URL(req.url, 'http://localhost');

  if (req.method === 'POST' && urlObj.pathname === '/login') {
    const body = new URLSearchParams(await readBody(req));
    const given = crypto.createHmac('sha256', body.get('password') || '').update('proxy-session').digest('hex');
    if (given === TOKEN) {
      res.writeHead(302, {
        'set-cookie': `auth=${TOKEN}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=2592000`,
        location: '/',
      });
      return res.end();
    }
    res.writeHead(401, { 'content-type': 'text/html' });
    return res.end(loginPage(true));
  }

  if (!isAuthed(req)) {
    res.writeHead(200, { 'content-type': 'text/html' });
    return res.end(loginPage(false));
  }

  if (urlObj.pathname === '/go' && urlObj.searchParams.get('u')) {
    return handleProxy(req, res, urlObj);
  }

  res.writeHead(200, { 'content-type': 'text/html' });
  res.end(homePage());
}).listen(PORT, () => console.log('Proxy running on port ' + PORT));

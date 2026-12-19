'use strict';
// Clytonic Tech private proxy: HTTP + HTTPS (CONNECT) forward proxy with username/password.
// Run it on your VPS. It refuses to start without credentials, so it is never an open proxy.
const http = require('http');
const net = require('net');
const { resolvePublic } = require('../lib/guard');

const PORT = +process.env.PROXY_PORT || 8888;
const BIND = process.env.PROXY_BIND || '0.0.0.0';
const USER = process.env.PROXY_USER || '';
const PASS = process.env.PROXY_PASS || '';
const PORTS = new Set((process.env.ALLOWED_PORTS || '80,443,8080,8443').split(',').map(Number));
const MAX_CONN = +process.env.MAX_CONNECTIONS || 500;
const IDLE_MS = 120000;

if (!USER || PASS.length < 8) { console.error('Set PROXY_USER and PROXY_PASS (8+ characters) before starting.'); process.exit(1); }
const EXPECT = 'Basic ' + Buffer.from(USER + ':' + PASS).toString('base64');

const fails = new Map(); // ip -> {n, until}
const ipOf = s => (s.remoteAddress || '').replace('::ffff:', '');
function locked(ip) { const f = fails.get(ip); return f && f.until > Date.now(); }
function authed(req, ip) {
  if (locked(ip)) return false;
  const h = req.headers['proxy-authorization'] || '';
  const ok = h.length === EXPECT.length && require('crypto').timingSafeEqual(Buffer.from(h), Buffer.from(EXPECT));
  if (!ok) { const f = fails.get(ip) || { n: 0, until: 0 }; f.n++; if (f.n >= 8) { f.until = Date.now() + 15 * 60000; f.n = 0; } fails.set(ip, f); }
  else fails.delete(ip);
  return ok;
}
setInterval(() => { for (const [k, v] of fails) if (v.until < Date.now() && !v.n) fails.delete(k); }, 600000).unref();

let active = 0;
const deny = (res) => { res.writeHead(407, { 'Proxy-Authenticate': 'Basic realm="Clytonic Tech"', 'Content-Length': 0, Connection: 'close' }); res.end(); };
const log = (...a) => console.log(new Date().toISOString(), ...a);

// Plain HTTP requests (absolute-URI form)
const server = http.createServer(async (req, res) => {
  const ip = ipOf(req.socket);
  if (!authed(req, ip)) return deny(res);
  if (active >= MAX_CONN) { res.writeHead(503); return res.end(); }
  let u; try { u = new URL(req.url); } catch (_) { res.writeHead(400); return res.end('Use this as an HTTP proxy.'); }
  const port = +u.port || 80;
  if (u.protocol !== 'http:' || !PORTS.has(port)) { res.writeHead(403); return res.end('Blocked'); }
  try {
    const target = await resolvePublic(u.hostname);
    const headers = { ...req.headers }; delete headers['proxy-authorization']; delete headers['proxy-connection']; headers.host = u.host;
    active++;
    const up = http.request({ host: target, port, method: req.method, path: u.pathname + u.search, headers, timeout: IDLE_MS }, r => {
      res.writeHead(r.statusCode, r.headers); r.pipe(res);
    });
    up.on('timeout', () => up.destroy());
    up.on('error', () => { if (!res.headersSent) res.writeHead(502); res.end(); });
    res.on('close', () => { active--; up.destroy(); });
    req.pipe(up);
  } catch (e) { res.writeHead(502); res.end(e.message); }
});

// HTTPS and everything else (CONNECT tunnel)
server.on('connect', async (req, client, head) => {
  const ip = ipOf(client);
  client.on('error', () => {});
  if (!authed(req, ip)) { client.end('HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="Clytonic Tech"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'); return; }
  const i = req.url.lastIndexOf(':'); const host = req.url.slice(0, i).replace(/^\[|\]$/g, ''); const port = +req.url.slice(i + 1);
  if (!PORTS.has(port) || active >= MAX_CONN) { client.end('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n'); return; }
  try {
    const target = await resolvePublic(host);
    active++;
    const up = net.connect({ host: target, port }, () => {
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head && head.length) up.write(head);
      up.pipe(client); client.pipe(up);
    });
    const end = () => { try { up.destroy(); client.destroy(); } catch (_) {} };
    up.setTimeout(IDLE_MS, end); client.setTimeout(IDLE_MS, end);
    up.on('error', () => { try { client.end('HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n'); } catch (_) {} });
    up.on('close', () => { active--; end(); });
    client.on('close', end);
  } catch (_) { client.end('HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n'); }
});

server.on('clientError', (_, s) => s.destroy());
server.listen(PORT, BIND, () => log(`Clytonic proxy listening on ${BIND}:${PORT} (ports ${[...PORTS].join(',')})`));

'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { cleanHost, validHost, resolvePublic } = require('./lib/guard');
const net = require('net');
const dnsP = require('dns').promises;
const { probe, scanOne, dnsLookup, portCheck, pool, trace, tlsVersions, subdomains } = require('./lib/scanner');

const PORT = process.env.PORT || 3000;
const ACCESS_KEY = process.env.ACCESS_KEY || '';
const ACCESS_USER = process.env.ACCESS_USER || '';
const MAX_HOSTS = +process.env.MAX_HOSTS || 500;
const MAX_CONCURRENCY = +process.env.MAX_CONCURRENCY || 50;
const RATE = +process.env.RATE_LIMIT_PER_MIN || 60;
const PUBLIC = path.join(__dirname, 'public');
const COMMON_PORTS = [21, 22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 3306, 5432, 6379, 8080, 8443];

// ---- rate limiting (per IP, sliding minute) ----
const hits = new Map();
setInterval(() => hits.clear(), 60000).unref();
function limited(ip) { const n = (hits.get(ip) || 0) + 1; hits.set(ip, n); return n > RATE; }

function clientIp(req) { return (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim(); }
function keyOk(req) {
  if (!ACCESS_KEY) return true;
  const same = (x, y) => { const a = Buffer.from(String(x || '')), b = Buffer.from(y); return a.length === b.length && crypto.timingSafeEqual(a, b); };
  const passOk = same(req.headers['x-access-key'], ACCESS_KEY);
  const userOk = ACCESS_USER ? same(req.headers['x-access-user'], ACCESS_USER) : true;
  return passOk && userOk;
}
function json(res, code, obj) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(obj));
}
function body(req) {
  return new Promise((resolve, reject) => {
    let d = ''; req.on('data', c => { d += c; if (d.length > 1e6) { reject(new Error('Body too large')); req.destroy(); } });
    req.on('end', () => { try { resolve(d ? JSON.parse(d) : {}); } catch (e) { reject(new Error('Invalid JSON')); } });
  });
}
const num = (v, min, max, def) => { v = parseInt(v, 10); return Number.isFinite(v) ? Math.min(max, Math.max(min, v)) : def; };
const hostsFrom = list => [...new Set((Array.isArray(list) ? list : String(list || '').split(/[\s,;]+/)).map(cleanHost).filter(h => h && validHost(h)))];

const SEC = {
  'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:"
};
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.ico': 'image/x-icon' };

function serveStatic(req, res) {
  let p = decodeURIComponent(req.url.split('?')[0]);
  if (p === '/') p = '/index.html';
  const file = path.normalize(path.join(PUBLIC, p));
  if (!file.startsWith(PUBLIC) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) { res.writeHead(404); return res.end('Not found'); }
  res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream', ...SEC });
  fs.createReadStream(file).pipe(res);
}

const routes = {
  async 'POST /api/scan'(req, res, b) {
    const hosts = hostsFrom(b.hosts);
    if (!hosts.length) return json(res, 400, { error: 'No valid hosts provided' });
    if (hosts.length > MAX_HOSTS) return json(res, 400, { error: `Max ${MAX_HOSTS} hosts per scan` });
    const target = b.target ? cleanHost(b.target) : '';
    const port = num(b.port, 1, 65535, 443), timeout = num(b.timeout, 500, 15000, 5000);
    const conc = num(b.concurrency, 1, MAX_CONCURRENCY, 20), httpProbe = !!b.http;
    res.writeHead(200, { 'Content-Type': 'application/x-ndjson', 'Cache-Control': 'no-store', 'X-Accel-Buffering': 'no' });
    let aborted = false; req.on('close', () => { aborted = true; });
    await pool(hosts, conc, h => aborted ? { sni: h, ok: false, error: 'aborted' } : scanOne({ sni: h, target, port, timeout, http: httpProbe }),
      r => { if (!aborted) res.write(JSON.stringify(r) + '\n'); });
    res.end();
  },
  async 'POST /api/cert'(req, res, b) {
    const host = cleanHost(b.host); const port = num(b.port, 1, 65535, 443);
    const ip = await resolvePublic(host);
    json(res, 200, await probe({ ip, port, sni: host, timeout: 8000, http: true, chain: true }));
  },
  async 'POST /api/dns'(req, res, b) {
    const host = cleanHost(b.host); if (!validHost(host)) throw new Error('Invalid host');
    json(res, 200, { host, records: await dnsLookup(host) });
  },
  async 'POST /api/ports'(req, res, b) {
    const host = cleanHost(b.host); const ip = await resolvePublic(host);
    const ports = (Array.isArray(b.ports) && b.ports.length ? b.ports : COMMON_PORTS).map(Number).filter(p => p > 0 && p < 65536).slice(0, 25);
    const results = []; await pool(ports, 10, p => portCheck(ip, p), r => results.push(r));
    json(res, 200, { host, ip, results: results.sort((a, b) => a.port - b.port) });
  },
  async 'POST /api/trace'(req, res, b) { json(res, 200, await trace(String(b.url || ''))); },
  async 'POST /api/tlsversions'(req, res, b) {
    const host = cleanHost(b.host); const port = num(b.port, 1, 65535, 443);
    const ip = await resolvePublic(host);
    json(res, 200, { host, ip, port, versions: await tlsVersions(ip, host, port) });
  },
  async 'POST /api/subdomains'(req, res, b) {
    const d = cleanHost(b.domain);
    if (!validHost(d) || net.isIP(d) || !d.includes('.')) throw new Error('Enter a domain such as example.com');
    json(res, 200, { domain: d, found: await subdomains(d) });
  },
  async 'POST /api/reverse'(req, res, b) {
    const ip = cleanHost(b.ip); if (!net.isIP(ip)) throw new Error('Enter an IP address');
    await resolvePublic(ip);
    let names = []; try { names = await dnsP.reverse(ip); } catch (_) {}
    json(res, 200, { ip, names });
  },
  async 'GET /api/health'(req, res) { json(res, 200, { ok: true, name: 'Clytonic Tech', node: process.version, locked: !!ACCESS_KEY, userRequired: !!ACCESS_USER, maxHosts: MAX_HOSTS }); }
};

http.createServer(async (req, res) => {
  const key = `${req.method} ${req.url.split('?')[0]}`;
  const handler = routes[key];
  if (!handler) return req.method === 'GET' ? serveStatic(req, res) : json(res, 404, { error: 'Not found' });
  if (key !== 'GET /api/health') {
    if (!keyOk(req)) return json(res, 401, { error: 'Invalid or missing access key' });
    if (limited(clientIp(req))) return json(res, 429, { error: 'Rate limit reached. Try again in a minute.' });
  }
  try {
    const b = req.method === 'POST' ? await body(req) : {};
    await handler(req, res, b);
  } catch (e) {
    if (!res.headersSent) json(res, 400, { error: e.message });
    else res.end();
  }
}).listen(PORT, '0.0.0.0', () => console.log(`Clytonic Tech running on :${PORT}${ACCESS_KEY ? ' (access key required)' : ' (open access, set ACCESS_KEY)'}`));

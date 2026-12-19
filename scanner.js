'use strict';
const tls = require('tls');
const net = require('net');
const dns = require('dns').promises;
const { resolvePublic } = require('./guard');

const sanList = c => (c && c.subjectaltname ? c.subjectaltname.split(', ').map(s => s.replace(/^(DNS|IP Address):/, '')) : []);
const daysLeft = c => (c && c.valid_to ? Math.floor((new Date(c.valid_to) - Date.now()) / 864e5) : null);

function certInfo(c) {
  if (!c || !c.subject) return null;
  return {
    subject: c.subject.CN || Object.values(c.subject).join(', '),
    issuer: c.issuer ? (c.issuer.O || c.issuer.CN || '') : '',
    validFrom: c.valid_from, validTo: c.valid_to, daysLeft: daysLeft(c),
    san: sanList(c), serial: c.serialNumber, fingerprint256: c.fingerprint256
  };
}

/**
 * TLS handshake probe. Connects to `ip:port` and presents `sni` as the server name.
 * opts.http adds a HEAD request with Host: sni. opts.chain returns the cert chain.
 */
function probe({ ip, port = 443, sni, timeout = 5000, http = false, chain = false }) {
  return new Promise(resolve => {
    const t0 = Date.now();
    let tTcp = null, done = false, buf = '';
    const out = { sni, ip, port, ok: false };
    const finish = (extra) => {
      if (done) return; done = true;
      Object.assign(out, extra || {});
      try { sock.destroy(); } catch (_) {}
      resolve(out);
    };
    const opts = { host: ip, port, rejectUnauthorized: false, ALPNProtocols: ['h2', 'http/1.1'], timeout };
    if (sni && !net.isIP(sni)) opts.servername = sni;
    const sock = tls.connect(opts);
    sock.once('lookup', () => {});
    sock.once('connect', () => { tTcp = Date.now() - t0; });
    sock.once('secureConnect', () => {
      const cert = sock.getPeerCertificate(chain);
      const info = {
        ok: true, tcpMs: tTcp, tlsMs: Date.now() - t0 - (tTcp || 0), totalMs: Date.now() - t0,
        tls: sock.getProtocol(), cipher: (sock.getCipher() || {}).name, alpn: sock.alpnProtocol || null,
        trusted: sock.authorized, trustError: sock.authorized ? null : String(sock.authorizationError || ''),
        cert: certInfo(cert)
      };
      if (chain) {
        const seen = new Set(); const list = []; let c = cert;
        while (c && c.fingerprint256 && !seen.has(c.fingerprint256) && list.length < 8) {
          seen.add(c.fingerprint256); list.push(certInfo(c)); c = c.issuerCertificate;
        }
        info.chain = list;
      }
      if (!http) return finish(info);
      Object.assign(out, info);
      sock.write(`HEAD / HTTP/1.1\r\nHost: ${sni || ip}\r\nUser-Agent: ClytonicTech/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n`);
    });
    sock.on('data', d => {
      buf += d.toString('latin1');
      if (buf.includes('\r\n\r\n') || buf.length > 8192) {
        const head = buf.split('\r\n\r\n')[0].split('\r\n');
        const m = /^HTTP\/[\d.]+ (\d{3})/.exec(head[0] || '');
        const h = {};
        head.slice(1).forEach(l => { const i = l.indexOf(':'); if (i > 0) h[l.slice(0, i).toLowerCase()] = l.slice(i + 1).trim(); });
        finish({ httpStatus: m ? +m[1] : null, server: h.server || null, location: h.location || null, via: h.via || null });
      }
    });
    sock.once('timeout', () => finish({ error: 'timeout' }));
    sock.once('error', e => finish({ error: e.code || e.message }));
    sock.once('close', () => finish());
  });
}

async function scanOne({ sni, target, port, timeout, http }) {
  try {
    const ip = await resolvePublic(target || sni);
    return await probe({ ip, port, sni, timeout, http });
  } catch (e) {
    return { sni, ok: false, error: e.message };
  }
}

async function dnsLookup(host) {
  const types = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT'];
  const out = {};
  await Promise.all(types.map(async t => {
    try { out[t] = await dns.resolve(host, t); } catch (_) { out[t] = []; }
  }));
  return out;
}

function portCheck(ip, port, timeout = 3000) {
  return new Promise(resolve => {
    const t0 = Date.now(); const s = net.connect({ host: ip, port, timeout });
    s.once('connect', () => { s.destroy(); resolve({ port, open: true, ms: Date.now() - t0 }); });
    s.once('timeout', () => { s.destroy(); resolve({ port, open: false, state: 'filtered' }); });
    s.once('error', () => resolve({ port, open: false, state: 'closed' }));
  });
}

async function pool(items, limit, worker, onResult) {
  let i = 0;
  const run = async () => { while (i < items.length) { const idx = i++; onResult(await worker(items[idx], idx)); } };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, run));
}


const http = require('http');
const https = require('https');
const { cleanHost, validHost } = require('./guard');

// Follow redirects hop by hop. Every hop is resolved and checked against the private-address guard.
async function trace(startUrl, maxHops = 10) {
  let url;
  try { url = new URL(/^[a-z]+:\/\//i.test(startUrl) ? startUrl : 'https://' + startUrl); } catch (_) { throw new Error('Invalid URL'); }
  const hops = []; let last = null;
  for (let i = 0; i < maxHops; i++) {
    if (!/^https?:$/.test(url.protocol)) throw new Error('Only http and https are supported');
    const host = url.hostname.replace(/^\[|\]$/g, '');
    const ip = await resolvePublic(host);
    const t0 = Date.now();
    const r = await new Promise(resolve => {
      const lib = url.protocol === 'https:' ? https : http;
      const req = lib.request({ host: ip, port: url.port || (url.protocol === 'https:' ? 443 : 80), method: 'GET', path: url.pathname + url.search,
        headers: { Host: url.host, 'User-Agent': 'ClytonicTech/1.0', Accept: '*/*' }, servername: net.isIP(host) ? undefined : host, rejectUnauthorized: false, timeout: 8000 },
        res => { res.destroy(); resolve({ status: res.statusCode, headers: res.headers }); });
      req.on('timeout', () => { req.destroy(); resolve({ error: 'timeout' }); });
      req.on('error', e => resolve({ error: e.code || e.message }));
      req.end();
    });
    const hop = { url: url.href, ip, ms: Date.now() - t0, status: r.status || null, error: r.error || null, server: r.headers && r.headers.server || null };
    hops.push(hop); last = r;
    const loc = r.headers && r.headers.location;
    if (r.status >= 300 && r.status < 400 && loc) { url = new URL(loc, url); continue; }
    break;
  }
  const h = (last && last.headers) || {};
  const audit = [
    ['strict-transport-security', 'HSTS'], ['content-security-policy', 'Content-Security-Policy'], ['x-frame-options', 'X-Frame-Options'],
    ['x-content-type-options', 'X-Content-Type-Options'], ['referrer-policy', 'Referrer-Policy'], ['permissions-policy', 'Permissions-Policy']
  ].map(([k, label]) => ({ header: label, present: !!h[k], value: h[k] || null }));
  return { hops, final: hops[hops.length - 1].url, tooMany: hops.length >= maxHops && last && last.status >= 300 && last.status < 400, headers: h, audit };
}

// Which TLS versions does the server accept?
async function tlsVersions(ip, host, port = 443) {
  const vs = ['TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3'];
  return Promise.all(vs.map(v => new Promise(resolve => {
    const s = tls.connect({ host: ip, port, servername: net.isIP(host) ? undefined : host, minVersion: v, maxVersion: v, rejectUnauthorized: false, timeout: 5000, ciphers: 'ALL:@SECLEVEL=0' });
    s.once('secureConnect', () => { const c = s.getCipher(); s.destroy(); resolve({ version: v, supported: true, cipher: c && c.name }); });
    s.once('timeout', () => { s.destroy(); resolve({ version: v, supported: false }); });
    s.once('error', () => resolve({ version: v, supported: false }));
  })));
}

const SUBS = ['www','mail','remote','blog','webmail','server','ns1','ns2','smtp','secure','vpn','m','shop','ftp','api','dev','staging','test','portal','admin','cdn','static','assets','img','images','app','apps','beta','docs','support','status','git','gitlab','jenkins','ci','grafana','kibana','monitor','db','mysql','sql','mx','mx1','imap','pop','cloud','auth','sso','login','id','account','accounts','dashboard','panel','cpanel','store','media','video','download','files','upload','old','new','demo','internal','intranet','proxy','gateway','edge','lb','stage','uat','qa','sandbox','help','forum','news','careers','payments','pay','billing','web','ws','socket','chat'];
async function subdomains(domain) {
  const found = [];
  await pool(SUBS, 20, async sub => {
    const name = sub + '.' + domain;
    const r = { name, a: [], aaaa: [], cname: [] };
    await Promise.all([['a','resolve4'],['aaaa','resolve6'],['cname','resolveCname']].map(async ([k, fn]) => { try { r[k] = await dns[fn](name); } catch (_) {} }));
    return r;
  }, r => { if (r.a.length || r.aaaa.length || r.cname.length) found.push(r); });
  return found.sort((x, y) => x.name.localeCompare(y.name));
}

module.exports = { probe, scanOne, dnsLookup, portCheck, pool, trace, tlsVersions, subdomains };

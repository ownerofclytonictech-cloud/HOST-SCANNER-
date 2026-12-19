'use strict';
const tls = require('tls');
const net = require('net');
const dns = require('dns').promises;
const http = require('http');
const https = require('https');
const { cleanHost, validHost, resolvePublic } = require('./guard');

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
        ok: true, tcpMs: tTcp, tls

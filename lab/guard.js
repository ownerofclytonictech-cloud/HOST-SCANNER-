'use strict';
const dns = require('dns').promises;
const net = require('net');

const ALLOW_PRIVATE = process.env.ALLOW_PRIVATE === 'true';

function privateV4(ip) {
  const [a, b] = ip.split('.').map(Number);
  return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) || a >= 224;
}
function privateV6(ip) {
  const l = ip.toLowerCase();
  if (l === '::1' || l === '::') return true;
  if (/^(fc|fd|fe8|fe9|fea|feb)/.test(l)) return true;
  const m = l.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  return m ? privateV4(m[1]) : false;
}
function isPrivate(ip) {
  if (net.isIPv4(ip)) return privateV4(ip);
  if (net.isIPv6(ip)) return privateV6(ip);
  return true;
}

const HOST_RE = /^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i;
function cleanHost(input) {
  let h = String(input || '').trim().toLowerCase();
  h = h.replace(/^[a-z]+:\/\//, '').split('/')[0].split('?')[0];
  if (h.startsWith('[')) return h.replace(/^\[|\].*$/g, '');
  if (h.includes(':') && net.isIP(h) === 0) h = h.split(':')[0];
  return h;
}
function validHost(h) { return net.isIP(h) !== 0 || HOST_RE.test(h); }

// Resolve to a public IP (blocks SSRF into private networks).
async function resolvePublic(host) {
  if (!validHost(host)) throw new Error('Invalid host');
  if (net.isIP(host)) {
    if (!ALLOW_PRIVATE && isPrivate(host)) throw new Error('Private addresses are blocked');
    return host;
  }
  const list = await dns.lookup(host, { all: true });
  if (!list.length) throw new Error('No DNS records');
  const pub = ALLOW_PRIVATE ? list : list.filter(r => !isPrivate(r.address));
  if (!pub.length) throw new Error('Host resolves to a private address');
  return pub[0].address;
}

module.exports = { cleanHost, validHost, resolvePublic, isPrivate };

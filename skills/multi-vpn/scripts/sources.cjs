'use strict';

const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const {domainToASCII} = require('node:url');


const protectedDomains = [
  'chatgpt.com', 'openai.com', 'oaistatic.com', 'oaiusercontent.com', 'anthropic.com', 'claude.ai', 'claude.com', 'github.com', 'github.io',
  'githubusercontent.com', 'githubassets.com', 'githubcopilot.com'
];

function privateAddress(address) {
  if (typeof address !== 'string') return false;
  if (net.isIPv6(address)) return !address.includes('%') && /^f[cd][0-9a-f]{2}:/i.test(address);
  if (!net.isIPv4(address)) return false;
  const [first, second] = address.split('.').map(Number);
  return first === 10 || (first === 172 && second >= 16 && second <= 31) ||
    (first === 192 && second === 168);
}

function hostname(value) {
  if (typeof value !== 'string') throw Error('Expected a VPN intranet hostname');
  const result = value.toLowerCase().replace(/\.$/, '');
  const label = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
  if (result.length > 253 || !result.includes('.') || net.isIP(result) || domainToASCII(result) !== result ||
      !result.split('.').every(part => label.test(part)) ||
      protectedDomains.some(domain => result === domain || result.endsWith('.' + domain)))
    throw Error('Invalid or protected VPN intranet hostname');
  return result;
}

function readSource(source) {
  if (!source || typeof source.path !== 'string' || !path.isAbsolute(source.path) ||
      !['hosts', 'frpc-toml'].includes(source.type))
    throw Error('Expected a VPN intranet source with type and absolute path');
  const stat = fs.statSync(source.path);
  if (!stat.isFile() || stat.size > 256 * 1024) throw Error('Invalid VPN intranet source file');
  const data = fs.readFileSync(source.path, 'utf8');
  if (source.type === 'hosts') {
    return data.split(/\r?\n/).flatMap(line => {
      const fields = line.split('#', 1)[0].trim().split(/\s+/);
      if (!fields[0]) return [];
      const [address, ...names] = fields;
      if (!names.length) throw Error('Expected addresses followed by hostnames');
      return names.map(name => [name, address]);
    });
  }
  if (data.includes('{{')) throw Error('Use a hosts-format source for templated frpc configs');
  const {parse} = require('smol-toml');
  let config;
  try { config = parse(data); }
  catch { throw Error('Invalid frpc TOML'); } // Parser diagnostics can quote credentials.
  const {serverAddr, proxies = [], includes = [], start = []} = config;
  if (!privateAddress(serverAddr)) throw Error('The frpc server needs a private IP; use a hosts-format source for separate ingress addresses');
  if (!Array.isArray(includes) || includes.length) throw Error('Use a hosts-format source for frpc configs with includes');
  if (!Array.isArray(proxies) || !Array.isArray(start) || start.some(name => typeof name !== 'string'))
    throw Error('Invalid frpc proxies or start list');
  const selected = new Set(start);
  return proxies.flatMap(proxy => {
    if (!proxy || typeof proxy !== 'object' || Array.isArray(proxy) ||
        (proxy.enabled !== undefined && typeof proxy.enabled !== 'boolean')) throw Error('Invalid frpc proxy');
    if (proxy.enabled === false || (selected.size && !selected.has(proxy.name)) ||
        !['http', 'https'].includes(proxy.type)) return [];
    const names = proxy.customDomains ?? [];
    if (!Array.isArray(names)) throw Error('Invalid frpc customDomains');
    return names.map(name => [name, serverAddr]);
  });
}

function desiredHosts(sources = []) {
  if (!Array.isArray(sources)) throw Error('vpnIntranetSources must be an array');
  const hosts = new Map();
  for (const source of sources) {
    for (const [name, literal] of readSource(source)) {
      const domain = hostname(name);
      if (!privateAddress(literal)) throw Error('VPN intranet addresses must be RFC1918 or IPv6 ULA');
      const address = net.isIPv6(literal) ? new URL('http://[' + literal + ']').hostname.slice(1, -1) : literal;
      if (hosts.has(domain) && hosts.get(domain) !== address) throw Error('Conflicting VPN intranet addresses');
      hosts.set(domain, address);
      if (hosts.size > 512) throw Error('Too many VPN intranet hosts');
    }
  }
  return Object.fromEntries([...hosts].sort(([a], [b]) => a.localeCompare(b)));
}

function desiredZones(value = {}) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).some(key => !['domains', 'dnsOnly'].includes(key)))
    throw Error('vpnIntranetZones must contain only domains and dnsOnly arrays');
  function normalize(list = []) {
    if (!Array.isArray(list) || list.length > 64) throw Error('Invalid VPN intranet zone list');
    return [...new Set(list.map(entry => {
      const childrenOnly = typeof entry === 'string' && entry.startsWith('.');
      const domain = hostname(childrenOnly ? entry.slice(1) : entry);
      if (protectedDomains.some(protectedDomain => protectedDomain.endsWith('.' + domain)))
        throw Error('VPN intranet zone overlaps a protected hostname');
      return childrenOnly ? '.' + domain : domain;
    }))].sort();
  }
  return {domains: normalize(value.domains), dnsOnly: normalize(value.dnsOnly)};
}

module.exports = {desiredHosts, desiredZones, hostname, privateAddress};

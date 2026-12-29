'use strict';

const net = require('node:net');
const fs = require('node:fs');
const os = require('node:os');

// Only consult the current root-owned workers. The log path is opaque: no
// display name, server, credential or management port enters the snapshot.
const logs = '/Library/Application Support/Tunnelblick/Logs/';
const worker = /^\s*0\s+\/(?:Library\/Application Support\/Tunnelblick|Applications)\/Tunnelblick\.app\/Contents\/Resources\/openvpn\/openvpn-[^/\s]+\/openvpn\s+--daemon --log-append (.+?\.openvpn\.log) --cd /;
function lastAddress(file) {
  if (!file.startsWith(logs) || file.slice(logs.length).includes('/')) return null;
  const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.uid !== 0 || (stat.mode & 0o022)) return null;
    return readState(fd, stat.size);
  } finally { fs.closeSync(fd); }
}

// Long-lived sessions can have days of traffic logs after CONNECTED.
// Search newest first; preserve the split line and never skip a newer state.
function readState(fd, end) {
  const buf = Buffer.alloc(Math.min(96 * 1024, end));
  let carry = '';
  while (end > 0) {
    const size = Math.min(end, buf.length);
    end -= size;
    if (fs.readSync(fd, buf, 0, size, end) !== size) return null;
    const text = buf.toString('latin1', 0, size) + carry;
    const boundary = end === 0 ? 0 : text.indexOf('\n') + 1;
    if (end && !boundary) return null; // no complete line in a full block
    carry = text.slice(0, boundary);
    const result = newestState(text.slice(boundary));
    if (result !== undefined) return result;
  }
  return null;
}

function newestState(log) {
  const state = [...log.matchAll(/^\S+ \S+ (MANAGEMENT: >STATE:[^\r\n]*|OpenVPN \d+\.\d+[^\r\n]*|SIGTERM\[[^\r\n]*)/gm)].at(-1);
  if (!state) return undefined;
  const match = /^MANAGEMENT: >STATE:\d+,CONNECTED,SUCCESS,([^,]+),/.exec(state[1]);
  return match && net.isIPv4(match[1]) ? match[1] : null;
}

function connectedAddress(log) {
  return newestState(log) ?? null;
}

function tunnelblick(run, links = os.networkInterfaces(), address = lastAddress) {
  let ids;
  try {
    ids = run('/usr/bin/pgrep', ['-x','-U','0','openvpn']).trim().split(/\s+/).filter(x => /^\d+$/.test(x));
  } catch (err) { return err.status === 1 ? [] : null; }
  if (!ids.length) return [];
  try {
    const rows = run('/bin/ps', ['-ww','-p',ids.join(','),'-o','uid=,command=']).trimEnd().split('\n');
    const active = [];
    for (const row of rows) {
      const file = worker.exec(row)?.[1];
      if (!file) continue;
      let ip;
      try { ip = address(file); } catch { ip = null; }
      const matches = Object.keys(links).filter(n =>
        /^utun\d+$/.test(n) && links[n].some(a => a.address === ip));
      active.push(matches.length === 1 ? matches[0] : null);
    }
    return active;
  } catch { return null; }
}

function minimumPrefix(ip) {
  if (typeof ip !== 'string' || !net.isIPv4(ip)) return null;
  const [a,b] = ip.split('.').map(Number);
  if (a === 10) return 8;
  if (a === 172 && b >= 16 && b <= 31) return 12;
  if (a === 192 && b === 168) return 16;
  return null;
}

function integer(parts) {
  return parts.concat([0,0,0]).slice(0,4).reduce((n,x) => n * 256 + x, 0);
}

// route get can return a cloned /32. Require its underlying private prefix
// in netstat too. Ignore cached host entries and split defaults from a TUN.
function owners(ip, table) {
  const minimum = minimumPrefix(ip);
  if (!minimum) throw Error('Expected an RFC1918 IPv4 route probe');
  const target = integer(ip.split('.').map(Number));
  let longest = 0;
  const devices = new Set();
  for (const line of table.split('\n')) {
    const [dst,,flags,nic] = line.trim().split(/\s+/);
    if (!nic || !flags.includes('U') || flags.includes('W') || flags.includes('I') ||
        !/^\d+(?:\.\d+){0,3}(?:\/\d+)?$/.test(dst)) continue;
    const [prefix,len] = dst.split('/');
    const parts = prefix.split('.').map(Number);
    const bits = Number(len ?? parts.length * 8);
    if (bits < minimum || bits > 32 || bits < longest || parts.some(x => x > 255)) continue;
    const size = 2 ** (32 - bits);
    if (Math.floor(integer(parts)/size) !== Math.floor(target/size)) continue;
    if (bits > longest) devices.clear();
    longest = bits;
    devices.add(nic);
  }
  return devices;
}

function resolve(ip, live, run, table) {
  const unknown = {via:'tunnelblick',device:null};
  if (!minimumPrefix(ip)) throw Error('Expected an RFC1918 IPv4 route probe');
  try {
    const candidates = owners(ip, table);
    const route = run('/sbin/route',['-n','get',ip]);
    const device = route.match(/^\s*interface:\s*(\S+)\s*$/m)?.[1];
    if (!device || /\b(REJECT|BLACKHOLE)\b/.test(route)) return unknown;
    if (!candidates.size) {
      // Only a usable table with no company route is evidence of disconnect.
      if (!/^default\s+|^\d[\d./]*\s+\S+\s+U/m.test(table) ||
          live.openvpn?.tunnelblick?.includes(device) || live.openvpn?.device === device ||
          live.ruijie?.device === device) return unknown;
      return {...unknown,offline:true};
    }
    if (candidates.size !== 1 || !candidates.has(device) || !/^utun\d+$/.test(device) ||
        device === live.tailscale?.device) return unknown;
    const tb = live.openvpn?.tunnelblick;
    if (!Array.isArray(tb)) return unknown;
    const matches = tb.filter(x => x === device).map(() => 'tunnelblick');
    for (const via of ['openvpn','ruijie']) {
      if (live[via]?.state === 'connected' && live[via].device === device) matches.push(via);
    }
    return matches.length === 1 ? {via:matches[0],device} : unknown;
  } catch { return unknown; }
}

module.exports = {tunnelblick, connectedAddress, minimumPrefix, owners, resolve};

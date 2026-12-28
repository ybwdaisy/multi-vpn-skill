'use strict';

const {execFileSync} = require('node:child_process');
const net = require('node:net');
const fs = require('node:fs');
const {desiredZones, desiredHosts, hostname} = require('./sources.cjs');

const routing = require('./route-binding.cjs');

const bundles = new Map([
  ['org.openvpn.client.app', 'openvpn'],
  ['cn.com.ruijie.sslvpn', 'ruijie'],
  ['cn.com.ruijie.sslvpn.macosnetworkext', 'ruijie'],
  ['io.tailscale.ipn.macsys', 'tailscale'],
  ['io.tailscale.ipn.macos', 'tailscale']
]);
const providers = [...new Set(bundles.values())];

function run(file, args) {
  // launchd's C locale makes ps escape non-ASCII paths.
  return execFileSync(file, args, {env:{...process.env,LC_ALL:'en_US.UTF-8'},encoding:'utf8', timeout:3000, stdio:['ignore','pipe','pipe']});
}

// A macOS NetworkExtension can report Connected before the Ruijie app
// authenticates. Do not publish the placeholder default as a working VPN
// when another tunnel still owns the more-specific half defaults.
function pendingRuijie(table, device) {
  const rows=table.split('\n').map(row=>row.trim().split(/\s+/)).filter(row=>row.length>=4);
  const mine=rows.filter(([,,,nic])=>nic===device);
  if(!mine.some(([dest,,flags])=>dest==='default' && !flags.includes('I')))return false;
  const covered=rows.some(([dest,,flags,nic])=>nic!==device && /^utun\d+$/.test(nic) &&
    (dest==='0/1'||dest==='128.0/1') && !flags.includes('I'));
  if(!covered)return false;
  // Ignore host cache, point-to-point peer, multicast and broadcast rows.
  // A routed company network or installed host route makes the VPN eligible.
  return !mine.some(([dest,,flags])=>/^\d/.test(dest) && parseInt(dest,10)<224 &&
    !flags.includes('W') && (!flags.includes('H') || flags.includes('S')));
}

function discover(command = run) {
  const result = Object.fromEntries(providers.map(key => [key, []]));
  const services = command('/usr/sbin/scutil', ['--nc','list']);
  for (const line of services.split('\n')) {
    const row = line.match(/^\s*\*?\s*\(Connected\)\s+([0-9a-f-]{36})\s+VPN\s+\(([^)]+)\)/i);
    const provider = row && bundles.get(row[2]);
    if (!provider) continue;
    const status = command('/usr/sbin/scutil', ['--nc','status',row[1]]);
    const name = status.match(/^\s*InterfaceName\s*:\s*(utun\d+)\s*$/m)?.[1];
    result[provider].push(status.startsWith('Connected\n') && name || null);
  }
  const devices = Object.values(result).flat();
  return Object.fromEntries(providers.map(key => {
    const [device] = result[key];
    const unique = device && result[key].length === 1 && devices.filter(x => x === device).length === 1;
    if(unique && key==='ruijie' && pendingRuijie(command('/usr/sbin/netstat',['-rn','-f','inet']),device))
      return [key,{device:null,state:'waiting-routes',pendingDevice:device}];
    return [key, {...(key==='openvpn' ? {tunnelblick:routing.tunnelblick(command)} : {}), device:unique ? device : null, state:unique ? 'connected' : result[key].length ? 'ambiguous' : 'disconnected'}];
  }));
}

function routes(host, command = run) {
  const output = command('/usr/bin/dscacheutil', ['-q','host','-a','name',host]);
  const addresses = new Set([...output.matchAll(/^(?:ipv6_|ip_)address:\s*(\S+)/gm)].map(m => m[1]).filter(net.isIP));
  return [...addresses].map(ip => {
    const route = command('/sbin/route', ['-n','get',...(net.isIPv6(ip) ? ['-inet6'] : []),ip]);
    return {ip, device:route.match(/^\s*interface:\s*(\S+)/m)?.[1] || null};
  });
}

// Compare the company's IPv4 prefixes only. Ignore default and link routes.
function overlaps(devices, command = run) {
  const adapters = Object.values(devices).map(v=>v.device).concat(devices.openvpn?.tunnelblick || []).filter(Boolean);
  if (adapters.length < 2) return [];
  const rows = command('/usr/sbin/netstat',['-rn','-f','inet']).split('\n');
  const ranges = [];
  const conflicts = new Set();
  for (const row of rows) {
    const [network,,,device] = row.trim().split(/\s+/);
    if (!adapters.includes(device) || !/^\d+(?:\.\d+){0,3}(?:\/\d+)?$/.test(network)) continue;
    const [literal,mask] = network.split('/');
    const parts = literal.split('.').map(Number);
    const bits = Number(mask ?? parts.length*8);
    if (bits < 1 || bits>32 || parts[0]>=224 || parts[0]===169) continue;
    const address = parts.concat([0,0,0]).slice(0,4).reduce((acc,n)=>acc*256+n,0);
    const size = 2**(32-bits);
    const start = Math.floor(address/size)*size;
    for (const old of ranges) {
      if (old.device !== device && start < old.end && old.start < start+size)
        conflicts.add(old.network+' ('+old.device+') / '+network+' ('+device+')');
    }
    ranges.push({device,network,start,end:start+size});
  }
  return [...conflicts];
}

function infer(answers, devices) {
  const matches = providers.filter(key => devices[key].device && answers.length &&
    answers.every(a => a.device === devices[key].device));
  if (matches.length !== 1) throw Error('无法确认唯一 VPN，请指定 --via，或用 --probe 提供已知内网主机');
  return matches[0];
}

function suffix(value) {
  return desiredZones({domains:[value]}).domains[0];
}

function matches(host, zone) {
  return zone.startsWith('.') ? host.endsWith(zone) : host === zone || host.endsWith('.' + zone);
}

// Each exception belongs to a specific zone and disappears with that zone.
function publicNames(binding) {
  const names = binding.publicHosts;
  if (names === undefined) return {};
  const apex = binding.zone.replace(/^\./,'');
  if (!Array.isArray(names) || names.length > 64 || names.some(name =>
      hostname(name) !== name || !name.endsWith('.'+apex)))
    throw Error('Invalid VPN public hostname');
  return {publicHosts:[...new Set(names)].sort()};
}

function bindingFor(host,bindings) {
  const match = bindings.find(b => matches(host,b.zone));
  return match?.device && match.publicHosts?.includes(host) ? undefined : match;
}

function importLegacy(legacy) {
  const {domains,dnsOnly} = desiredZones(legacy.vpnIntranetZones);
  return {version:1, bindings:domains.map(zone => ({zone,via:'openvpn'})),
    dnsOnly, sources:legacy.vpnIntranetSources ?? []};
}

function build(settings, devices, now = Date.now(), command = run) {
  if (settings.version !== 1 || !Array.isArray(settings.bindings)) throw Error('Unsupported multi-vpn settings');
  const {domains,dnsOnly} = desiredZones({domains:settings.bindings.map(b => b.zone),dnsOnly:settings.dnsOnly});
  if (domains.length !== settings.bindings.length) throw Error('Duplicate zone');
  let table;
  const bindings = settings.bindings.map(binding => {
    const {zone,via,dns,routeIP} = binding;
    const exceptions = publicNames(binding);
    if ((!providers.includes(via) && via !== 'route') || suffix(zone) !== zone) throw Error('Invalid zone binding');
    if (dns !== undefined && !net.isIP(dns)) throw Error('DNS must be a literal address');
    if (via === 'route') {
      if (table === undefined) {
        try { table = command('/usr/sbin/netstat',['-rn','-f','inet']); } catch { table = null; }
      }
      const {via:owner,device,offline} = routing.resolve(routeIP,devices,command,table);
      return {zone,via:owner,device,...(dns ? {dns} : {}),...(offline ? {offline:true} : {}),...exceptions};
    }
    return {zone,via,device:devices[via].device,...(dns ? {dns} : {}),
      ...(devices[via].state==='disconnected' && devices[via].device===null ? {offline:true} : {}),...exceptions};
  }).sort((a,b) => b.zone.length-a.zone.length || a.zone.localeCompare(b.zone));
  const hosts = desiredHosts(settings.sources);
  for (const b of bindings) {
    if (b.publicHosts?.some(name => Object.hasOwn(hosts,name)))
      throw Error('Public hostname conflicts with a private VPN mapping');
  }
  return {version:1,generatedAt:now, bindings,dnsOnly,hosts};
}

function origin(text) {
  if (!/^(?:https?:\/\/)?[a-z0-9.-]+(?::\d+)?\/?$/i.test(text)) throw Error('Use a hostname or HTTP(S) origin');
  const url = new URL(text.includes('://') ? text : 'https://' + text);
  url.hostname = hostname(url.hostname);
  return url;
}

function proxyState(file) {
  try {
    const state = JSON.parse(fs.readFileSync(file,'utf8'));
    if (state.phase === 'ready' && Math.abs(Date.now()-Date.parse(state.updatedAt)) < 60000 &&
        state.selection?.client === 'verge' && Number.isInteger(state.ports?.http)) {
      return {bridge:state.multiVpnBridge?.version===1 || Array.isArray(state.vpnIntranet?.bindings),
        fingerprint:state.multiVpnBridge?.fingerprint,port:state.ports.http,tun:state.tun,
        systemProxy:state.systemProxy?.matches,applied:state.vpnIntranet};
    }
  } catch {}
  return null;
}

function diagnose(input, snapshot, proxy) {
  const url = origin(input);
  const binding = bindingFor(url.hostname,snapshot.bindings);
  const answers = routes(url.hostname);
  const expected = binding?.device;
  const warnings = [];
  if (binding && !proxy) warnings.push('当前仅检查系统原生路由');
  if (binding && proxy && !proxy.applied?.bindings?.some(b => b.zone === binding.zone && b.device === expected))
    warnings.push('Clash 尚未确认当前 VPN 绑定');
  if (!answers.length) warnings.push('系统 DNS 无结果');
  const offline = binding?.offline && proxy?.applied?.status === 'configured' &&
    proxy.applied.bindings?.some(b => b.zone === binding.zone && b.offline && !b.device);
  if (binding && !expected) warnings.push(offline ? 'VPN 已断开，公网按原规则，内网阻止' : '对应 VPN 未连接或无法唯一识别');
  if (expected && answers.some(a => a.device !== expected)) warnings.push('系统路由与预期 VPN 不符');
  if (answers.some(a => /^198\.(18|19)\./.test(a.ip))) warnings.push('可能返回 Fake-IP');
  function check(port) {
    try {
      const args = port ? ['--proxy','http://127.0.0.1:'+port,'--noproxy',''] : ['--noproxy','*'];
      return run('/usr/bin/curl',['-q',...args,'--max-time','2.5','-sS','-o','/dev/null','-w','%{http_code}',url.origin]).trim();
    } catch {return 'unavailable';}
  }
  const system = binding && (!expected || !answers.length || answers.some(a => a.device !== expected)) ? 'skipped' : check();
  const throughProxy = proxy && (!binding || offline || (expected && proxy.applied?.status === 'configured' &&
    proxy.applied?.bindings?.some(b => b.zone === binding.zone && b.device === expected))) ? check(proxy.port) : 'skipped';
  return {target:url.origin,binding,answers,system,throughProxy,warnings};
}
function stillBound(binding, live) {
  if (binding.via !== 'tunnelblick') return live[binding.via]?.device === binding.device;
  return !binding.device || live.openvpn?.tunnelblick?.filter(n=>n===binding.device).length === 1;
}
module.exports = {bindingFor,stillBound,overlaps,providers,discover,routes,infer,suffix,matches,importLegacy,build,origin,proxyState,diagnose};

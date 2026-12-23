'use strict';
const net = require('node:net');
const crypto = require('node:crypto');
const digest = data => crypto.createHash('sha256').update(JSON.stringify(data)).digest('hex');
const ipNumber = ip => ip.split('.').reduce((a,n)=>a*256+Number(n),0);
const dotted = n => [24,16,8,0].map(k=>(n>>>k)&255).join('.');
const special = ['0/8','10/8','100.64/10','127/8','169.254/16','172.16/12','192.0.0/24',
  '192.0.2/24','192.88.99/24','192.168/16','198.18/15','198.51.100/24','203.0.113/24','224/3'];

function prefix(s) {
  if (!/^\d+(?:\.\d+){0,3}(?:\/\d{1,2})?$/.test(s)) throw Error('Invalid IPv4 prefix');
  const [ip,mask]=s.split('/'), parts=ip.split('.');
  const bits=Number(mask??parts.length*8);
  const full=parts.concat(['0','0','0']).slice(0,4).join('.');
  if(!net.isIPv4(full)||bits>32)throw Error('Invalid IPv4 prefix');
  const size=2**(32-bits), start=Math.floor(ipNumber(full)/size)*size;
  return [start,start+size];
}

// Only emit the complement, so no /1 or default route is ever installed.
function ranges(omit=[]) {
  const excluded=[...special,...omit].map(prefix);
  const out=[];
  function visit(start,bits) {
    const end=start+2**(32-bits);
    if(excluded.some(([a,b])=>a<=start && end<=b))return;
    if(bits>=2 && !excluded.some(([a,b])=>a<end && b>start)) {
      out.push(dotted(start)+'/'+bits);
      return;
    }
    visit(start,bits+1);
    visit(start+(end-start)/2,bits+1);
  }
  visit(0,0);
  if(!out.length||out.length>1024)throw Error('Unexpected route count');
  return out;
}

function physical(route) {
  const device=route.match(/^\s*interface:\s*(en\d+)\s*$/m)?.[1];
  const gateway=route.match(/^\s*gateway:\s*(\S+)\s*$/m)?.[1];
  return device && net.isIPv4(gateway) ? {device,gateway} : null;
}

// In TUN mode Mihomo otherwise sends even VPN resolver queries over its
// detected physical link. Use only the system default resolver's own servers.
function resolverPaths(dns,devices,lookup) {
  if(!lookup)return [];
  const first=dns.split(/^resolver #\d+.*$/m)[1];
  if(!first||/^\s*domain\s*:/m.test(first))return [];
  const ips=new Set([...first.matchAll(/nameserver\[\d+\]\s*:\s*(\S+)/g)].map(m=>m[1]));
  const servers=[];
  for(const ip of ips) {
    if(!net.isIPv4(ip)||ip.startsWith('127.')||ip==='0.0.0.0')continue;
    const nic=lookup(ip);
    if(!devices.has(nic)||! /^(en|utun)\d+$/.test(nic))continue;
    servers.push(ip+'#'+nic);
  }
  return servers;
}

function plan(live,snapshot,route,table,dns,lookup) {
  const rg=live.ruijie.device, link=physical(route);
  if (!rg || !link || !snapshot.bindings.some(b=>b.via==='ruijie' && b.device===rg)) return null;
  const vpn=new Set(Object.values(live).map(x=>x.device).concat(live.openvpn?.tunnelblick||[]).filter(Boolean));
  const rows=table.split('\n').map(s=>s.trim().split(/\s+/)).filter(([n,,f,d])=>
    vpn.has(d)&&n!=='default'&&f&&!/[WI]/.test(f)&&/^\d/.test(n));
  if(!['0/1','128.0/1'].every(p=>rows.some(([n,,,d])=>d===rg&&n===p)))return null;
  const omit=rows.map(x=>x[0]).filter(n=>!n.endsWith('/1'));
  for(const m of dns.matchAll(/nameserver\[\d+\]\s*:\s*(\S+)/g))if(net.isIPv4(m[1]))omit.push(m[1]);
  for(const b of snapshot.bindings)if(net.isIPv4(b.dns))omit.push(b.dns);
  const addresses=ranges(omit);
  const skip=[...new Set([...snapshot.bindings.map(b=>b.zone),...snapshot.dnsOnly,...Object.keys(snapshot.hosts)]
    .map(s=>'+'+'.'+s.replace(/^\./,'')))].sort();
  const resolvers=resolverPaths(dns,new Set([...vpn,link.device]),lookup);
  const key=digest([rg,link,addresses,skip,resolvers,snapshot.bindings,live.openvpn.device,live.tailscale.device]);
  return {link,rg,addresses,skip,resolvers,key};
}

function candidate(config,p) {
  if(config.tun?.enable || config.sniffer?.enable || config.tun?.['route-address-set']?.length ||
    config.tun?.['inet4-route-address']?.length || config.tun?.['inet6-route-address']?.length)
    throw Error('Custom TUN or sniffer already active');
  const names=new Set([...(config.proxies||[]),...(config['proxy-groups']||[])].map(p=>p.name));
  const servers=p.resolvers.filter(x=>!names.has(x.split('#')[1]));
  const useSystem=!config.dns?.enable && servers.length>0;
  const dns=useSystem ? {enable:true,listen:'',ipv6:false,'enhanced-mode':'redir-host',
    'use-hosts':true,'use-system-hosts':true,nameserver:servers,
    'default-nameserver':servers.map(s=>s.split('#')[0])} : config.dns;
  return {...config,...(dns?{dns}:{}),tun:{...config.tun,enable:true,'auto-route':true,'auto-detect-interface':true,
    'dns-hijack':[],'route-address':p.addresses},
    sniffer:{enable:true,'parse-pure-ip':true,'override-destination':true,
      'skip-domain':[...new Set([...(config.sniffer?.['skip-domain']||[]),...p.skip])],
      sniff:{TLS:{ports:[443]},QUIC:{ports:[443]}}}};
}

function fingerprint(addresses) { return digest([...addresses].sort()); }

function owns(live,record) {
  return !!record && !!live.tun?.enable && live.sniffing===true &&
    live['mixed-port']===record.port && fingerprint(live.tun['route-address']||[])===record.hash;
}
module.exports={plan,ranges,physical,candidate,digest,owns,prefix,fingerprint,resolverPaths};

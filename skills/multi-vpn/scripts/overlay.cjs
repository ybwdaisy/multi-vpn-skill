'use strict';
// Only used in the standalone, explicitly enabled Ruijie runtime. The snapshot
// was normalized by network.build; more-specific suffixes precede broader ones.
  // Connected tunnels allow exact opt-outs. On disconnect, only a fresh,
  // unambiguous offline state may pass resolved public destinations.
  function vpnProviderFor(bindings, index) {
    var b = bindings[index], zone = b.zone, apex = zone.replace(/^\./, "");
    var conditions = ["DOMAIN-SUFFIX," + apex];
    if (zone !== apex) conditions.push("NOT,((DOMAIN," + apex + "))");
    // Fall through to ordinary routing, including past any broader VPN.
    // Offline/stale guards and a more-specific binding still take precedence.
    if (b.device) bindings.slice(0, index + 1).forEach(function (owner) {
      if (!owner.device) return;
      (owner.publicHosts || []).forEach(function (host) {
        if (host.endsWith("." + apex)) conditions.push("NOT,((DOMAIN," + host + "))");
      });
    });
    // A disconnected child must not be picked up by a broader VPN.
    bindings.slice(0, index).forEach(function (child) {
      var name = child.zone.replace(/^\./, "");
      if (child.device || !child.offline || !(name === apex || name.endsWith("." + apex))) return;
      if (child.zone === name) conditions.push("NOT,((DOMAIN-SUFFIX," + name + "))");
      else conditions.push("NOT,((AND,((DOMAIN-SUFFIX," + name + "),(NOT,((DOMAIN," + name + "))))))");
    });
    if (!b.device && b.offline) {
      var reserved = ["0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8","169.254.0.0/16",
        "172.16.0.0/12","192.0.0.0/24","192.0.2.0/24","192.168.0.0/16","198.18.0.0/15",
        "198.51.100.0/24","203.0.113.0/24","224.0.0.0/3","2001:db8::/32","2002::/16"];
      var deny = reserved.map(function (cidr) {
        return (cidr.indexOf(":") < 0 ? "IP-CIDR," : "IP-CIDR6,") + cidr;
      });
      // Unresolved names, ULA, link-local, loopback and other non-global IPv6.
      deny.push("NOT,((OR,((IP-CIDR,0.0.0.0/0),(IP-CIDR6,2000::/3))))");
      conditions.push("OR,((" + deny.join("),(") + "))");
    } else if (conditions.length === (zone === apex ? 1 : 2)) {
      return {type:"inline", behavior:"domain", payload:[zone === apex ? "+." + zone : zone]};
    }
    return {type:"inline", behavior:"classical", payload:["AND,((" + conditions.join("),(") + "))"]};
  }
function overlay(input,{bindings,hosts,dnsOnly}) {
  const config=structuredClone(input);
  const names=new Set([...(config.proxies||[]),...(config['proxy-groups']||[])].map(x=>x.name));
  const nodes=new Map();
  const dns=config.dns??={};
  if(dns['fake-ip-filter-mode']&&dns['fake-ip-filter-mode']!=='blacklist')
    throw Error('Unsupported fake-ip filter mode');
  const pattern=zone=>zone.startsWith('.')?zone:'+.'+zone;
  const filters=new Set([...(dns['fake-ip-filter']||[]),...dnsOnly.map(pattern),...Object.keys(hosts)]);
  const providers=config['rule-providers']??={};
  const rules=bindings.map(({zone,device,via,dns:resolver},i)=>{
    const domain=pattern(zone),key='multi-vpn-zone-'+i;
    if(Object.hasOwn(providers,key))throw Error('Conflicting rule provider');
    providers[key]=vpnProviderFor(bindings,i);
    filters.add(domain);
    let target='REJECT';
    if(device) {
      if(!/^utun\d+$/.test(device)||!['openvpn','ruijie','tailscale','tunnelblick'].includes(via))throw Error('Invalid VPN interface');
      target='multi-vpn-'+via+(via==='tunnelblick'?'-'+device:'');
      if(names.has(target)||(nodes.has(target)&&nodes.get(target)!==device))throw Error('Conflicting VPN outbound');
      nodes.set(target,device);
      if(resolver) {
        const policy=dns['nameserver-policy']??={};
        if(Object.hasOwn(policy,domain)&&policy[domain]!==resolver)throw Error('Conflicting DNS policy');
        policy[domain]=resolver;
      }
    }
    return 'RULE-SET,'+key+','+target;
  });
  for(const [name,ip] of Object.entries(hosts)){
    const mapping=config.hosts??={};
    if(dns['use-hosts']===false||(Object.hasOwn(mapping,name)&&mapping[name]!==ip))throw Error('Conflicting host mapping');
    mapping[name]=ip;
  }
  dns['fake-ip-filter']=[...filters];
  config.proxies=[...(config.proxies||[]),...Array.from(nodes,([name,device])=>({name,type:'direct','interface-name':device}))];
  config.rules=[...rules,...(config.rules||[])];
  return config;
}
module.exports={overlay};

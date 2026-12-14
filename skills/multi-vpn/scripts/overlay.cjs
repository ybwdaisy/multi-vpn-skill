'use strict';
// Only used in the standalone, explicitly enabled Ruijie runtime. The snapshot
// was normalized by network.build; more-specific suffixes precede broader ones.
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
    providers[key]={type:'inline',behavior:'domain',payload:[domain]};
    filters.add(domain);
    let target='REJECT';
    if(device) {
      if(!/^utun\d+$/.test(device)||!['openvpn','ruijie','tailscale'].includes(via))throw Error('Invalid VPN interface');
      target='multi-vpn-'+via;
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

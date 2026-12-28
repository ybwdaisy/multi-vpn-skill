'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const scripts = '../skills/multi-vpn/scripts/';
const routing = require(scripts+'route-binding.cjs');
const network = require(scripts+'network.cjs');
const {overlay} = require(scripts+'overlay.cjs');
const config = {version:1,bindings:[
  {zone:'.north.example',via:'route',routeIP:'10.21.8.7'},
  {zone:'.south.example',via:'route',routeIP:'172.20.12.7'}
]};
const base = 'default 192.168.1.1 UGSc en0\n0/1 link#6 UCS utun5\n128.0/2 link#6 UCS utun5';
const live = {openvpn:{device:null,tunnelblick:['utun6','utun11']},tailscale:{device:'utun4'},ruijie:{device:null}};
const table = (a,b)=>base+'\n10.21 10.0.1.1 UGSc '+a+'\n172.20.12/24 10.0.2.1 UGSc '+b;
const run = (a,b,rows=table(a,b))=>(file,args)=>{
  if (file === '/usr/sbin/netstat') return rows;
  assert.equal(file,'/sbin/route');
  assert.deepEqual(args.slice(0,2),['-n','get']);
  return 'interface: '+(args[2]==='10.21.8.7'?a:b)+'\n';
};
test('two routes survive interface swaps without names or DNS in the snapshot',()=>{
  for (const [a,b] of [['utun6','utun11'],['utun11','utun6']]) {
    const snap=network.build(config,live,10,run(a,b));
    assert.deepEqual(snap.bindings.map(x=>x.device),[a,b]);
    assert(!JSON.stringify(snap).includes('10.21.8.7'));
    const out=overlay({rules:[],proxies:[]},snap);
    assert.deepEqual(out.proxies.map(x=>x['interface-name']),[a,b]);
    assert.notEqual(out.proxies[0].name,out.proxies[1].name);
  }
});
test('one disconnected route cannot borrow the other tunnel or a TUN default',()=>{
  const s=network.build(config,live,10,run('utun6','utun5',base+'\n10.21 10.0.1.1 UGSc utun6'));
  assert.equal(s.bindings[0].device,'utun6');
  assert.equal(s.bindings[1].device,null);
  assert.equal(s.bindings[1].offline,true);
});
test('reject wrong owner, equal prefixes, cached host routes and failed reads',()=>{
  for(const fn of [
    run('utun4','utun11'),run('en0','utun11'),run('utun5','utun11'),
    run('utun6','utun11',table('utun11','utun6')),
    run('utun6','utun11',table('utun6','utun11')+'\n10.21/16 link#8 UGSc utun11'),
    run('utun6','utun11',base+'\n10.21.8.7 link#2 UHW utun6'),
    run('utun6','utun11',''),()=>{throw Error('unavailable')}
  ]){
    const b=network.build(config,live,10,fn).bindings[0];
    assert.equal(b.device,null);assert(!b.offline);
  }
});
test('most specific private route wins, including compressed netstat prefixes',()=>{
  const rows = table('utun6','utun11')+'\n10.21.8/24 link#7 UGSc utun11';
  assert.deepEqual([...routing.owners('10.21.8.7',rows)],['utun11']);
  assert.deepEqual([...routing.owners('10.21.9.7',rows)],['utun6']);
});
test('only private literal IPv4 probes can be passed to route get',()=>{
  for(const ip of [undefined,123,'example.org','198.18.0.1','100.64.1.1','127.0.0.1','::1','172.32.0.1','8.8.8.8','-n'])
    assert.throws(()=>routing.resolve(ip,live,()=>assert.fail(),base),/RFC1918/);
});
test('NetworkExtension owner must be uniquely connected',()=>{
  const d={...live,openvpn:{device:'utun6',state:'connected',tunnelblick:[]}};
  const snap=()=>network.build(config,d,10,run('utun6','utun11')).bindings[0];
  assert.equal(snap().via,'openvpn');
  d.openvpn.tunnelblick=['utun6'];assert.equal(snap().device,null);
  d.openvpn.tunnelblick=null;assert.equal(snap().device,null);
});
test('worker discovery uses current address, never the profile label or log history',()=>{
  const good='100.0 8 MANAGEMENT: >STATE:100,CONNECTED,SUCCESS,10.0.1.2,,,\n';
  assert.equal(routing.connectedAddress(good),'10.0.1.2');
  assert.equal(routing.connectedAddress(good+'101.0 8 MANAGEMENT: >STATE:101,EXITING,,,,\n'),null);
  for(const name of ['New location','新 名称','renamed-again']){
    const command=file=>file.endsWith('pgrep')?'42':'0 /Applications/Tunnelblick.app/Contents/Resources/openvpn/openvpn-2.6/openvpn --daemon --log-append /Library/Application Support/Tunnelblick/Logs/'+name+'.openvpn.log --cd /tmp';
    assert.deepEqual(routing.tunnelblick(command,{utun17:[{address:'10.0.1.2'}]},()=>routing.connectedAddress(good)),['utun17']);
    assert.deepEqual(routing.tunnelblick(command,{},()=>routing.connectedAddress(good)),[null]);
  }
});

test('exact exceptions remain attached to their route when Tunnelblick devices swap',()=>{
  const cfg=structuredClone(config);
  cfg.bindings[0].publicHosts=['www.north.example'];
  for(const [a,b] of [['utun6','utun11'],['utun11','utun6']]){
    const snap=network.build(cfg,live,10,run(a,b));
    const out=overlay({rules:['MATCH,old'],proxies:[]},snap);
    assert.equal(network.bindingFor('www.north.example',snap.bindings),undefined);
    assert.equal(network.bindingFor('api.www.north.example',snap.bindings).device,a);
    assert.equal(network.bindingFor('www.south.example',snap.bindings).device,b);
    assert.equal(out['rule-providers']['multi-vpn-zone-0'].payload[0],
      'AND,((DOMAIN-SUFFIX,north.example),(NOT,((DOMAIN,north.example))),(NOT,((DOMAIN,www.north.example))))');
    assert.equal(out['rule-providers']['multi-vpn-zone-1'].behavior,'domain');
    assert.equal(out.rules.at(-1),'MATCH,old');
  }
});

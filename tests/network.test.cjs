'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const n = require('../skills/multi-vpn/scripts/network.cjs');

function fixture(providers) {
  const rows = Object.entries(providers);
  return n.discover((bin,args) => {
    if(bin==='/usr/sbin/netstat')return rows.map(([,dev])=>'10.1/16 link#9 UCS '+dev).join('\n');
    if (args[1] === 'list') return rows.map(([id],i) =>
      '* (Connected) '+String(i).padStart(36,'0')+' VPN ('+id+')').join('\n');
    return 'Connected\n InterfaceName : '+rows[Number(args[2])][1]+'\n';
  });
}
const cfg = n.importLegacy({vpnIntranetZones:{domains:['.one.test'],dnsOnly:['dns.example.test']}});
cfg.bindings.push({zone:'.two.test',via:'ruijie'});
for (let i = 0; i < 8; i++) {
  test('independent VPN combination '+i, () => {
    const ids = {'com.hako.network':'utun9'};
    if (i & 1) ids['org.openvpn.client.app']='utun1';
    if (i & 2) ids['cn.com.ruijie.sslvpn']='utun2';
    if (i & 4) ids['io.tailscale.ipn.macsys']='utun3';
    const state = fixture(ids);
    const data = n.build(cfg,state);
    assert.deepEqual(data.bindings.map(b=>b.device),[i&1?'utun1':null,i&2?'utun2':null]);
    assert.equal(state.tailscale.device,i&4?'utun3':null);
    assert.deepEqual(data.dnsOnly,['dns.example.test']);
  });
}
test('child-only suffix honors boundaries and deep names',()=>{
  for (const host of ['a.one.test','a.b.c.d.e.one.test']) assert(n.matches(host,'.one.test'));
  for (const host of ['one.test','badone.test','one.test.attacker.test']) assert(!n.matches(host,'.one.test'));
  assert(n.matches('one.test','one.test'));
  for (const zone of ['.github.com','*.example.test','bad,name.test','10.0.0.1']) assert.throws(()=>n.suffix(zone));
});
test('order independence, overlap, ambiguity and reconnection',()=>{
  const state=fixture({'cn.com.ruijie.sslvpn.macosnetworkext':'utun5','org.openvpn.client.app':'utun7'});
  assert.equal(n.infer([{device:'utun5'}],state),'ruijie');
  assert.throws(()=>n.infer([{device:'utun5'},{device:'utun7'}],state));
  assert.throws(()=>n.infer([],state));
  assert.equal(fixture({'cn.com.ruijie.sslvpn':'utun5','org.openvpn.client.app':'utun5'}).ruijie.device,null);
  const settings = structuredClone(cfg);
  settings.bindings.push({zone:'.a.one.test',via:'ruijie'});
  assert.equal(n.build(settings,state).bindings[0].zone,'.a.one.test');
  settings.bindings.push(settings.bindings[0]);
  assert.throws(()=>n.build(settings,state));
});
test('migration contains only validated mappings, never frpc credentials or local paths',t=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'multi-vpn-test-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const file=path.join(dir,'example.toml');
  fs.writeFileSync(file,'serverAddr="10.1.2.3"\nauth.token="fixture-only"\n[[proxies]]\ntype="http"\ncustomDomains=["frp.one.test"]\n');
  const settings=n.importLegacy({vpnIntranetSources:[{type:'frpc-toml',path:file}]});
  const snapshot=n.build(settings,fixture({}));
  assert.deepEqual(snapshot.hosts,{'frp.one.test':'10.1.2.3'});
  assert(!JSON.stringify(snapshot).includes(dir));
  assert(!JSON.stringify(snapshot).includes('fixture-only'));
});
test('only confirmed disconnects advertise public fallback',()=>{
 const state=fixture({});
 const offline=n.build(cfg,state);
 assert(offline.bindings.every(b=>b.offline===true));
 state.ruijie.state='ambiguous';
 assert(!n.build(cfg,state).bindings.find(b=>b.via==='ruijie').offline);
});
test('a Ruijie default and a peer alone do not establish company routing under another TUN',()=>{
  const placeholder=['default link#19 UCSg utun41','100.64.1.2 100.64.1.2 UH utun41',
    '172.18.3.20 link#19 UHWIi utun41','224.0.0/4 link#19 UmCS utun41','255.255.255.255/32 link#19 UCS utun41'];
  const probe=table=>n.discover((bin,args)=>{
    if(bin==='/usr/sbin/netstat')return table.join('\n');
    if(args[1]==='list')return '* (Connected) '+ '0'.repeat(36)+' VPN (cn.com.ruijie.sslvpn)';
    return 'Connected\n InterfaceName : utun41\n';
  });
  const clash='128.0/1 198.18.0.1 UGSc utun20';
  const pending=probe([...placeholder,clash]);
  assert.equal(pending.ruijie.device,null);
  assert.equal(pending.ruijie.state,'waiting-routes');
  const b=n.build(cfg,pending).bindings.find(b=>b.via==='ruijie');
  assert(!b.device && !b.offline);
  for(const route of ['172.18/16 link#19 UCS utun41','0/1 link#19 UCS utun41','10.0.0.1 link#19 UHS utun41'])
    assert.equal(probe([...placeholder,clash,route]).ruijie.device,'utun41');
  assert.equal(probe(placeholder).ruijie.device,'utun41');
  assert.equal(probe([...placeholder,'128.0/1 link#18 UCSIg utun20']).ruijie.device,'utun41');
});

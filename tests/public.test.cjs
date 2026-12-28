'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const n=require('../skills/multi-vpn/scripts/network.cjs');
const {overlay}=require('../skills/multi-vpn/scripts/overlay.cjs');
const cfg={version:1,bindings:[{zone:'.corp.test',via:'openvpn'},{zone:'.dev.corp.test',via:'ruijie'}]};
const live={openvpn:{device:'utun1'},ruijie:{device:'utun2'}};
const name='www.dev.corp.test';
test('public CLI edits the most specific zone and publishes a private snapshot',t=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'vpn-public-'));
  process.env.MULTI_VPN_HOME=dir;
  t.after(()=>{delete process.env.MULTI_VPN_HOME;fs.rmSync(dir,{recursive:true,force:true})});
  const {publicCommand}=require('../skills/multi-vpn/scripts/vpn.cjs');
  const cmd=(...args)=>publicCommand(args,()=>live);
  const file=path.join(dir,'settings.json');
  fs.writeFileSync(file,JSON.stringify(cfg));
  for(const bad of ['*.corp.test','corp.test','evilcorp.test','www.foo.test','bad,DIRECT.corp.test','https://www.corp.test'])
    assert.throws(()=>cmd('add',bad));
  assert.equal(fs.readFileSync(file,'utf8'),JSON.stringify(cfg));
  cmd('add',name.toUpperCase()+'.');cmd('add',name);
  assert.equal(cmd('list'),name);
  const read=()=>JSON.parse(fs.readFileSync(path.join(dir,'routes.json')));
  const snapshot=read();
  assert.deepEqual(snapshot.bindings[0].publicHosts,[name]);
  assert(!snapshot.bindings[1].publicHosts);
  const providers=overlay({rules:[]},snapshot)['rule-providers'];
  for(const key of Object.keys(providers)) assert(providers[key].payload[0].includes('NOT,((DOMAIN,'+name+'))'));
  cmd('remove',name);
  assert.equal(n.bindingFor(name,read().bindings).device,'utun2');
  const changed=structuredClone(cfg);
  changed.bindings[0].publicHosts=[name];
  fs.writeFileSync(file,JSON.stringify(changed));
  cmd('remove',name);
  assert(!read().bindings.some(b=>b.publicHosts?.includes(name)));
});
test('invalid exceptions are refused; disconnect retains the non-public guard',()=>{
  const data=structuredClone(cfg);
  for(const names of [[null],['corp.test'],['.corp.test'],['other.test'],name,Array(65).fill(name)]){
    data.bindings[1].publicHosts=names;
    assert.throws(()=>n.build(data,live));
  }
  data.bindings[1].publicHosts=[name];
  const snapshot=n.build(data,{...live,ruijie:{device:null,state:'disconnected'}});
  assert(n.bindingFor(name,snapshot.bindings).offline);
  const out=overlay({rules:[]},snapshot);
  assert.match(out.rules[0],/REJECT$/);
  assert(!out['rule-providers']['multi-vpn-zone-0'].payload[0].includes(name));
});

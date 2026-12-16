'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),http=require('node:http');
const {controller,activeRoot,systemPort,endpoint}=require('../skills/multi-vpn/scripts/verge.cjs');
const {overlay}=require('../skills/multi-vpn/scripts/overlay.cjs');

const fixture={bindings:[
  {zone:'.dev.corp.test',device:null,via:'openvpn'},
  {zone:'.corp.test',device:'utun30',via:'ruijie',dns:'10.1.2.3'},
  {zone:'work.test',device:'utun30',via:'ruijie'}
],hosts:{'app.corp.test':'10.1.2.4'},dnsOnly:['.dns.test']};
const config={proxies:[{name:'main'}],rules:['MATCH,main'],dns:{'fake-ip-filter':['+.old.test']}};
test('private overlay keeps the apex separate, disconnected exception first and original subscription intact',()=>{
  const out=overlay(config,fixture);
  assert.equal(out.rules[0],'RULE-SET,multi-vpn-zone-0,REJECT');
  assert.equal(out.rules.at(-1),'MATCH,main');
  assert.equal(out.proxies.length,2);
  assert.equal(out.proxies[1]['interface-name'],'utun30');
  assert.equal(out.dns['nameserver-policy']['.corp.test'],'10.1.2.3');
  assert.equal(out.hosts['app.corp.test'],'10.1.2.4');
  assert.deepEqual(out.dns['fake-ip-filter'],['+.old.test','.dns.test','app.corp.test','.dev.corp.test','.corp.test','+.work.test']);
  assert.equal(config.proxies.length,1);
  assert.deepEqual(config.rules,['MATCH,main']);
});
test('reserved names, conflicting DNS, hosts and unsupported filters fail before reload',()=>{
  for(const patch of [{'rule-providers':{'multi-vpn-zone-0':{}}},{hosts:{'app.corp.test':'10.1.2.5'}},
    {dns:{'nameserver-policy':{'.corp.test':'10.0.0.1'}}},{dns:{'fake-ip-filter-mode':'whitelist'}},
    {'proxy-groups':[{name:'multi-vpn-ruijie'}]}])assert.throws(()=>overlay({...config,...patch},fixture));
});
test('guard multiple apps, inconsistent ports and remote controllers',()=>{
  assert.throws(()=>activeRoot(()=>'/Applications/Clash Verge.app/Contents/MacOS/clash-verge\n/Applications/FlClash.app/Contents/MacOS/FlClash'));
  for(const host of ['remote.test','192.168.1.2','127.0.0.1.evil'])
    assert.throws(()=>endpoint({'external-controller':host+':9090',secret:'test'}));
  assert.throws(()=>endpoint({'external-controller':'127.0.0.1:9090'}));
  assert.equal(systemPort('HTTPEnable : 1\nHTTPSEnable : 1\nHTTPPort : 1234\nHTTPSPort : 1235\nHTTPProxy : localhost\nHTTPSProxy : localhost'),null);
});
test('loopback controller works with only stock YAML, rejects races and does not persist the overlay',async t=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'verge-test-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const file=path.join(dir,'clash-verge.yaml');
  let writes=0;
  const server=http.createServer((req,res)=>{
    if(req.headers.authorization!=='Bearer fixture'){res.writeHead(401);return res.end();}
    if(req.method==='GET'&&req.url==='/configs')return res.end('{"mixed-port":1234}');
    let data='';
    req.on('data',chunk=>{data+=chunk;});
    req.on('end',()=>{
      if(req.method==='PATCH'){
        assert.equal(req.url,'/configs');
        assert.deepEqual(JSON.parse(data),{tun:{enable:true}});
        res.writeHead(204);return res.end();
      }
      assert.equal(req.method,'PUT');
      assert.equal(req.url,'/configs?force=false');
      assert.deepEqual(JSON.parse(JSON.parse(data).payload).rules,['MATCH,DIRECT']);
      writes++;res.writeHead(204);res.end();
    });
  });
  await new Promise((resolve,reject)=>server.on('error',reject).listen(0,'127.0.0.1',resolve));
  t.after(()=>server.close());
  const yaml='mixed-port: 1234\nsecret: fixture\nexternal-controller: 127.0.0.1:'+server.address().port+'\n';
  fs.writeFileSync(file,yaml);
  const api=controller({locate:()=>dir,socket:()=>null});
  assert.equal((await api.inspect())['mixed-port'],1234);
  await api.reload({...api.ctx.config,rules:['MATCH,DIRECT']});
  await api.toggle(true);
  assert.equal(fs.readFileSync(file,'utf8'),yaml);
  fs.appendFileSync(file,'mode: global\n');
  await assert.rejects(api.reload(api.ctx.config),/changed/);
  await assert.rejects(api.toggle(true),/changed/);
  assert.equal(writes,1);
});
test('standalone offline public child can pass the connected parent',()=>{
 const data=structuredClone(fixture);
 data.bindings[0].offline=true;
 const out=overlay(config,data);
 const providers=out['rule-providers'];
 assert.match(providers['multi-vpn-zone-0'].payload[0],/IP-CIDR,172\.16\.0\.0\/12/);
 assert.match(providers['multi-vpn-zone-1'].payload[0],/NOT,\(\(AND,/);
 assert.equal(out.rules.at(-1),'MATCH,main');
});

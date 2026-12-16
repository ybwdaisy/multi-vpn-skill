'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const cp=require('node:child_process');
const {plan,ranges,physical,candidate,fingerprint,owns,prefix}=require('../skills/multi-vpn/scripts/split-plan.cjs');
const scope=require('../skills/multi-vpn/scripts/scope.cjs');
const {create}=require('../skills/multi-vpn/scripts/ruijie.cjs');
const n=require('../skills/multi-vpn/scripts/network.cjs');
const live={ruijie:{device:'utun30'},tailscale:{device:'utun5'},openvpn:{device:'utun3'}};
const snap=n.build({version:1,bindings:[{zone:'.example.org',via:'ruijie'},{zone:'.work.test',via:'openvpn'}]},live);
const route='gateway: 192.168.123.1\n  interface: en32';
const table='0/1 link#88 UCSg utun30\n128.0/1 link#88 UCS utun30\n11.15/16 link#32 UCS utun3';
const dns='nameserver[0] : 9.9.9.9';
const state=plan(live,snap,route,table,dns);
test('physical link is discovered without accepting a tunnel or injected values',()=>{
  assert.deepEqual(physical(route),{device:'en32',gateway:'192.168.123.1'});
  for(const r of [route.replace('en32','utun2'),route.replace('en32','en32;echo'),route.replace('123','999')])assert.equal(physical(r),null);
});
test('only full tunnel Ruijie gets a lease',()=>{
  assert(state);
  for(const t of [table.replace('0/1 ','1/1 '),table.replaceAll('utun30','utun31'),table.replace('UCSg','UCSI')])
    assert.equal(plan(live,snap,route,t,dns),null);
  assert.equal(plan({...live,ruijie:{device:null}},snap,route,table,dns),null);
});
test('no overlap with /1, private, explicit VPN or resolver routes',()=>{
  const covers=ip=>state.addresses.filter(n=>{
    const [start,end]=prefix(n),[x]=prefix(ip);
    return x>=start&&x<end;
  }).length;
  for(const x of ['10.2.3.4','100.65.2.1','172.31.5.5','9.9.9.9','11.15.2.3','198.18.0.1','127.0.0.1','224.0.0.1','192.168.123.1'])assert.equal(covers(x),0,x);
  for(const x of ['1.1.1.1','9.9.9.8','9.9.9.10','223.255.255.255'])assert.equal(covers(x),1);
  assert(state.addresses.every(x=>Number(x.split('/')[1])>1));
  assert.throws(()=>ranges(['999.1.2.3']));
  assert.throws(()=>ranges(['0/0']));
});
test('stable plan, invalidate on link, gateway, DNS or VPN change',()=>{
  assert.equal(state.key,plan(live,{...snap,generatedAt:0},route,table,dns).key);
  for(const s of [plan(live,snap,route.replace('en32','en4'),table,dns),plan(live,snap,route.replace('123','34'),table,dns),
    plan(live,snap,route,table,''),plan({...live,tailscale:{device:null}},snap,route,table,dns)])assert.notEqual(state.key,s.key);
});
test('only claim own TUN and preserve all subscription and DNS data',()=>{
  const c={tun:{enable:false},dns:{enable:false},rules:['MATCH,Example']};
  const next=candidate(c,state);
  assert(!c.tun.enable);
  assert.deepEqual(next.rules,c.rules);
  assert.deepEqual(next.dns,c.dns);
  assert.deepEqual(next.sniffer['skip-domain'],['+.example.org','+.work.test']);
  assert.throws(()=>candidate(next,state));
  const record={hash:fingerprint(state.addresses),port:7897};
  const active={tun:next.tun,sniffing:true,'mixed-port':7897};
  assert(owns(active,record));
  assert(owns({...active,tun:{...next.tun,'route-address':[...state.addresses].reverse()}},record));
  assert(!owns({...active,'mixed-port':9999},record));
  assert(!owns({...active,tun:{enable:true}},record));
});
test('root helper accepts no shell arguments or config from its owner',()=>{
  const d=scope.definition('/Users/someone/.config/multi-vpn',501);
  assert.equal(cp.spawnSync('/bin/sh',['-n'],{input:d.shell}).status,0);
  assert(!d.shell.includes('__LEASE__'));
  assert(!d.shell.includes('source '));
  assert(!d.shell.includes('sudo '));
  for(const dir of ['/tmp','/Users/../.config/multi-vpn','/Users/x;id/.config/multi-vpn'])assert.throws(()=>scope.definition(dir,501));
});
test('disconnect and repeated shutdown revoke lease without launchd or API',()=>{
  const fs=require('node:fs'),path=require('node:path');
  const dir=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'scope-test-'));
  return (async()=>{
    try {
      const s=create({root:dir,write:(f,d)=>fs.writeFileSync(f,JSON.stringify(d)),read:(f,d)=>fs.existsSync(f)?JSON.parse(fs.readFileSync(f)):d});
      for(const f of ['enabled','lease','failed'])fs.writeFileSync(path.join(dir,'tun.'+f),'1');
      await s.before(snap,{...live,ruijie:{device:null}});
      assert.equal(s.state().phase,'waiting-ruijie');
      assert(!fs.existsSync(path.join(dir,'tun.lease')));
      assert(!fs.existsSync(path.join(dir,'tun.failed')));
      await s.command('off');await s.command('off');
      assert(!s.enabled());
    } finally {fs.rmSync(dir,{recursive:true,force:true});}
  })();
});

function session(t,options={}) {
  const fs=require('node:fs'),path=require('node:path');
  const root=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'vpn-split-'));
  t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  const write=(f,x)=>fs.writeFileSync(f,JSON.stringify(x));
  const read=(f,d)=>fs.existsSync(f)?JSON.parse(fs.readFileSync(f)):d;
  const stateFile=path.join(root,'runtime.json');
  if(!options.solo)write(stateFile,{phase:'ready',updatedAt:new Date().toISOString(),selection:{client:'verge'},
    ports:{http:7897},systemProxy:{matches:true},vpnIntranet:{status:'configured',bindings:snap.bindings}});
  write(path.join(root,'tun.enabled'),options.always?'always':1);
  const base={tun:{enable:!!options.manual},mode:'rule','mixed-port':7897,rules:['MATCH,main']};
  const proxy='HTTPEnable : 1\nHTTPSEnable : 1\nHTTPPort : 7897\nHTTPSPort : 7897\nHTTPProxy : 127.0.0.1\nHTTPSProxy : 127.0.0.1';

  const original=options.always?{...base,dns:{enable:true,'enhanced-mode':'fake-ip'},tun:{...base.tun,device:'utun9','auto-route':true,'auto-detect-interface':true}}:base;
  if(options.always)base.dns=original.dns;
  let active=original,time=0,link=route,changes=0;
  const connect=options.absent?()=>{throw Error('not running')}:()=>({ctx:{config:base,root},inspect:async()=>active,reload:async c=>{
    changes++;
    if(c===base&&options.always){active=original;return;}
    active={...c,tun:{...c.tun,device:c.tun.enable?'utun2':''},sniffing:!!c.sniffer};
    if(c.tun.enable && options.partial)active.tun['route-address']=[];
  }});
  const split=create({root,write,read,stateFile},{connect,clock:()=>time,sleep:async()=>{},currentVPN:()=>live,
    system:(bin,args)=>args[0]==='--proxy'?(options.noProxy?'':proxy):bin.endsWith('route')?link:bin.endsWith('netstat')?table:options.always?'resolver #1\n nameserver[0] : 10.1.1.1':dns,
    scopeReady:()=>true,probe:options.probe || (async(_,direct)=>!(options.outage&&direct))});
  return {split,config:()=>active,stateFile,write,read,changes:()=>changes,active:()=>active.tun.enable,link:r=>{link=r;},
    tick:async()=>{time+=3000;await split.tick(snap,live);}};
}
test('apply once, clean on network transition, reconnect, then release on disconnect',async t=>{
  const s=session(t);
  await s.tick();assert.equal(s.split.state().phase,'settling');
  await s.tick();await s.tick();
  assert.equal(s.changes(),1);
  assert(s.active());
  s.link(route.replace('en32','utun30'));
  await s.tick();assert(!s.active());
  s.link(route.replace('en32','en6'));
  await s.tick();await s.tick();
  assert.equal(s.split.state().device,'en6');
  await s.split.before(snap,{...live,ruijie:{device:null}});
  assert(!s.active());
  assert.equal(s.changes(),4);
});
for(const scenario of ['outage','partial'])test('revoke immediately and latch on '+scenario,async t=>{
  const s=session(t,{[scenario]:true});
  await s.tick();await s.tick();await s.tick();
  assert.equal(s.changes(),2);
  assert(!s.active());
  assert(!s.split.owner());
  assert.equal(s.split.state().phase,'paused-after-failure');
});
test('resolver traffic follows each system route, keeps scoped zones out of defaults',()=>{
  const d='resolver #1\n  nameserver[0] : 172.16.0.53\n  nameserver[1] : 100.64.0.2\nresolver #2\n  domain : other.example\n  nameserver[0] : 8.8.4.4';
  const p=plan(live,snap,route,table,d,ip=>ip.startsWith('172.')?'utun30':'utun5');
  const temp=candidate({dns:{enable:false}},p);
  assert.deepEqual(temp.dns.nameserver,['172.16.0.53#utun30','100.64.0.2#utun5']);
  assert.equal(temp.dns.listen,'');
  assert.equal(temp.dns['enhanced-mode'],'redir-host');
  assert.deepEqual(temp.tun['dns-hijack'],[]);
  const custom={enable:true,listen:'127.0.0.1:1234',nameserver:['system']};
  assert.deepEqual(candidate({dns:custom},p).dns,custom);
  assert.deepEqual(plan(live,snap,route,table,d,()=> 'utun999').resolvers,[]);
});

test('standalone on a stock profile needs no proxy manager or global script',async t=>{
  const s=session(t,{solo:true});
  await s.tick();await s.tick();await s.tick();
  assert.equal(s.changes(),1);
  assert.equal(s.split.state().backend,'standalone');
  assert.equal(s.config().rules.at(-1),'MATCH,main');
  assert.equal(s.config().proxies.length,2);
  assert.deepEqual((await s.split.standaloneState(snap)).applied.bindings,snap.bindings);
  await s.split.before(snap,{...live,ruijie:{device:null}});
  assert.deepEqual(s.config().rules,['MATCH,main']);
  assert.equal(s.config().proxies,undefined);
});
test('bridge joins or leaves without stacking a second set of rules',async t=>{
  const s=session(t);
  const peer=s.read(s.stateFile);
  s.write(s.stateFile,{...peer,multiVpnBridge:{version:1,fingerprint:null}});
  await s.tick();assert.equal(s.split.state().phase,'waiting-rules');
  const fingerprint=require('../skills/multi-vpn/scripts/split-plan.cjs').digest([snap.bindings,snap.hosts,snap.dnsOnly]);
  s.write(s.stateFile,{...peer,multiVpnBridge:{version:1,fingerprint}});
  await s.tick();await s.tick();
  assert.equal(s.split.state().backend,'bridge');
  assert.deepEqual(s.config().rules,['MATCH,main']);
  s.write(s.stateFile,{...peer,updatedAt:new Date(0).toISOString()});
  await s.tick();assert(!s.active());
  await s.tick();await s.tick();
  assert.equal(s.split.state().backend,'standalone');
  assert.equal(s.config().rules.length,3);
  s.write(s.stateFile,peer);
  await s.tick();await s.tick();await s.tick();
  assert.equal(s.split.state().backend,'bridge');
  assert.deepEqual(s.config().rules,['MATCH,main']);
});
for(const scenario of ['manual','noProxy','outage','partial'])test('standalone safeguards '+scenario,async t=>{
  const s=session(t,{solo:true,[scenario]:true});
  await s.tick();await s.tick();await s.tick();
  assert.equal(s.changes(),['manual','noProxy'].includes(scenario)?0:2);
  assert(!s.split.owner());
  assert.deepEqual(s.config().rules,['MATCH,main']);
});

test('pending Ruijie routes withdraw a previous lease and give a distinct status',async t=>{
 const s=session(t);
 await s.tick();await s.tick();
 await s.split.before(snap,{...live,ruijie:{state:'waiting-routes',device:null}});
 assert.equal(s.split.state().phase,'waiting-ruijie-routes');
 assert(!s.active());
 assert(!s.split.owner());
});
for (const failures of [0,2,3,4])test('startup failures tolerated within budget: '+failures,async t=>{
 let n=0;
 const s=session(t,{probe:async(_,direct)=>!direct||++n>failures});
 await s.tick();await s.tick();
 assert.equal(n,Math.min(4,failures+1));
 assert.equal(s.active(),failures<4);
 assert.equal(s.split.state().phase,failures<4?'active':'paused-after-failure');
});
test('both paths must succeed in the same round',async t=>{
 let n=0,first=true;
 const s=session(t,{probe:async(_,direct=false)=>{if(first){first=false;return true}if(!direct)n++;return (n%2===0)===direct}});
 await s.tick();await s.tick();
 assert.equal(n,4);
 assert(!s.active());
});

test('status warns before connecting with a manual TUN and does not change it',async t=>{
  const s=session(t,{manual:true});
  await s.split.before(snap,{...live,ruijie:{device:null,state:'disconnected'}});
  const status=await s.split.command('status');
  assert.equal(status.phase,'waiting-ruijie');
  assert.match(status.warning,/手动 TUN/);
  assert.equal(s.changes(),0);
  assert(s.active());
  await s.split.command('off');
  assert.equal((await s.split.command('status')).warning,undefined);
});
test('status does not flag the managed TUN or fail without Verge',async t=>{
  const s=session(t);
  await s.tick(); await s.tick();
  assert.equal((await s.split.command('status')).warning,undefined);
  assert.equal(s.changes(),1);
  const absent=session(t,{absent:true}).split;
  assert.equal((await absent.command('status')).warning,undefined);
});
for(const solo of [false,true])test('always restores stock TUN, DNS and mode after two reconnections, solo='+solo,async t=>{
 const s=session(t,{solo,manual:true,always:true});
 for(let n=0;n<2;n++){
  await s.tick();await s.tick();await s.tick();
  assert.equal(s.split.state().phase,'active');assert(s.split.owner().plain);
  assert.equal(s.config().dns['enhanced-mode'],'redir-host');
  await s.split.before(snap,{...live,ruijie:{device:null,state:'disconnected'}});
  assert(s.active());assert.equal(s.config().dns['enhanced-mode'],'fake-ip');assert(!s.split.owner());
  assert.deepEqual(s.config().rules,['MATCH,main']);
 }
 assert.equal(s.changes(),4);
});
test('always activation failure parks until the independent guard disconnects Ruijie',async t=>{
 const s=session(t,{manual:true,always:true,outage:true});await s.tick();await s.tick();
 assert.equal(s.split.state().phase,'paused-after-failure');assert(s.split.owner());
 await s.split.before(snap,{...live,ruijie:{device:null,state:'disconnected'}});
 assert(!s.split.owner());assert(s.active());
});
test('always prepares a scoped uplink before publication and waits for matching rules',async t=>{
 const s=session(t,{manual:true,always:true});
 const peer=s.read(s.stateFile),path=require('node:path'),fs=require('node:fs');
 const lease=path.join(path.dirname(s.stateFile),'tun.lease');
 s.write(s.stateFile,{...peer,vpnIntranet:{status:'configured',bindings:[]}});
 await s.tick();assert.equal(s.split.state().phase,'waiting-rules');
 assert(fs.existsSync(lease));assert(!s.split.owner());assert.equal(s.changes(),0);
 s.write(s.stateFile,peer);await s.tick();await s.tick();
 assert.equal(s.split.state().phase,'active');
 await s.split.before(snap,{...live,ruijie:{device:null,state:'disconnected'}});
 assert(!fs.existsSync(lease));assert(!s.split.owner());
});

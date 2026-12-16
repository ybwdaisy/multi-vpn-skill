'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const {guard,plain,standard,service,complete,decision}=require('../skills/multi-vpn/scripts/guard.cjs');
const sample='* (Connected) '+'1'.repeat(36)+' VPN (cn.com.ruijie.sslvpn) "example"';
const port=9080;
const config={mode:'rule','mixed-port':port,tun:{enable:true}};
const live={...config,tun:{enable:true,device:'utun5','auto-route':true,'auto-detect-interface':true}};
const proxy=['HTTP','HTTPS'].flatMap(k=>[k+'Enable : 1',k+'Port : '+port,k+'Proxy : 127.0.0.1']).join('\n');
const table='64/2 link#1 UGSc utun5\n128.0/1 link#1 UGSc utun5';
test('identify only a unique RG service',()=>{
 assert.equal(service(sample).state,'Connected');
 assert(!service(sample+'\n'+sample));assert(!service(sample.replace('ruijie','example')));
});
test('require a plain matching automatic TUN and verify both route halves',()=>{
 assert(plain(config));assert(standard(live,port));assert(!standard(live,port+1));
 assert(!standard({...live,tun:{...live.tun,'route-address':['10.0.0.0/8']}},port));
 assert(!plain({...config,tun:{enable:true,stack:'system'}}));assert(!plain({...config,sniffer:{enable:true}}));
 assert(complete(table,'utun5'));assert(!complete(table.replace('128.0/1','128.0/2'),'utun5'));
 assert(!complete(table.replace('UGSc','UGScI'),'utun5'));
});
test('intermittent packet loss clears the outage timer; activation failure is immediate',()=>{
 assert(!decision({start:0,end:3500}).rollback);
 assert(!decision({since:0,ok:true,start:7000,end:9900}).rollback);
 assert(decision({since:0,start:4500,end:8800}).rollback);
 assert(decision({failed:true}).rollback);
});
function fixture(){
 let t=0,on=true,problem=true,stops=0,checks=0,broken=false,s=sample;
 const writes=new Map(),toggles=[];
 const g=guard({root:'/test',read:(f,d)=>f.endsWith('.enabled')?(on?'always':1):writes.get(f)??d,write:(f,v)=>writes.set(f,v)},
 {call:(bin,args)=>{
  if(args[0]==='--proxy')return proxy;
  if(args[1]==='list')return s;
  if(args[1]==='stop'){assert.equal(args[2],'1'.repeat(36));stops++;s=sample.replace('Connected','Disconnected');return '';}
  if(bin.endsWith('netstat'))return broken?'':table;
  throw Error('unexpected command');
 },connect:()=>({ctx:{config},inspect:async()=>live,toggle:async v=>{toggles.push(v);if(v)broken=false;}}),
 check:async p=>{assert.equal(p,port);checks++;t+=4200;return !problem||stops>0;},now:()=>t,sleep:async n=>{t+=n;}});
 return {g,toggles,disable:()=>on=false,broken:()=>broken=true,disconnect:()=>s=sample.replace('Connected','Disconnected'),time:()=>t,stops:()=>stops,checks:()=>checks};
}
test('guard recovers the original TUN within budget on sustained outage',async()=>{
 const f=fixture();f.broken();await f.g.step();assert.equal(f.stops(),0);await f.g.step();
 assert.equal(f.stops(),1);assert.deepEqual(f.toggles,[false,true]);assert(f.time()+5000<30000);
});
test('disabled mode and idle guard do not send probes or disconnect',async()=>{
 const f=fixture();f.disable();await f.g.step();assert(!f.checks());assert(!f.stops());
 const idle=fixture();idle.disconnect();await idle.g.step();assert(!idle.checks());assert(!idle.stops());
});
test('normal exit leaves a complete TUN intact',async()=>{
 const f=fixture();await f.g.step();f.disconnect();await f.g.step();assert(!f.stops());assert.deepEqual(f.toggles,[]);
});
test('a new service cannot be disconnected with a stale identifier',async()=>{
 const f=fixture();await f.g.rollback('2'.repeat(36),port,'external');
 assert(!f.stops());assert.deepEqual(f.toggles,[]);
});
test('a changed proxy endpoint cancels the requested rollback',async()=>{
 const f=fixture();await f.g.rollback('1'.repeat(36),port+1,'external');
 assert(!f.stops());assert.deepEqual(f.toggles,[]);
});
test('alternate ordinary TUN check requires verified TLS and a route through the actual interface',async()=>{
 const {viaTun}=require('../skills/multi-vpn/scripts/guard.cjs');
 const request=async()=>({stdout:'200 203.0.113.1'});
 assert(await viaTun('utun1',request,()=> ' interface: utun1'));
 assert(!await viaTun('utun1',request,()=> ' interface: en1'));
 assert(!await viaTun('utun1',async()=>({stdout:'503 203.0.113.1'}),()=> ' interface: utun1'));
});
test('standby discovers one endpoint, preserves all other settings and avoids repeated reloads',async()=>{
 const {endpoint,eligible,prepared}=require('../skills/multi-vpn/scripts/guard.cjs');
 assert(!endpoint(' RemoteAddress : example.org'));assert(!endpoint(' RemoteAddress : 127.0.0.1'));
 const host='203.0.113.8',ctx={config,root:'/cv'},writes=new Map();
 let runtime=live,n=0;
 const g=guard({root:'/test',read:(f,d)=>f.endsWith('.enabled')?'always':writes.get(f)??d,write:(f,v)=>writes.set(f,v)},
 {call:(bin,args)=>{
  if(args[1]==='list')return sample.replace('Connected','Disconnected');
  if(args[1]==='show')return ' RemoteAddress : '+host;
  if(args[0]==='--proxy')return proxy;
  if(bin.endsWith('route'))return ' interface: '+(args[2]==='default'||(n&&args[2]===host)?'en7':'utun5');
  throw Error('unexpected command');
 },connect:()=>({ctx,inspect:async()=>runtime,reload:async c=>{
  n++;assert.deepEqual(c,{...config,tun:{enable:true,'route-exclude-address':[host+'/32']}});
  runtime={...live,tun:{...live.tun,...c.tun}};
 }}),sleep:async()=>{}});
 await g.step();await g.step();assert.equal(n,1);
 const mark=writes.get('/test/tun.bypass');
 assert(prepared(runtime,ctx,mark));assert(!prepared(runtime,{...ctx,root:'/other'},mark));
 const failed={...live,tun:{enable:false}};
 assert(eligible(failed,ctx,mark));assert(!eligible(failed,ctx,null));
 assert(!eligible({...failed,sniffing:true},ctx,mark));assert(!eligible(failed,{...ctx,config:{...config,tun:{enable:false}}},mark));
 assert(!eligible({...runtime,tun:{...runtime.tun,'route-exclude-address':['10.0.0.0/8']}},ctx,mark));
});
test('healthy proxy cannot mask stuck rule publication during a connection',async()=>{
 let t=0,stops=0;
 const g=guard({root:'/test',read:(f,d)=>f.endsWith('.enabled')?'always':f.endsWith('.status')?{phase:'waiting-rules'}:d,write:()=>{}},
 {call:(bin,args)=>{
  if(args[1]==='list')return stops?sample.replace('Connected','Disconnected'):sample;
  if(args[1]==='stop'){stops++;return '';}
  if(args[0]==='--proxy')return proxy;
  if(bin.endsWith('netstat'))return table;
  throw Error('unexpected command');
 },connect:()=>({ctx:{config},inspect:async()=>live}),check:async()=>true,now:()=>t,sleep:async n=>{t+=n;}});
 await g.step();t=15000;await g.step();assert.equal(stops,0);
 t=16600;await g.step();assert.equal(stops,1);assert(t<30000);
});

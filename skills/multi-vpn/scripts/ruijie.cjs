'use strict';
const fs=require('node:fs');
const path=require('node:path');
const cp=require('node:child_process');
const network=require('./network.cjs');
const scope=require('./scope.cjs');
const {plan,digest,candidate,owns,fingerprint}=require('./split-plan.cjs');
const delay=ms=>new Promise(r=>setTimeout(r,ms));
const exec=require('node:util').promisify(cp.execFile);
const run=(bin,args)=>cp.execFileSync(bin,args,{encoding:'utf8',timeout:2000,stdio:['ignore','pipe','pipe']});
const verge=require('./verge.cjs');
const {overlay}=require('./overlay.cjs');

async function healthy(port, direct=false) {
  const sites=[['https://chatgpt.com/robots.txt','200'],['https://www.google.com/generate_204','204'],['https://github.com/robots.txt','200']];
  const flags=direct?['--noproxy','*']:['--proxy','http://127.0.0.1:'+port,'--noproxy',''];
  const codes=await Promise.all(sites.map(([url,code])=>exec('/usr/bin/curl',
    ['-q','-4','--max-time','3','-s','-o','/dev/null','-w','%{http_code}',...flags,url],
    {timeout:3200,killSignal:'SIGKILL'}).then(x=>x.stdout===code,()=>false)));
  return codes[0] && (codes[1]||codes[2]);
}

function create({root,stateFile,write,read}, deps={}) {
  const connect=deps.connect||verge.controller;
  const probe=deps.probe||healthy;
  const currentVPN=deps.currentVPN||network.discover;
  const scopeReady=deps.scopeReady||scope.ready;
  const system=deps.system||run;
  const clock=deps.clock||Date.now;
  let stable;
  const file=n=>path.join(root,'tun.'+n);
  const enabled=()=>fs.existsSync(file('enabled'));
  const owner=()=>read(file('owner'),null);
  const drop=n=>fs.rmSync(file(n),{force:true});
  const state=()=>read(file('status'),{phase:'off'});
  function record(phase,extra={}) {
    const next={phase,...extra};
    if(JSON.stringify(next)!==JSON.stringify(state()))write(file('status'),next);
  }
  async function withdraw() {
    const saved=owner();
    if(!saved)return;
    const client=connect();
    const live=await client.inspect();
    const partial=saved.pending && live['mixed-port']===saved.port && live.sniffing &&
      !live.tun?.['route-address']?.length && !client.ctx.config.sniffer?.enable;
    if(owns(live,saved) || partial) {
      // Reload the manager's latest file. Do not write the subscription or replay an old profile.
      if(client.ctx.config.tun?.enable || client.ctx.root!==saved.root)throw Error('Verge settings changed');
      await client.reload(client.ctx.config);
      if((await client.inspect()).tun?.enable)throw Error('TUN still active');
    }
    drop('owner');
  }
  async function release(reason) {
    await withdraw();
    drop('lease');
    record(reason);
  }
  async function before(snapshot,live) {
    const saved=owner();
    if(!enabled()&&!saved){
      stable=null;
      if(fs.existsSync(file('lease')))drop('lease');
      if(state().phase!=='off')record('off');
      return;
    }
    if(!enabled()||!live.ruijie.device) {
      stable=null;
      if(!live.ruijie.device)drop('failed');
      return release(enabled()?'waiting-ruijie':'off');
    }
    if(saved && saved.bindings!==digest([snapshot.bindings,snapshot.hosts,snapshot.dnsOnly]))
      await release('waiting-rules');
  }
  async function tick(snapshot,live) {
    if(!enabled()||!live.ruijie.device)return;
    // During an NE transition the default can briefly point at the VPN itself.
    // Wait for a stable physical gateway and both half-defaults before claiming TUN.
    const p=plan(live,snapshot,system('/sbin/route',['-n','get','default']),
      system('/usr/sbin/netstat',['-rn','-f','inet']),system('/usr/sbin/scutil',['--dns']),
      ip=>system('/sbin/route',['-n','get',ip]).match(/^\s*interface:\s*(\S+)/m)?.[1]);
    if(!p){stable=null;return release('waiting-full-route');}
    const peer=network.proxyState(stateFile);
    const backend=peer?.bridge?'bridge':'standalone';
    const port=verge.systemPort(system('/usr/sbin/scutil',['--proxy']));
    if(!port)return release('waiting-system-proxy');
    if(peer?.bridge && (!peer.systemProxy || peer.port!==port || peer.applied?.status!=='configured' ||
        digest(peer.applied.bindings||[])!==digest(snapshot.bindings) ||
        (peer.fingerprint!==undefined&&peer.fingerprint!==digest([snapshot.bindings,snapshot.hosts,snapshot.dnsOnly]))))return release('waiting-rules');
    p.key=digest([p.key,backend,port,snapshot.hosts,snapshot.dnsOnly]);
    if(read(file('failed'),{}).key===p.key)return release('paused-after-failure');
    const old=owner();
    if(old && old.key!==p.key){stable=null;return release('network-changed');}
    if(!old){
      if(stable?.key!==p.key)stable={key:p.key,since:clock()};
      if(clock()-stable.since<2000)return record('settling');
    }
    const client=connect();
    const cfg=await client.inspect();
    const meta={backend,port,...p.link,ruijie:p.rg,count:p.addresses.length};
    if(old && old.root!==client.ctx.root)return record('client-changed');

    if(old?.pending){write(file('failed'),{key:p.key,info:{stage:'interrupted'}});return release('paused-after-failure');}
    if(old && old.key===p.key && owns(cfg,old) && scopeReady(root,p.link)) {
      write(file('lease'),'1');
      return record('active',{...meta,tun:cfg.tun.device});
    }
    if(owner())await withdraw();
    const current=await client.inspect();
    if(current.tun?.enable || current.sniffing || client.ctx.config.tun?.enable ||
       current['mixed-port']!==port || current.mode!=='rule' || current.mode!==client.ctx.config.mode ||
       client.ctx.config['mixed-port']!==port)
      return release('user-config');
    const tun=candidate(client.ctx.config,p);
    const next=peer?.bridge?tun:overlay(tun,snapshot);
    write(file('lease'),'1');
    if(!scopeReady(root,p.link))return record('waiting-scope',{...p.link});
    if(!await probe(port))return release('waiting-network');
    const latest=currentVPN();
    if(!enabled() || snapshot.bindings.some(b=>latest[b.via]?.device!==b.device) ||
       verge.systemPort(system('/usr/sbin/scutil',['--proxy']))!==port || !scopeReady(root,p.link))
      return release('network-changed');
    const latestPeer=network.proxyState(stateFile);
    if(!!latestPeer?.bridge!==!!peer?.bridge ||
       (peer?.bridge && digest(latestPeer)!==digest(peer)))return release('waiting-rules');
    const saved={pending:true,backend,when:Date.now(),key:p.key,root:client.ctx.root,hash:fingerprint(p.addresses),port,
      bindings:digest([snapshot.bindings,snapshot.hosts,snapshot.dnsOnly])};
    record('applying');
    write(file('owner'),saved);
    let info={stage:'reload'};
    try {
      await client.reload(next);
      await (deps.sleep||delay)(800);
      const applied=await client.inspect();
      info={stage:'inspect',device:applied.tun?.device,active:applied.tun?.enable,sniff:applied.sniffing,
        port:applied['mixed-port'],expected:p.addresses.length,count:applied.tun?.['route-address']?.length,
        matches:owns(applied,saved)};
      if(!owns(applied,saved)||!/^utun\d+$/.test(applied.tun.device)||applied.tun.device===p.rg)
        throw Error('No matching TUN');
      const ok=async()=>{
        info.stage='health';
        info.checks=await Promise.all([probe(port),probe(port,true)]);
        return info.checks.every(Boolean);
      };
      if(!await ok()&&!await ok())throw Error('Connectivity failed');
      const after=currentVPN();
      if(!enabled() || snapshot.bindings.some(b=>after[b.via]?.device!==b.device))return release('network-changed');
      write(file('owner'),{...saved,pending:false});
      record('active',{...meta,tun:applied.tun.device});
    }catch {
      write(file('failed'),{key:p.key,info});
      await release('paused-after-failure');
    }
  }
  async function standaloneState(snapshot) {
    const status=state(),saved=owner();
    if(!enabled()||status.phase!=='active'||saved?.backend!=='standalone'||saved.pending||
       saved.bindings!==digest([snapshot.bindings,snapshot.hosts,snapshot.dnsOnly]))return null;
    const client=connect();
    const current=await client.inspect();
    if(client.ctx.root!==saved.root||!owns(current,saved))return null;
    return {port:saved.port,tun:{enabled:true,device:current.tun.device},
      systemProxy:verge.systemPort(system('/usr/sbin/scutil',['--proxy']))===saved.port,
      applied:{status:'configured',bindings:snapshot.bindings}};
  }
  async function command(op) {
    if(op==='status') {
      const status=state();
      return {enabled:enabled(),...status,...(status.phase==='paused-after-failure'?{failure:read(file('failed'),{}).info}:{})};
    }
    if(!['on','off','remove'].includes(op))throw Error('vpn tun on|off|status|remove');
    if(op==='on') {
      scope.configure(root,true);
      drop('failed');
      write(file('enabled'),'1');
      return '已启用锐捷自动分流，使用 vpn status 核对实时状态';
    }
    drop('enabled');
    drop('failed');
    await release('off');
    if(op==='remove')scope.configure(root,false);
    return op==='remove'?'已移除系统分流助手':'已关闭自动分流';
  }
  return {before,tick,standaloneState,command,state,release,enabled,owner,record};
}
module.exports={create,healthy};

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
const routerPath=path.join(__dirname,'../../clash-smart-routing/scripts/clash-router.cjs');

async function healthy(port, direct=false) {
  const sites=[['https://chatgpt.com/robots.txt','200'],['https://www.google.com/generate_204','204'],['https://github.com/robots.txt','200']];
  const flags=direct?['--noproxy','*']:['--proxy','http://127.0.0.1:'+port,'--noproxy',''];
  const codes=await Promise.all(sites.map(([url,code])=>exec('/usr/bin/curl',
    ['-q','-4','--max-time','3','-s','-o','/dev/null','-w','%{http_code}',...flags,url],
    {timeout:3200,killSignal:'SIGKILL'}).then(x=>x.stdout===code,()=>false)));
  return codes[0] && (codes[1]||codes[2]);
}

function controller() {
  const router=require(routerPath);
  const selection=router.activeSelection();
  if(selection.status!=='active'||selection.client!=='verge')throw Error('Verge not ready');
  const ctx=router.load(selection.root);
  const api=router.controller(ctx,{followActive:true,timeoutMs:2400});
  return {ctx,inspect:()=>api('GET','/configs'),
    reload:async config=>{
      if (digest(router.load(selection.root).config)!==digest(ctx.config)) throw Error('configuration changed');
      await api('PUT','/configs?force=false',{payload:JSON.stringify(config)});
    }};
}

function create({root,stateFile,write,read}, deps={}) {
  const connect=deps.connect||controller;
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
    if(owns(live,saved) || (saved.pending && (live.tun?.enable||live.sniffing))) {
      // Reload the manager's latest file. Do not write the subscription or replay an old profile.
      if(client.ctx.config.tun?.enable || client.ctx.root!==saved.root)throw Error('Verge settings changed');
      await client.reload(client.ctx.config);
      if((await client.inspect()).tun.enable)throw Error('TUN still active');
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
    const proxy=network.proxyState(stateFile);
    if(!proxy?.systemProxy || proxy.applied?.status!=='configured' ||
        digest(proxy.applied.bindings||[])!==digest(snapshot.bindings))return release('waiting-rules');
    if(read(file('failed'),{}).key===p.key)return release('paused-after-failure');
    const old=owner();
    if(old && old.key!==p.key){stable=null;return release('network-changed');}
    if(!old){
      if(stable?.key!==p.key)stable={key:p.key,since:clock()};
      if(clock()-stable.since<2000)return record('settling');
    }
    const client=connect();
    const cfg=await client.inspect();
    if(old?.pending){write(file('failed'),{key:p.key,info:{stage:'interrupted'}});return release('paused-after-failure');}
    if(old && old.key===p.key && owns(cfg,old) && scopeReady(root,p.link)) {
      write(file('lease'),'1');
      return record('active',{...p.link,ruijie:p.rg,tun:cfg.tun.device,count:p.addresses.length});
    }
    if(owner())await withdraw();
    const current=await client.inspect();
    if(current.tun?.enable || current.sniffing || client.ctx.config.tun?.enable ||
       current['mixed-port']!==proxy.port || current.mode!==client.ctx.config.mode)
      return release('user-config');
    const next=candidate(client.ctx.config,p);
    write(file('lease'),'1');
    if(!scopeReady(root,p.link))return record('waiting-scope',{...p.link});
    if(!await probe(proxy.port))return release('waiting-network');
    if(!enabled() || currentVPN().ruijie.device!==p.rg || !scopeReady(root,p.link))return release('network-changed');
    const saved={pending:true,when:Date.now(),key:p.key,root:client.ctx.root,hash:fingerprint(p.addresses),port:proxy.port,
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
        info.checks=await Promise.all([probe(proxy.port),probe(proxy.port,true)]);
        return info.checks.every(Boolean);
      };
      if(!await ok()&&!await ok())throw Error('Connectivity failed');
      if(!enabled()||currentVPN().ruijie.device!==p.rg)return release('waiting-ruijie');
      write(file('owner'),{...saved,pending:false});
      record('active',{...p.link,ruijie:p.rg,tun:applied.tun.device,count:p.addresses.length});
    }catch {
      write(file('failed'),{key:p.key,info});
      await release('paused-after-failure');
    }
  }
  async function command(op) {
    if(op==='status') {
      const status=state();
      return {enabled:enabled(),...status,...(status.phase==='paused-after-failure'?{failure:read(file('failed'),{}).info}:{})};
    }
    if(!['on','off','remove'].includes(op))throw Error('vpn tun on|off|status|remove');
    if(op==='on') {
      if(!fs.existsSync(routerPath))throw Error('请先安装同级 Clash Smart Routing');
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
  return {before,tick,command,state,release,enabled,owner,record};
}
module.exports={create,healthy};

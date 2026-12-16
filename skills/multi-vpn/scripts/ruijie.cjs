'use strict';
const fs=require('node:fs');
const path=require('node:path');
const cp=require('node:child_process');
const network=require('./network.cjs');
const guard=require('./guard.cjs');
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
  const always=()=>read(file('enabled'),0)==='always';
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
      if((client.ctx.config.tun?.enable && !saved.plain) || client.ctx.root!==saved.root)throw Error('Verge settings changed');
      await client.reload(client.ctx.config);
      if(!!(await client.inspect()).tun?.enable!==!!client.ctx.config.tun?.enable)throw Error('TUN restore mismatch');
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
      return release(!enabled()?'off':live.ruijie.state==='waiting-routes'?'waiting-ruijie-routes':'waiting-ruijie');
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
    // Prepare the scoped uplink while the optional companion publishes its rules.
    // This needs both actual /1 routes and the same verified Verge instance.
    if(always()&&!owner()&&!fs.existsSync(file('lease'))){
      const c=connect();
      if(guard.plain(c.ctx.config)&&c.ctx.config['mixed-port']===port&&
          guard.eligible(await c.inspect(),c.ctx,read(file('bypass'),null)))write(file('lease'),'1');
    }
    if(peer?.bridge && (!peer.systemProxy || peer.port!==port || peer.applied?.status!=='configured' ||
        digest(peer.applied.bindings||[])!==digest(snapshot.bindings) ||
        (peer.fingerprint!==undefined&&peer.fingerprint!==digest([snapshot.bindings,snapshot.hosts,snapshot.dnsOnly]))))return always()&&!owner()?record('waiting-rules'):release('waiting-rules');
    p.key=digest([p.key,backend,port,snapshot.hosts,snapshot.dnsOnly]);
    if(read(file('failed'),{}).key===p.key)return always()?record('paused-after-failure'):release('paused-after-failure');
    const old=owner();
    if(old && old.key!==p.key){stable=null;return release('network-changed');}
    if(!old){
      if(stable?.key!==p.key)stable={key:p.key,since:clock()};
      if(clock()-stable.since<2000){
        return record('settling');
      }
    }
    const client=connect();
    const cfg=await client.inspect();
    const meta={backend,port,...p.link,ruijie:p.rg,count:p.addresses.length};
    if(old && old.root!==client.ctx.root)return record('client-changed');

    if(old?.pending){write(file('failed'),{key:p.key,info:{stage:'interrupted'}});return always()?record('paused-after-failure'):release('paused-after-failure');}
    if(old && old.key===p.key && owns(cfg,old) && scopeReady(root,p.link)) {
      write(file('lease'),'1');
      return record('active',{...meta,tun:cfg.tun.device});
    }
    if(owner())await withdraw();
    const current=await client.inspect();
    const plain=always() && guard.plain(client.ctx.config) && guard.eligible(current,client.ctx,read(file('bypass'),null)) && current.tun.device!==p.rg;
    if((!plain && (current.tun?.enable || current.sniffing || client.ctx.config.tun?.enable || always())) ||
       current['mixed-port']!==port || current.mode!=='rule' || current.mode!==client.ctx.config.mode ||
       client.ctx.config['mixed-port']!==port)
      return release('user-config');
    // With the standard TUN switch, Verge also enables Fake-IP. During
    // coexistence bind the system resolver to its real VPN, as in tun on.
    if(plain&&!p.resolvers.length)return release('waiting-dns');
    const base=client.ctx.config;
    const tun=candidate(plain?{...base,tun:{enable:false},dns:{enable:false}}:base,p);
    const next=peer?.bridge?tun:overlay(tun,snapshot);
    write(file('lease'),'1');
    if(!scopeReady(root,p.link))return record('waiting-scope',{...p.link});
    if(!plain&&!await probe(port))return release('waiting-network');
    const latest=currentVPN();
    if(!enabled() || snapshot.bindings.some(b=>latest[b.via]?.device!==b.device) ||
       verge.systemPort(system('/usr/sbin/scutil',['--proxy']))!==port || !scopeReady(root,p.link))
      return release('network-changed');
    const latestPeer=network.proxyState(stateFile);
    if(!!latestPeer?.bridge!==!!peer?.bridge ||
       (peer?.bridge && digest(latestPeer)!==digest(peer)))return release('waiting-rules');
    const saved={pending:true,plain,backend,when:Date.now(),key:p.key,root:client.ctx.root,hash:fingerprint(p.addresses),port,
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
      // Allow the uplink to settle without accepting partial success.
      // Four rounds of concurrent probes take about 14 seconds at most.
      for(let attempt=1;attempt<=4;attempt++) {
        if(await ok())break;
        if(attempt===4)throw Error('Connectivity failed');
        if(!enabled()||!owner()?.pending)return release('off');
        await (deps.sleep||delay)(250);
      }
      const after=currentVPN();
      if(!enabled() || snapshot.bindings.some(b=>after[b.via]?.device!==b.device))return release('network-changed');
      write(file('owner'),{...saved,pending:false});
      record('active',{...meta,tun:applied.tun.device});
    }catch {
      write(file('failed'),{key:p.key,info});
      // A plain /1 cannot be restored until the competing VPN leaves.
      if(plain && always())return record('paused-after-failure');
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
  // Check only on explicit status requests. The watcher never takes over a
  // manually enabled TUN, even when the Ruijie service is still offline.
  function tunWarning() {
    if(!enabled() || owner())return;
    if(always()){
      try{if(!guard.plain(connect().ctx.config))return '常开模式需要在 Verge 中开启标准 TUN';}catch{}
      return;
    }
    try {
      if(connect().ctx.config.tun?.enable===true)
        return 'Verge 手动 TUN 已开启，可能与锐捷抢占路由。请先在 Verge 关闭手动 TUN，保留系统代理，再从 RG-SSLVPN 登录。Multi VPN 会自动启用托管 TUN。';
    } catch {} // Status must also work without a running Verge client.
  }
  async function command(op) {
    if(op==='status') {
      const status=state(),warning=tunWarning();
      const g=always()?read(file('guard'),null):null;
      const protection=always()?{guard:{running:guard.running(g),phase:g?.phase||'unknown',lastRollback:read(file('rollback'),null)}}:{};
      return {enabled:enabled(),always:always(),...status,...protection,...(warning?{warning}:{}),...(status.phase==='paused-after-failure'?{failure:read(file('failed'),{}).info}:{})};
    }
    if(op==='always'){
      const c=connect(),live=await c.inspect(),port=c.ctx.config['mixed-port'];
      const vpn=currentVPN();
      if(vpn.ruijie.state!=='disconnected'||owner())throw Error('请先断开锐捷，再启用常开模式');
      if(!read(path.join(root,'settings.json'),{}).bindings?.some(b=>b.via==='ruijie'))throw Error('请先配置锐捷内网后缀');
      const mark=always()?read(file('bypass'),null):null;
      const known=x=>guard.prepared(x,c.ctx,mark);
      const ordinary=x=>guard.standard(x,port)||known(x);
      if(!guard.plain(c.ctx.config)||!ordinary(live))throw Error('请先在 Verge 打开标准 TUN，保留规则模式与系统代理，不支持自定义路由或嗅探');
      if(verge.systemPort(system('/usr/sbin/scutil',['--proxy']))!==port ||
         !(known(live)?['1.1.1.1','208.67.222.222'].every(ip=>
           system('/sbin/route',['-n','get',ip]).match(/^\s*interface:\s*(\S+)/m)?.[1]===live.tun.device):
           guard.complete(system('/usr/sbin/netstat',['-rn','-f','inet']),live.tun.device)))throw Error('系统代理或普通 TUN 路由不完整');
      const [proxyOK,directOK]=await Promise.all([probe(port),probe(port,true)]);
      if(!proxyOK)throw Error('系统代理未通过外网检查');
      if(!directOK && (!vpn.tailscale.device || !await guard.viaTun(live.tun.device)))
        throw Error('普通 TUN 未通过外网检查');
      const current=await c.inspect();
      if(!ordinary(current)||current.tun.device!==live.tun.device||currentVPN().ruijie.state!=='disconnected')
        throw Error('预检期间 VPN 状态已变化');
      scope.configure(root,true);
      guard.manage(root,write,true);
      let ready=false;
      for(let i=0;i<25;i++){
        if(guard.running(read(file('guard'),null))){ready=true;break;}
        await delay(120);
      }
      if(!ready){
        if(!always())guard.manage(root,write,false);
        throw Error('独立回退服务未就绪，未切换模式');
      }
      drop('failed');
      write(file('enabled'),JSON.stringify('always'));
      return '已启用 TUN 常开和独立回退保护。请在 RG-SSLVPN 客户端登录。'+(directOK?'':'\n普通 TUN 仅通过 GitHub 路径核验，AI 仍需保留系统代理。');
    }
    if(!['on','off','remove'].includes(op))throw Error('vpn tun on|off|status|remove');
    if(always()){
      const vpn=currentVPN();
      if(vpn.ruijie.state!=='disconnected'||owner())throw Error('请先断开锐捷，等待原 TUN 恢复');
      const mark=read(file('bypass'),null);
      guard.manage(root,write,false);
      try{if(mark){
        const c=connect();
        if(guard.plain(c.ctx.config)&&guard.prepared(await c.inspect(),c.ctx,mark))await c.reload(c.ctx.config);
        drop('bypass');
      }}catch(e){guard.manage(root,write,true);throw e;}
    }
    if(op==='on') {
      scope.configure(root,true);
      drop('failed');
      write(file('enabled'),'1');
      return ['已启用锐捷自动分流，使用 vpn status 核对实时状态',tunWarning()].filter(Boolean).join('\n');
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

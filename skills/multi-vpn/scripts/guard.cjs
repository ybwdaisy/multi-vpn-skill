'use strict';
// Independent launchd job. Only the explicit "always" option authorizes
// disconnecting one uniquely identified Ruijie service during an outage.
const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const cp=require('node:child_process'),exec=require('node:util').promisify(cp.execFile);
const verge=require('./verge.cjs'),{owns,digest}=require('./split-plan.cjs');
const label='io.github.ybwdaisy.multi-vpn.guard';
const sc='/usr/sbin/scutil';
const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const now=()=>Number(process.hrtime.bigint()/1000000n);
const call=(cmd,args)=>cp.execFileSync(cmd,args,{encoding:'utf8',timeout:900,stdio:['ignore','pipe','ignore']});
function service(text) {
 const rows=text.split('\n').map(line=>line.match(/^\s*\*?\s*\((\w+)\)\s+([a-f0-9-]{36})\s+VPN\s+\(cn\.com\.ruijie\.sslvpn(?:\.macosnetworkext)?\)/i)).filter(Boolean);
 if(rows.length===1)return {id:rows[0][2],state:rows[0][1]};
}
function plain(config){
 return config.mode==='rule' && config.tun?.enable===true && Object.keys(config.tun).length===1 &&
   !config.sniffer?.enable && !config.dns?.['nameserver-policy'] && !config.dns?.['respect-rules'] &&
   !config.dns?.listen && !config.dns?.fallback?.length;
}
function standard(live,port) {
 const t=live.tun;
 return live.mode==='rule' && live['mixed-port']===port && !live.sniffing && t?.enable===true &&
   /^utun\d+$/.test(t.device) && t['auto-route']===true && t['auto-detect-interface']===true &&
   !Object.keys(t).some(k=>/route-(?:exclude-)?address/.test(k)&&t[k]?.length);
}
function endpoint(text){
 const matches=[...text.matchAll(/^\s*RemoteAddress : (\S+)\s*$/gm)];
 const host=matches.length===1 && matches[0][1];
 if(host && require('node:net').isIPv4(host)&&!/^0\.|^127\.|^(?:22[4-9]|23\d|24\d|25\d)\./.test(host))return host;
}
function prepared(x,ctx,mark){
 const port=ctx.config['mixed-port'],t=x.tun;
 if(!mark||ctx.root!==mark.root||mark.port!==port||x['mixed-port']!==port||x.mode!=='rule'||x.sniffing||!t)return false;
 const a=t['route-exclude-address']||[];
 return a.length===1 && digest(a)===mark.hash && standard({...x,tun:{...t,'route-exclude-address':[]}},port);
}
// A rules reload can lose the ordinary TUN while the VPN owns both /1s.
// Only recover after preparing this specific instance, never a manual off.
function eligible(x,ctx,mark){
 if(standard(x,ctx.config['mixed-port'])||prepared(x,ctx,mark))return true;
 return !!mark && mark.root===ctx.root && mark.port===ctx.config['mixed-port'] && x['mixed-port']===mark.port &&
   plain(ctx.config) && x.mode==='rule' && !x.sniffing && x.tun?.enable===false &&
   !Object.keys(x.tun).some(k=>/route-(?:exclude-)?address/.test(k)&&x.tun[k]?.length);
}
function complete(table,nic){
 const rows=table.split('\n').map(s=>s.trim().split(/\s+/)).filter(([,,f,n])=>n===nic&&!f.includes('I'));
 return rows.some(([d])=>d==='128.0/1') && rows.some(([d])=>d==='64/2'||d==='0/1');
}
// Tailscale can supply DNS outside the normal Clash DNS path. Verify that
// a real TLS request traverses the original TUN even in that configuration.
async function viaTun(nic,request=exec,lookup=call){
 try {
  const {stdout}=await request('/usr/bin/curl',['-q','-4','--noproxy','*','--max-time','4','-s','-o','/dev/null',
    '-w','%{http_code} %{remote_ip}','https://github.com/robots.txt'],{timeout:4200,killSignal:'SIGKILL'});
  const [code,ip]=stdout.trim().split(' ');
  if(code!=='200'||!require('node:net').isIPv4(ip))return false;
  return lookup('/sbin/route',['-n','get',ip]).match(/^\s*interface:\s*(\S+)/m)?.[1]===nic;
 }catch{return false;}
}
async function probe(port) {
 const check=async (url,code)=> {
  try{
   const r=await exec('/usr/bin/curl',['-q','-4','-s','--max-time','2','--proxy','http://127.0.0.1:'+port,'--noproxy','','-o','/dev/null','-w','%{http_code}',url],{timeout:2200,killSignal:'SIGKILL'});
   return r.stdout===code;
  }catch{return false;}
 };
 const [ai,google,github]=await Promise.all([check('https://chatgpt.com/robots.txt','200'),
   check('https://www.google.com/generate_204','204'),check('https://github.com/robots.txt','200')]);
 return ai&&(google||github);
}
function decision({since,ok,start,end,failed}){
 if(failed)return {rollback:true};
 if(ok)return {since:null,rollback:false};
 const first=since??start;
 return {since:first,rollback:end-first>=8000};
}
function guard({root,read,write},deps={}){
 const sys=deps.call||call,connect=deps.connect||verge.controller,check=deps.check||probe;
 const time=deps.now||now,sleep=deps.sleep||pause;
 const f=n=>path.join(root,'tun.'+n);
 const active=()=>read(f('enabled'),0)==='always';
 const svc=()=>service(sys(sc,['--nc','list']));
 const log=(phase,extra={})=>write(f('guard'),{phase,pid:process.pid,at:Date.now(),...extra});
 let session,first=null,retryAt=0;
 const route=ip=>sys('/sbin/route',['-n','get',ip]).match(/^\s*interface:\s*(\S+)/m)?.[1];
 const cover=nic=>['1.1.1.1','208.67.222.222'].every(ip=>route(ip)===nic);
 async function standby(s){
  if(read(f('owner'),null)||!active())return;
  const host=endpoint(sys(sc,['--nc','show',s.id]));
  if(!host)return;
  const c=connect(),base=c.ctx.config,port=base['mixed-port'];
  if(!plain(base)||verge.systemPort(sys(sc,['--proxy']))!==port)return;
  const x=await c.inspect(),mark=read(f('bypass'),null),addresses=[host+'/32'];
  const own=prepared(x,c.ctx,mark);
  if(own&&mark.hash===digest(addresses)){
   if(read(f('guard'),{}).phase!=='standby'&&route(host)===route('default')&&cover(x.tun.device))log('standby');
   return;
  }
  if(time()<retryAt)return;
  if(!own&&(!standard(x,port)||route(host)!==x.tun.device))return;
  if(!/^en\d+$/.test(route('default'))||!cover(x.tun.device))return;
  const current=svc();
  if(!active()||current?.id!==s.id||current.state!=='Disconnected'||read(f('owner'),null))return;
  const next={root:c.ctx.root,port,hash:digest(addresses)};
  retryAt=time()+60000;
  await c.reload({...base,tun:{...base.tun,'route-exclude-address':addresses}});
  await sleep(500);
  const after=await c.inspect();
  if(prepared(after,c.ctx,next)){
   write(f('bypass'),next);
   if(route(host)===route('default')&&cover(after.tun.device)){
    retryAt=0;
    return log('standby');
   }
  }
  if(svc()?.state==='Disconnected'&&active()&&prepared(after,c.ctx,next))await c.reload(base);
  log('check-required');
 }
 async function repair(id,port){
  const same=()=>{const s=svc();return s?.id===id&&s.state==='Disconnected';};
  if(!same())return false;
  const c=connect(),base=c.ctx.config;
  if(!plain(base)||base['mixed-port']!==port)return false;
  const live=await c.inspect(),saved=read(f('owner'),null);
  if(live['mixed-port']!==port||live.mode!=='rule')return false;
  const full=x=>standard(x,port)&&complete(sys('/usr/sbin/netstat',['-rn','-f','inet']),x.tun.device);
  if(full(live)||prepared(live,c.ctx,read(f('bypass'),null))&&cover(live.tun.device))return true;
  if(!same()||!active())return false;
  if((saved?.plain && saved.root===c.ctx.root && owns(live,saved))||prepared(live,c.ctx,read(f('bypass'),null)))await c.reload(base);
  else if(!live.sniffing&&!live.tun?.['route-address']?.length && (!live.tun?.enable||standard(live,port))){
   // The old utun can still report enabled after macOS removed its /1.
   if(live.tun?.enable)await c.toggle(false);
   await c.toggle(true);
  }else return false;
  await sleep(400);
  return full(await c.inspect());
 }
 async function rollback(id,port,reason) {
  if(!active())return;
  const start=time();
  log('rollback',{reason});
  for(let tries=0;tries<4;tries++){
   const s=svc();
   if(!active()||s?.id!==id)return log('cancelled');
   if(tries===0){
    const c=connect().ctx.config;
    if(!plain(c)||c['mixed-port']!==port)return log('cancelled');
   }
   if(s.state==='Disconnected')break;
   if(['Connecting','Connected','Reasserting'].includes(s.state)){
    try{sys(sc,['--nc','stop',id]);}catch{}
   }
   await sleep(450);
  }
  return restore(id,port,start,reason);
 }
 async function restore(id,port,start,reason){
  await sleep(1200);
  let restored=false;
  for(let i=0;i<3 && time()-start<10500;i++){
   try{restored=await repair(id,port);}catch{}
   if(restored||!active())break;
   await sleep(650);
  }
  const external=await check(port);
  const result={restored,external,reason,durationMs:time()-start};
  if(reason!=='disconnect')write(f('rollback'),{...result,at:Date.now()});
  log(restored&&external?'restored':'check-required',result);
 }
 async function step(){
  if(!active()){session=null;first=null;return 5000;}
  const s=svc();
  if(!s){first=null;return 3000;}
  if(s.state==='Disconnected'){
   if(session&&s.id===session.id){
    const old=session;session=null;first=null;
    await restore(old.id,old.port,time(),'disconnect');
    return 1800;
   }
   try{await standby(s);}catch{if(time()<retryAt)log('check-required');}
   return 5000;
  }
  if(!['Connecting','Connected','Reasserting'].includes(s.state))return 800;
  const t=time();
  if(!session||session.id!==s.id){
   retryAt=0;
   const base=connect().ctx.config;
   if(!plain(base)||!Number.isInteger(base['mixed-port']))return 4000;
   first=null;
   session={id:s.id,port:base['mixed-port'],start:t};
   log('watching');
  }
  const port=session.port,status=read(f('status'),{});
  if(s.state!=='Connected'||status.phase==='active')session.pending=null;
  else session.pending??=t;
  const stalled=s.state==='Connected' && time()-(session.pending??time())>=16000 &&
    ['waiting-rules','settling','waiting-dns','waiting-scope','applying','restore-pending','retry'].includes(status.phase);
  const failed=stalled || (status.phase==='paused-after-failure' && !!read(f('failed'),null));
  const ok=!failed && verge.systemPort(sys(sc,['--proxy']))===port && await check(port);
  const d=decision({since:first,ok,start:t,end:time(),failed});
  first=d.since;
  if(d.rollback){
   await rollback(s.id,port,failed?'activation':'external');
   session=null;first=null;
   return 3000;
  }
  return !ok?250:time()-session.start<24000?1500:5000;
 }
 async function run(){
  log('ready');
  let timer,busy=false,again=false;
  async function wake(){
   if(busy){again=true;return;}
   busy=true;clearTimeout(timer);
   let delay=2000;
   try{delay=await step();}catch{log('retry');}
   busy=false;timer=setTimeout(wake,again?100:delay);again=false;
  }
  // No Internet probes while the company VPN is disconnected.
  const changes=fs.watch(root,(_,name)=>{if(['tun.enabled','tun.failed','tun.status'].includes(name))wake();});
  changes.on('error',()=>{});
  wake();
 }
 return {run,step,rollback,repair};
}
function running(state){
 if(!Number.isSafeInteger(state?.pid)||state.pid<=0)return false;
 try{
  const info=call('/bin/launchctl',['print','gui/'+process.getuid()+'/'+label]);
  return /^\s*state = running\s*$/m.test(info)&&Number(info.match(/^\s*pid = (\d+)\s*$/m)?.[1])===state.pid;
 }catch{return false;}
}
function manage(root,write,enable){
 const domain='gui/'+process.getuid(),target=domain+'/'+label;
 const file=path.join(os.homedir(),'Library/LaunchAgents/'+label+'.plist');
 const cli=(...args)=>cp.spawnSync('/bin/launchctl',args,{timeout:3500,encoding:'utf8'});
 const xml=s=>s.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');
 const args=[process.execPath,path.join(__dirname,'vpn.cjs'),'tun-guard'].map(v=>'<string>'+xml(v)+'</string>').join('');
 const plist='<plist version="1.0"><dict><key>Label</key><string>'+label+'</string><key>ProgramArguments</key><array>'+args+'</array><key>EnvironmentVariables</key><dict><key>MULTI_VPN_HOME</key><string>'+xml(root)+'</string></dict><key>KeepAlive</key><true/><key>ThrottleInterval</key><integer>2</integer></dict></plist>';
 const present=fs.existsSync(file);
 if(present&&fs.readFileSync(file,'utf8')!==plist)throw Error('回退服务配置冲突');
 const loaded=cli('print',target).status===0;
 if(!present&&loaded)throw Error('已有其他回退服务');
 if(enable){
  if(!present)write(file,plist);
  if(!loaded&&cli('bootstrap',domain,file).status!==0)throw Error('无法启用自动回退');
  if(cli('print',target).status!==0)throw Error('未检测到回退服务');
 }else if(present){
  if(loaded&&cli('bootout',target).status!==0)throw Error('无法卸载回退服务');
  fs.unlinkSync(file);
 }
}
module.exports={guard,manage,running,plain,endpoint,prepared,eligible,standard,complete,service,decision,probe,viaTun};

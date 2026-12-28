#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const cp = require('node:child_process');
const network = require('./network.cjs');
const home = os.homedir();
const config = process.env.XDG_CONFIG_HOME || path.join(home,'.config');
const root = process.env.MULTI_VPN_HOME || path.join(config,'multi-vpn');
const proxyRoot = process.env.PROXY_HOME || path.join(config,'proxy');
const settingsFile = path.join(root,'settings.json');
const routesFile = path.join(root,'routes.json');
const legacyFile = path.join(proxyRoot,'settings.json');
const stateFile = path.join(proxyRoot,'runtime.json');
const label = 'io.github.ybwdaisy.multi-vpn';
const agent = path.join(home,'Library/LaunchAgents',label+'.plist');
const bin = path.join(home,'.local/bin/vpn');
const domain = 'gui/'+process.getuid();
const devices = network.discover;
const split = require('./ruijie.cjs').create({root,stateFile,write,read});

function read(file, fallback) {
  try {return JSON.parse(fs.readFileSync(file,'utf8'));}
  catch (e) {if (e.code === 'ENOENT' && fallback !== undefined) return fallback; throw e;}
}

function write(file, data, mode = 0o600) {
  fs.mkdirSync(path.dirname(file),{recursive:true,mode:0o700});
  const tmp = file+'.'+process.pid+'.tmp';
  try {
    fs.writeFileSync(tmp, typeof data === 'string' ? data : JSON.stringify(data,null,2)+'\n',{mode,flag:'wx'});
    fs.renameSync(tmp,file);
  } finally {fs.rmSync(tmp,{force:true});}
}

function locked(work) {
  fs.mkdirSync(root,{recursive:true,mode:0o700});
  const lock = path.join(root,'edit.lock');
  try {fs.writeFileSync(lock,String(process.pid),{flag:'wx',mode:0o600});}
  catch (error) {
    if (error.code !== 'EEXIST') throw error;
    const pid = Number(fs.readFileSync(lock,'utf8'));
    try {process.kill(pid,0);} catch (e) {
      if (e.code !== 'ESRCH') throw e;
      fs.unlinkSync(lock);
      return locked(work);
    }
    throw Error('配置正在更新，请稍后重试');
  }
  try {return work();} finally {fs.unlinkSync(lock);}
}

function refresh() {
  return locked(() => {
    const current = read(settingsFile);
    const snapshot = network.build(current,devices());
    write(routesFile,snapshot);
    return snapshot;
  });
}

function publicCommand(args, discover = devices) {
  const [action = 'list', input] = args;
  if (action === 'list' && args.length <= 1) {
    const names = read(settingsFile).bindings.flatMap(b => b.publicHosts || []);
    return names.sort().join('\n') || '暂无公网例外';
  }
  if (!['add','remove'].includes(action) || args.length !== 2)
    throw Error('vpn public list | add/remove <hostname>');
  const host = require('./sources.cjs').hostname(input);
  return locked(() => {
    const cfg = read(settingsFile);
    const binding = cfg.bindings.filter(b => network.matches(host,b.zone))
      .sort((a,b) => b.zone.length - a.zone.length)[0];
    if (!binding || (action === 'add' && host === binding.zone.replace(/^\./,'')))
      throw Error('请输入已配置 VPN 后缀下的完整子域名');
    // A narrower zone may have been added since the original exception.
    // Never let an old parent entry silently reappear after removal.
    for (const other of cfg.bindings) {
      if (other !== binding && other.publicHosts?.includes(host))
        other.publicHosts = other.publicHosts.filter(name => name !== host);
    }
    const names = new Set(binding.publicHosts);
    if (action === 'add') names.add(host);
    else names.delete(host);
    binding.publicHosts = [...names].sort();
    const snapshot = network.build(cfg,discover());
    write(settingsFile,cfg);
    write(routesFile,snapshot);
    return action+' '+host+' · '+binding.zone;
  });
}

function edit(action, args) {
  const zone = network.suffix(args.shift());
  const options = {};
  while (args.length) {
    const key = args.shift();
    if (key === '--dns-only') options.dnsOnly = true;
    else if (action === 'add' && ['--via','--probe','--dns'].includes(key) && args.length)
      options[key.slice(2)] = args.shift();
    else throw Error('未知参数或缺少参数值');
  }
  if (options.dnsOnly && Object.keys(options).length > 1) throw Error('--dns-only 单独使用');
  return locked(() => {
    const cfg = read(settingsFile);
    const live = devices();
    const binding = cfg.bindings.find(b => b.zone === zone);
    if (options.dnsOnly) {
      cfg.dnsOnly = cfg.dnsOnly.filter(x => x !== zone);
      if (action === 'add') cfg.dnsOnly.push(zone);
    } else if (action === 'remove') {
      cfg.bindings = cfg.bindings.filter(b => b.zone !== zone);
    } else {
      let via = options.via || binding?.via;
      if (via === 'route') {
        const ip = options.probe ?? binding?.routeIP;
        if (!require('./route-binding.cjs').minimumPrefix(ip))
          throw Error('请用 --via route --probe <内网 IPv4> 指定公司私网路由');
      } else if (options.probe || !via) {
        if (!options.probe && zone.startsWith('.')) throw Error('子域规则请指定 --via 或 --probe <内网主机>');
        const host = network.origin(options.probe || zone).hostname;
        if (!network.matches(host,zone)) throw Error('探测主机超出后缀范围');
        const found = network.infer(network.routes(host),live);
        if (via && via !== found) throw Error('实际路由与指定 VPN 不符');
        via = found;
      }
      if (binding && binding.via !== via) throw Error('已有其他绑定，请先移除');
      const next = {zone,via};
      if (via === 'route') next.routeIP = options.probe ?? binding.routeIP;
      if (options.dns) next.dns = options.dns;
      if (!binding) cfg.bindings.push(next);
      else Object.assign(binding,next);
    }
    const snapshot = network.build(cfg,live);
    write(settingsFile,cfg);
    write(routesFile,snapshot);
    return action+' '+zone;
  });
}

function launch(...args) {
  return cp.spawnSync('/bin/launchctl',args,{encoding:'utf8',timeout:7000});
}

function installAgent() {
  const xml = text => text.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');
  const values = [process.execPath,__filename,'watch'].map(value => '<string>'+xml(value)+'</string>').join('');
  const plist = '<plist version="1.0"><dict><key>Label</key><string>'+label+'</string>'+
    '<key>ProgramArguments</key><array>'+values+'</array><key>KeepAlive</key><true/>'+
    '<key>EnvironmentVariables</key><dict><key>MULTI_VPN_HOME</key><string>'+xml(root)+'</string></dict>'+
    '<key>ThrottleInterval</key><integer>10</integer></dict></plist>';
  if (fs.existsSync(agent) && !fs.readFileSync(agent,'utf8').includes('<string>'+label+'</string>'))
    throw Error('启动项名称冲突');
  stopAgent();
  write(agent,plist);
  if (launch('bootstrap',domain,agent).status !== 0) throw Error('无法加载 Multi VPN 后台');
}

function stopAgent() {
  if (launch('print',domain+'/'+label).status === 0 && launch('bootout',domain+'/'+label).status !== 0)
    throw Error('后台未能停止');
}

function wrapper() {
  const quote = str => "'"+str.replaceAll("'","'\\''")+"'";
  return '#!/bin/sh\n# Managed by multi-vpn-skill\nexec '+quote(process.execPath)+' '+quote(__filename)+' "$@"\n';
}

function ownedBin() {
  return fs.existsSync(bin) && fs.lstatSync(bin).isFile() &&
    fs.readFileSync(bin,'utf8').startsWith('#!/bin/sh\n# Managed by multi-vpn-skill\n');
}

async function setup(args) {
  const verify = args[0] === '--verify' && args.length === 2 ? network.origin(args[1]).origin : null;
  if (args.length && !verify) throw Error('vpn setup [--verify <HTTP(S) origin>]');
  if (fs.existsSync(bin) && !ownedBin()) throw Error('~/.local/bin/vpn 已被占用');
  const existing = fs.existsSync(settingsFile);
  const cfg = existing ? read(settingsFile) : network.importLegacy(read(legacyFile,{}));
  if (fs.existsSync(agent) && !fs.readFileSync(agent,'utf8').includes('<string>'+label+'</string>'))
    throw Error('启动项名称冲突');
  const snapshot = network.build(cfg,devices());
  const previous = network.proxyState(stateFile);
  const migrating = !existing && previous && cfg.bindings.length;
  if (migrating && !verify) throw Error('迁移已有内网需要 vpn setup --verify <可用的内网地址>');
  if (verify) {
    const before = network.diagnose(verify,snapshot,null);
    if (!before.binding || !/^[23]\d\d$|^40[13]$/.test(before.system)) throw Error('原生 VPN 路由或服务预检失败');
  }
  const backup = path.join(root,'backups',String(Date.now()));
  const files = [bin,agent,settingsFile,routesFile];
  const wasRunning = launch('print',domain+'/'+label).status === 0;
  const saved = new Map();
  for (const file of [...files,legacyFile]) {
    if (!fs.existsSync(file)) continue;
    saved.set(file,fs.readFileSync(file,'utf8'));
    write(path.join(backup,file === legacyFile ? 'proxy-settings.json' : path.basename(file)),saved.get(file));
  }
  try {
    write(bin,wrapper(),0o755);
    write(settingsFile,cfg);
    write(routesFile,snapshot);
    installAgent();
    if (verify && previous) {
      const end = Date.now()+45000;
      while (Date.now()<end) {
        const proxy = network.proxyState(stateFile);
        if (proxy?.applied?.status === 'configured' && proxy.applied.bindings &&
            JSON.stringify(proxy.applied.bindings) === JSON.stringify(snapshot.bindings)) {
          const after = network.diagnose(verify,snapshot,proxy);
          if (/^[23]\d\d$|^40[13]$/.test(after.throughProxy)) return '迁移和内网连通性已验证';
          break;
        }
        await new Promise(resolve=>setTimeout(resolve,1000));
      }
      throw Error('Clash 未确认接管或内网探测失败，请检查兼容版本');
    }
    return '已安装 Multi VPN，运行 vpn status 查看';
  } catch (e) {
    stopAgent();
    for (const file of files) {
      if (saved.has(file)) write(file,saved.get(file),file === bin ? 0o755 : 0o600);
      else fs.rmSync(file,{force:true});
    }
    if (wasRunning && launch('bootstrap',domain,agent).status !== 0) throw Error('需要重新加载原 Multi VPN 后台');
    throw e;
  }
}

function watch() {
  let busy=false,rerun=false,stopping=false,fast,burst=0;
  async function sync() {
    if(stopping)return;
    if(busy){rerun=true;return;}
    busy=true;
    try {
      const current=read(settingsFile);
      const live=devices();
      const snapshot=network.build(current,live);
      let restoreError;
      try {await split.before(snapshot,live);}catch(e){restoreError=e;}
      locked(()=>{
        if(JSON.stringify(read(settingsFile))!==JSON.stringify(current))throw Error('settings changed');
        write(routesFile,snapshot);
      });
      if(restoreError)throw restoreError;
      await split.tick(snapshot,live);
      clearTimeout(fast);
      const phase=split.state().phase;
      if(!live.ruijie.device||phase==='active')burst=0;
      if(['waiting-rules','waiting-scope','network-changed','settling','waiting-dns'].includes(phase)&&
         split.enabled() && live.ruijie.device){
        const quick=read(path.join(root,'tun.enabled'),0)==='always'&&burst++<14;
        fast=setTimeout(sync,quick?900:3000);
      }
    } catch(error) {
      console.error(new Date().toISOString(),error.code||'refresh failed');
      if(split.enabled()||split.owner()){
        try {await split.release('retry');}catch{split.record('restore-pending');}
      }
    } finally {
      busy=false;
      if(rerun){rerun=false;setTimeout(sync,400);}
    }
  }
  sync();
  setInterval(sync,15000);
  const changes=fs.watch(root,(_,name)=>{
    if(name==='tun.enabled'||name==='settings.json')sync();
  });
  changes.on('error',()=>{});
  const child = cp.spawn('/usr/sbin/scutil',[],{stdio:['pipe','pipe','ignore']});
  child.stdin.on('error',()=>{});
  child.stdin.write('n.add State:/Network/Service/.*/(IPv4|IPv6|DNS) pattern\nn.watch\n');
  let timer;
  child.stdout.on('data',()=>{clearTimeout(timer);timer=setTimeout(sync,350);});
  child.on('error',()=>{});
  process.once('SIGTERM',async()=>{
    stopping=true;
    child.kill();
    changes.close();
    while(busy)await new Promise(r=>setTimeout(r,100));
    try {await split.release('stopped');} finally {process.exit(0);}
  });
}

async function main(args) {
  const action = args.shift() || 'status';
  if (['help','--help','-h'].includes(action))
    return 'vpn setup [--verify <url>] | list | status | doctor <url> | add <zone> [--via openvpn|ruijie|tailscale|route] [--probe host|private-ip] [--dns ip] | remove <zone> | public list|add|remove [host] | tun on|always|off|status|remove | uninstall';
  if (process.platform !== 'darwin') throw Error('Requires macOS');
  if (action === 'setup') return setup(args);
  if (action === 'watch') return watch();
  if (action === 'tun-guard') return require('./guard.cjs').guard({root,read,write}).run();
  if (action === 'tun' && args.length<=1) return split.command(args[0]||'status');
  if (action === 'uninstall') {
    if (!ownedBin()) throw Error('未找到本工具管理的 vpn');
    if(split.enabled()||split.owner()||fs.existsSync('/Library/LaunchDaemons/io.github.ybwdaisy.multi-vpn.scope.'+process.getuid()+'.plist')) await split.command('remove');
    stopAgent();
    for (const file of [agent,bin,routesFile]) fs.rmSync(file,{force:true});
    return '已停用，保留本地设置和备份。Clash 将恢复旧版内网配置。';
  }
  if (action === 'public') return publicCommand(args);
  if (['add','remove'].includes(action)) return edit(action,args);
  const json = args.includes('--json');
  const live = devices();
  const settings = read(settingsFile,network.importLegacy({}));
  const snapshot = network.build(settings,live);
  const proxy = await split.standaloneState(snapshot).catch(()=>null) || network.proxyState(stateFile);
  if (action === 'doctor') {
    const targets = args.filter(a=>a!=='--json');
    if (targets.length !== 1) throw Error('vpn doctor <hostname or origin>');
    const report = network.diagnose(targets[0],snapshot,proxy);
    if(report.binding?.via==='ruijie' && live.ruijie.state==='waiting-routes')
      report.warnings.push('锐捷尚未检测到公司路由，请检查 RG-SSLVPN 客户端登录状态');
    if (json) return report;
    return [report.target,'预期出口 '+(report.binding?.via || '系统默认')+' '+(report.binding?.device || ''),
      ...report.answers.map(a=>a.ip+' → '+a.device),'系统 HTTP '+report.system+' · Clash HTTP '+report.throughProxy,...report.warnings].join('\n');
  }
  if (!['list','status'].includes(action)) throw Error('运行 vpn help 查看用法');
  const {bindings,dnsOnly} = snapshot;
  const conflicts = action === 'status' ? network.overlaps(live) : [];
  const last = read(routesFile,null);
  const current = !!last && Math.abs(Date.now()-last.generatedAt) <= 45000 &&
    JSON.stringify(bindings) === JSON.stringify(last.bindings);
  if (json) return {bindings,dnsOnly,live,proxy,split:await split.command('status'),installed:ownedBin(),current,conflicts};
  const lines = bindings.map(b=>{
    const cfg = settings.bindings.find(item=>item.zone===b.zone);
    const via = cfg.via==='route' ? cfg.routeIP+(b.device?' → '+b.via:'') : b.via;
    return b.zone+' → '+via+' · '+(b.device || (b.offline ? '已断开' : '不可用'));
  });
  for (const b of bindings) if (b.publicHosts?.length)
    lines.push(b.zone+' · 公网例外 '+b.publicHosts.join(', '));
  lines.push(...dnsOnly.map(zone=>zone+' · 仅真实 DNS'));
  if (action === 'status') {
    for (const nic of live.openvpn.tunnelblick || []) lines.push('Tunnelblick · '+(nic || '等待接口'));
    lines.push('规则快照 '+(current?'已同步':'未同步'));
    if (proxy) lines.push('Clash 规则 '+(proxy.applied?.status || '等待接管'));
    const t=await split.command('status');
    if(t.always)lines.push('TUN 常开 · '+(t.phase==='active'?'锐捷托管':t.phase==='waiting-ruijie'?'等待锐捷连接':'切换状态 '+t.phase));
    if(t.guard)lines.push('独立回退保护 '+(t.guard.running?'运行中':'未就绪')+' · '+t.guard.phase);
    if(t.warning)lines.push(t.warning);
    if(t.enabled||split.owner())lines.push('锐捷自动分流 '+t.phase+(t.backend?' · '+t.backend:'')+(t.tun?' · '+t.tun+' → '+t.device+' · 网关 '+t.gateway:''));
    for (const warning of conflicts) lines.push('重叠路由 '+warning);
    lines.unshift(...Object.entries(live).map(([key,v])=>key+' '+v.state+' '+(v.device || '')));
    lines.push(proxy ? 'Verge '+proxy.port+' · TUN '+(proxy.tun?.enabled?'开':'关')+' · 系统代理 '+(proxy.systemProxy?'开':'未就绪') : '系统原生路由');
    if(live.ruijie.state==='waiting-routes')
      lines.push('锐捷已创建虚拟网卡，尚未检测到公司路由。请在 RG-SSLVPN 客户端确认已登录，系统 VPN 开关不能代替客户端登录。');
    if (proxy && live.tailscale.device && !proxy.systemProxy) lines.push('Tailscale 共存时请启用 Verge 系统代理');
  }
  return lines.join('\n') || '暂无规则';
}
if (require.main === module) main(process.argv.slice(2)).then(value=>{
  if (value !== undefined) console.log(typeof value === 'string' ? value : JSON.stringify(value,null,2));
}).catch(error=>{console.error(error.message);process.exitCode=1;});
module.exports = {edit,refresh,main,publicCommand};

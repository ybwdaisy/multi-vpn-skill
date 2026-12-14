'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const cp = require('node:child_process');

function definition(root, uid = process.getuid()) {
  if (!Number.isSafeInteger(uid) || uid <= 0 || !/^\/Users\/[a-zA-Z0-9._-]+\/\.config\/multi-vpn$/.test(root) ||
      root.split('/').some(x=>x==='.' || x==='..')) throw Error('分流助手需要标准用户配置目录');
  const label = 'io.github.ybwdaisy.multi-vpn.scope.'+uid;
  const lease = path.join(root,'tun.lease');
  const file = '/Library/LaunchDaemons/'+label+'.plist';
  const shell = fs.readFileSync(path.join(__dirname,'ruijie-scope.sh'),'utf8')
    .replace('__UID__',String(uid)).replace('__LEASE__',lease);
  const xml = shell.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');
  const plist = '<plist version="1.0"><dict><key>Label</key><string>'+label+'</string>'+
    '<key>ProgramArguments</key><array><string>/bin/sh</string><string>-c</string><string>'+xml+'</string></array>'+
    '<key>StartInterval</key><integer>6</integer><key>RunAtLoad</key><true/>'+
    '<key>WatchPaths</key><array><string>'+lease+'</string></array><key>ThrottleInterval</key><integer>2</integer></dict></plist>';
  return {label,lease,file,shell,plist,ledger:'/var/run/'+label};
}

function configure(root, install) {
  const d=definition(root);
  const exists=fs.existsSync(d.file);
  if (exists) {
    const attr=fs.lstatSync(d.file);
    if (!attr.isFile() || attr.uid!==0 || (attr.mode & 0o022) || fs.readFileSync(d.file,'utf8')!==d.plist)
      throw Error('系统助手文件存在且内容不同，请用原版本卸载后重试');
  }
  if (install === exists) return;
  const quote = s => "'"+s.replaceAll("'","'\\''")+"'";
  const script = install ? [
    'set -eu','umask 022','set -C','test ! -e '+d.file,
    "printf '%s' "+quote(d.plist)+' > '+d.file,
    '/usr/bin/plutil -lint '+d.file+' >/dev/null && /bin/launchctl bootstrap system '+d.file+
      ' || { /bin/rm -f '+d.file+'; exit 1; }'
  ] : [
    'set -eu','/bin/launchctl bootout system/'+d.label+' 2>/dev/null || ! /bin/launchctl print system/'+d.label+' >/dev/null 2>&1',
    '/bin/sh -c '+quote(d.shell)+' helper remove','/bin/rm -f '+d.file
  ];
  const prompt=install?'为 Multi VPN 安装受限系统助手。锐捷全隧道连接时，仅维护物理网卡的四条作用域路由。':'移除 Multi VPN 系统助手及其拥有的作用域路由。';
  const code='do shell script "'+script.join('\n').replaceAll('\\','\\\\').replaceAll('"','\\"')+
    '" with prompt "'+prompt+'" with administrator privileges';
  const r=cp.spawnSync('/usr/bin/osascript',['-e',code],{timeout:150000,encoding:'utf8'});
  if(r.status!==0) throw Error('系统助手操作未完成，检查管理员授权和 launchd 状态');
}

function ready(root, link) {
  const {ledger}=definition(root);
  try {
    const st=fs.lstatSync(ledger);
    if (!st.isFile() || st.uid!==0 || (st.mode&0o022) || st.size>1024) return false;
    const rows=new Set(fs.readFileSync(ledger,'utf8').trim().split('\n'));
    return [0,64,128,192].every(n=>rows.has(link.device+' '+link.gateway+' '+n+'.0.0.0/2'));
  } catch {return false;}
}

module.exports={definition,configure,ready};

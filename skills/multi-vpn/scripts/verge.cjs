'use strict';
// Local Verge control only. Never modify a profile or load another skill's code.
const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const http=require('node:http'),cp=require('node:child_process');
const service=require('./verge-service.cjs');
const run=(bin,args)=>cp.execFileSync(bin,args,{encoding:'utf8',timeout:1800,stdio:['ignore','pipe','pipe']});
const read=file=>require('yaml').parse(fs.readFileSync(file,'utf8'));

function activeRoot(exec=run) {
  const apps=exec('/bin/ps',['-axo','comm=']).split('\n').map(s=>s.trim()).filter(s=>
    /\/(Clash Verge(?: Rev)?|FlClash|Clash)\.app\/Contents\/(MacOS\/(clash-verge|FlClash|Clash)|PlugIns\/ClashmacOSExtension\.appex\/Contents\/MacOS\/ClashmacOSExtension)$/.test(s));
  if(apps.length!==1||!apps[0].endsWith('/MacOS/clash-verge'))throw Error('Expected one running Verge');
  const plist=path.resolve(path.dirname(apps[0]),'../Info.plist');
  const id=exec('/usr/libexec/PlistBuddy',['-c','Print :CFBundleIdentifier',plist]).trim();
  if(!/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i.test(id))throw Error('Unknown Verge bundle');
  return fs.realpathSync(path.join(os.homedir(),'Library/Application Support',id));
}

function systemPort(text) {
  const field=name=>text.match(new RegExp('^\\s*'+name+' : (\\S+)\\s*$','m'))?.[1];
  const port=Number(field('HTTPPort'));
  return Number.isInteger(port)&&port>0&&port<=65535&&['HTTP','HTTPS'].every(key=>
    field(key+'Enable')==='1'&&Number(field(key+'Port'))===port&&
    ['127.0.0.1','localhost','::1'].includes(field(key+'Proxy'))) ? port : null;
}

function endpoint(config,verifiedSocket) {
  if(verifiedSocket)return {socketPath:verifiedSocket};
  const socket=config['external-controller-unix'];
  if(socket&&path.isAbsolute(socket)&&fs.existsSync(socket)){
    const stat=fs.lstatSync(socket);
    if(stat.isSocket()&&stat.uid===process.getuid())return {socketPath:socket};
  }
  const match=/^(127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|\[::\]):(\d+)$/.exec(config['external-controller']);
  if(!match||!Number(match[2])||Number(match[2])>65535||!config.secret)throw Error('Private local controller required');
  return {host:match[1].startsWith('[')?'::1':'127.0.0.1',port:Number(match[2])};
}

function request(target,secret,config,patch=false) {
  return new Promise((resolve,reject)=>{
    const payload=config?JSON.stringify(patch?config:{payload:JSON.stringify(config)}):null;
    const headers=secret?{Authorization:'Bearer '+secret}:{};
    if(payload)headers['Content-Type']='application/json';
    const req=http.request({...target,agent:false,headers,method:patch?'PATCH':payload?'PUT':'GET',
      path:payload&&!patch?'/configs?force=false':'/configs'},res=>{
      let body='';
      res.setEncoding('utf8');
      res.on('data',chunk=>{body+=chunk;if(body.length>2097152)req.destroy(Error('Oversize response'));});
      res.on('error',reject);
      res.on('end',()=>{
        if(res.statusCode<200||res.statusCode>=300)return reject(Error('Verge controller HTTP '+res.statusCode));
        try{resolve(payload?undefined:JSON.parse(body));}catch{reject(Error('Invalid controller response'));}
      });
    });
    const timer=setTimeout(()=>req.destroy(Error('Verge controller timeout')),2400);
    req.once('close',()=>clearTimeout(timer));
    req.on('error',reject);
    req.end(payload);
  });
}

function controller({locate=activeRoot,socket=service.socketPath}={}) {
  const root=locate();
  const file=path.join(root,'clash-verge.yaml'),base=path.join(root,'config.yaml');
  const config=read(file);
  const settings={...(fs.existsSync(base)?read(base):{}),...config};
  const target=endpoint(settings,socket());
  const inspect=()=>request(target,settings.secret);
  const send=async (next,patch)=>{
    if(locate()!==root||JSON.stringify(read(file))!==JSON.stringify(config)||
       JSON.stringify({...(fs.existsSync(base)?read(base):{}),...config})!==JSON.stringify(settings)||
       JSON.stringify(endpoint(settings,socket()))!==JSON.stringify(target))
      throw Error('Verge changed during apply');
    await request(target,settings.secret,next,patch);
  };
  return {ctx:{root,config},inspect,reload:next=>send(next,false),toggle:enable=>send({tun:{enable}},true)};
}

module.exports={controller,activeRoot,endpoint,systemPort};

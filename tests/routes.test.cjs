'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const n = require('../skills/multi-vpn/scripts/network.cjs');

test('prefix overlap only considers competing VPN routes',()=>{
  const devices = {a:{device:'utun1'},b:{device:'utun2'}};
  const routes = [
    'default 0.0.0.0 UG utun1',
    '10.4/16 10.0.0.1 UG utun1',
    '10.4.5/24 10.0.0.2 UG utun2',
    '10/8 10.0.0.3 UG utun9',
    '172.30/16 10.0.0.4 UG utun2'
  ].join('\n');
  assert.deepEqual(n.overlaps(devices,()=>routes),['10.4/16 (utun1) / 10.4.5/24 (utun2)']);
});

test('system resolver checks every address including IPv6',()=>{
  const result=n.routes('app.corp.example',(file,args)=>{
    if (file.endsWith('dscacheutil')) return 'ip_address: 10.1.2.3\nipv6_address: fd00::1\n';
    return 'interface: '+(args.includes('-inet6')?'utun4':'utun5');
  });
  assert.deepEqual(result,[{ip:'10.1.2.3',device:'utun5'},{ip:'fd00::1',device:'utun4'}]);
});

test('diagnostics reject credentials and paths',()=>{
  for (const url of ['https://user:password@corp.example','http://corp.example/path','file:///tmp/config'])
    assert.throws(()=>n.origin(url));
});

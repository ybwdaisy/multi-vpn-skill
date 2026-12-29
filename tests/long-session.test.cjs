'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const {tunnelblick} = require('../skills/multi-vpn/scripts/route-binding.cjs');

const good = '100.0 8 MANAGEMENT: >STATE:100,CONNECTED,SUCCESS,10.0.1.2,,,\n';
const noise = '12.3 8 MANAGEMENT: >BYTECOUNT:1200,1201\n';
const tail = noise.repeat(5000);
const links = {utun1:[{address:'10.0.1.2'}], utun2:[{address:'10.0.1.9'}]};
const log = '/Library/Application Support/Tunnelblick/Logs/example.openvpn.log';
const command = file => file.endsWith('pgrep') ? '42' :
  '0 /Applications/Tunnelblick.app/Contents/Resources/openvpn/openvpn-2.6/openvpn --daemon --log-append '+log+' --cd /tmp';

// Exercise the public discovery path without creating a real root-owned VPN log.
function fixture(t) {
  let bytes, extra, closed;
  const fd = 42;
  t.mock.method(fs, 'openSync', (file, flags) => {
    assert.equal(file, log);
    assert.ok(flags & fs.constants.O_NOFOLLOW);
    return fd;
  });
  t.mock.method(fs, 'fstatSync', () => ({
    isFile:() => true, uid:0, mode:0o644, size:bytes.length + extra
  }));
  t.mock.method(fs, 'readSync', (_, buffer, offset, length, position) =>
    bytes.copy(buffer, offset, position, position + length));
  t.mock.method(fs, 'closeSync', file => { closed = file; });
  return (text, missing = 0) => {
    bytes = Buffer.from(text);
    extra = missing;
    closed = null;
    const result = tunnelblick(command, links);
    assert.equal(closed, fd);
    assert.equal(result.length, 1);
    return result[0];
  };
}

test('long sessions keep their interface after several blocks of traffic logs', t => {
  const read = fixture(t);
  assert.equal(read(good+tail+'中文\n'+tail), 'utun1');
  assert.equal(read(noise.repeat(200)+good+tail+tail), 'utun1');
});

test('a state line can straddle the 96 KiB boundary at any byte', t => {
  const read = fixture(t);
  for (let i = 0; i <= good.length; i++) {
    const padding = tail.slice(0, 96 * 1024 - i);
    assert.equal(read(good+padding), 'utun1');
    assert.equal(read(noise+good+padding), 'utun1');
  }
});

test('a later disconnect, restart or malformed state invalidates the earlier address', t => {
  const read = fixture(t);
  for (const row of [
    'MANAGEMENT: >STATE:101,EXITING,,,,', 'MANAGEMENT: >STATE:102,RECONNECTING,',
    'MANAGEMENT: >STATE:10', 'MANAGEMENT: >STATE:102,CONNECTED,SUCCESS,10.0.1.',
    'OpenVPN 2.6.0', 'SIGTERM[hard,]'
  ]) assert.equal(read(good+tail+'101 8 '+row+'\n'+tail), null);
  assert.equal(read(good+tail+good.replace('1.2,','1.9,')+tail), 'utun2');
});

test('empty, missing, truncated or short reads fail closed', t => {
  const read = fixture(t);
  for (const entry of ['', tail, good+'103 8 MANAGEMENT: >STATE:103,CONNECTED,SUCCESS,10.0.1.3'])
    assert.equal(read(entry), null);
  assert.equal(read(good, 2), null);
});

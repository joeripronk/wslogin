'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const WebSocket = require('ws');

// run: node test-termd-collector.js
// the snapshot collectors must follow live frames landing during the settle
// window: the playback collector keeps binary chunks byte-exact (the b64
// channel's bytes used to be parsed and dropped, so the snapshot missed them)
// and both collectors must report a resize that lands during the window

const TERMD = path.join(__dirname, 'termd', 'termd.js');

function waitFor(cond, timeoutMs) {
  return new Promise(function (resolve, reject) {
    var deadline = Date.now() + timeoutMs;
    var tick = function () {
      if (cond()) return resolve();
      if (Date.now() > deadline) return reject(new Error('timed out waiting for condition'));
      setTimeout(tick, 50);
    };
    tick();
  });
}

async function run() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'termd-collector-test-'));
  const playback = require('./playback.js');
  const bridge = require('./termd-bridge.js');
  bridge.init({ termdBase: dir });

  var child = spawn(process.execPath, [TERMD, 'session', '80', '24'], {
    detached: true, stdio: 'ignore',
    env: Object.assign({}, process.env, { TERMD_DIR: dir, TERMD_LOG: path.join(dir, 'log.jsonl'), TERMD_COOKIE: 'col' })
  });
  await waitFor(function () { return fs.readdirSync(dir).some(function (f) { return f.endsWith('.sock'); }); }, 5000);
  var id = fs.readdirSync(dir).find(function (f) { return f.endsWith('.sock'); }).slice(0, -5);
  var sock = path.join(dir, id + '.sock');

  // the owner keeps the stream producing invalid bytes so b64 frames keep
  // landing while each collector settles
  var owner = new WebSocket('ws+unix://' + sock);
  await new Promise(function (r) { owner.on('open', r); });
  owner.send('\x00' + JSON.stringify({ cmd: 'attach' }));
  await new Promise(function (r) { setTimeout(r, 300); });
  owner.send('\x01while :; do printf \'a\\377b\\r\\n\'; sleep 0.1; done & sleep 30\n');
  await new Promise(function (r) { setTimeout(r, 500); });

  // playback collector: binary chunks landing after the snapshot must be
  // kept, and a resize during the window must update the geometry
  var p = await new Promise(function (resolve) {
    playback.termdLiveSnapshot(sock, function (snap) { resolve(snap); });
    setTimeout(function () { owner.send('\x00' + JSON.stringify({ cmd: 'resize', cols: 40, rows: 10 })); }, 500);
  });
  assert.ok(p, 'playback collector produced a snapshot');
  assert.ok(Buffer.isBuffer(p.serialized), 'the playback collector emits bytes');
  assert.ok(p.serialized.includes(0xff), 'binary chunks landing during the window are kept');
  assert.deepEqual({ cols: p.cols, rows: p.rows }, { cols: 40, rows: 10 }, 'the resize during the window is reported');

  // bridge collector: the string contract to the browser picker cannot carry
  // raw bytes, so only the geometry is testable here
  var b = await new Promise(function (resolve) {
    bridge.termdSnapshot('', id, function (snap) { resolve(snap); });
    setTimeout(function () { owner.send('\x00' + JSON.stringify({ cmd: 'resize', cols: 60, rows: 12 })); }, 500);
  });
  assert.ok(b, 'bridge collector produced a snapshot');
  assert.equal(typeof b.serialized, 'string', 'the bridge collector keeps the string contract');
  assert.deepEqual({ cols: b.cols, rows: b.rows }, { cols: 60, rows: 12 }, 'the resize during the window is reported');

  owner.close();
  child.kill('SIGTERM');
  await waitFor(function () { return !fs.existsSync(sock); }, 5000);
  fs.rmSync(dir, { recursive: true, force: true });
  console.log('test-termd-collector: all assertions passed');
}

run().catch(function (e) { console.error(e); process.exit(1); });
process.on('uncaughtException', function (e) { console.error(e); process.exit(1); });

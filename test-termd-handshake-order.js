'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const WebSocket = require('ws');

// run: node test-termd-handshake-order.js
// the attached/resize handshake must report a resize that landed during the
// snapshot hold: the model resizes at once, so a handshake geometry taken
// before the hold drains (or a peek right after hold(), when the backlog is
// always empty) shows the client the old geometry until the queued resize
// frame lands after the repaint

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

function connect(sockPath) {
  return new Promise(function (resolve, reject) {
    var ws = new WebSocket('ws+unix://' + sockPath);
    ws.frames = [];
    ws.on('open', function () { resolve(ws); });
    ws.on('error', reject);
    ws.on('message', function (raw) {
      var m = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
      var kind = String.fromCharCode(m[0]);
      var body = m.slice(1).toString('utf8');
      if (kind === '\x00') {
        try { ws.frames.push({ json: JSON.parse(body) }); } catch (e) {}
      } else {
        ws.frames.push({ data: body });
      }
    });
  });
}

async function run() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'termd-handshake-test-'));
  var child = spawn(process.execPath, [TERMD, 'session', '80', '24'], {
    detached: true, stdio: 'ignore',
    env: Object.assign({}, process.env, { TERMD_DIR: dir, TERMD_LOG: path.join(dir, 'log.jsonl'), TERMD_COOKIE: 'cho' })
  });
  await waitFor(function () { return fs.readdirSync(dir).some(function (f) { return f.endsWith('.sock'); }); }, 5000);
  var sock = path.join(dir, fs.readdirSync(dir).find(function (f) { return f.endsWith('.sock'); }));

  // owner floods the model queue so the snapshot barrier actually waits
  var a = await connect(sock);
  a.send('\x00' + JSON.stringify({ cmd: 'attach' }));
  await waitFor(function () { return a.frames.length > 0; }, 5000);
  a.send('\x01head -c 33554432 /dev/zero | tr \\0 x > /dev/tty & sleep 3\n');
  await new Promise(function (r) { setTimeout(r, 300); });

  // the viewer attaches while the flood keeps the model queue busy, and the
  // owner's resize lands in the viewer's gate backlog during the hold: the
  // resize must come from the owner (the daemon only honors owner resizes)
  // and must arrive in the same burst as the attach, while the barrier is
  // still waiting for the queue to drain
  var b = await connect(sock);
  b.send('\x00' + JSON.stringify({ cmd: 'attach', view: true }));
  a.send('\x00' + JSON.stringify({ cmd: 'resize', cols: 40, rows: 10 }));
  await waitFor(function () { return b.frames.length >= 3; }, 10000);
  await new Promise(function (r) { setTimeout(r, 1000); });

  var jsons = b.frames.filter(function (f) { return f.json; });
  assert.equal(jsons[0].json.cmd, 'attached');
  assert.deepEqual({ cols: jsons[0].json.cols, rows: jsons[0].json.rows }, { cols: 40, rows: 10 },
    'the handshake reports the geometry that landed during the hold');
  assert.equal(jsons[1].json.cmd, 'resize');
  assert.deepEqual({ cols: jsons[1].json.cols, rows: jsons[1].json.rows }, { cols: 40, rows: 10 });
  var firstData = b.frames.findIndex(function (f) { return f.data !== undefined; });
  assert.ok(firstData > 1, 'the snapshot comes after the handshake');
  var resizeAfter = -1;
  for (var i = firstData; i < b.frames.length; i++) {
    if (b.frames[i].json && b.frames[i].json.cmd === 'resize') { resizeAfter = i; break; }
  }
  assert.ok(resizeAfter > firstData, 'the queued resize frame is resent after the snapshot');

  a.close();
  b.close();
  child.kill('SIGTERM');
  await waitFor(function () { return !fs.existsSync(sock); }, 5000);
  fs.rmSync(dir, { recursive: true, force: true });
  console.log('test-termd-handshake-order: all assertions passed');
}

run().catch(function (e) { console.error(e); process.exit(1); });
process.on('uncaughtException', function (e) { console.error(e); process.exit(1); });

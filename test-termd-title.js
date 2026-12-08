'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const WebSocket = require('ws');

const TERMD = path.join(__dirname, 'termd', 'termd.js');

function sleep(ms) { return new Promise(function(resolve) { setTimeout(resolve, ms); }); }

async function waitFor(cond, timeoutMs) {
  var deadline = Date.now() + timeoutMs;
  while (!cond()) {
    if (Date.now() > deadline) throw new Error('timed out');
    await sleep(50);
  }
}

async function connect(sock) {
  var ws = new WebSocket('ws+unix://' + sock);
  await new Promise(function(resolve, reject) { ws.on('open', resolve); ws.on('error', reject); });
  return ws;
}

async function run() {
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'termd-title-test-'));
  var child = spawn(process.execPath, [TERMD, 'session', '80', '24'], {
    detached: true, stdio: 'ignore',
    env: Object.assign({}, process.env, { TERMD_DIR: dir, TERMD_LOG: path.join(dir, 'log'), TERMD_COOKIE: 'title' })
  });
  var sock = null;
  try {
    await waitFor(function() {
      var f = fs.readdirSync(dir).find(function(name) { return name.endsWith('.sock'); });
      if (f) sock = path.join(dir, f);
      return !!sock;
    }, 5000);
    var owner = await connect(sock);
    owner.send('\x00' + JSON.stringify({ cmd: 'attach' }));
    await sleep(300);
    owner.send('\x01printf \'\\033]0;Hello Title\\a\'; sleep 1\r');
    await sleep(250);
    var viewer = await connect(sock);
    var snapshot = null;
    viewer.on('message', function(raw) {
      var m = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
      if (m[0] === 1 && snapshot === null) snapshot = m.slice(1).toString('utf8');
    });
    viewer.send('\x00' + JSON.stringify({ cmd: 'attach', view: true }));
    await waitFor(function() { return snapshot !== null; }, 5000);
    assert.ok(snapshot.includes('\x1b]0;Hello Title\x07'), 'snapshot replays current title');
    owner.close(); viewer.close();
    console.log('test-termd-title: all assertions passed');
  } finally {
    child.kill('SIGTERM');
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

run().catch(function(e) { console.error(e); process.exit(1); });

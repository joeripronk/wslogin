'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

// run: node test-termd-bridge-b64.js
// the bridge link relays the daemon's b64 frames (every non-utf8 pty chunk)
// as raw data events; they used to be parsed and dropped, so binary output
// never reached the browser in termd mode. test that a chunk with an invalid
// byte now arrives at the link with its bytes intact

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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'termd-bridge-b64-test-'));
  const bridge = require('./termd-bridge.js');

  var regDir = path.join(dir, 'reg');
  fs.mkdirSync(path.join(regDir, 'self'), { recursive: true });
  var child = spawn(process.execPath, [TERMD, 'session', '80', '24'], {
    detached: true, stdio: 'ignore',
    env: Object.assign({}, process.env,
      { TERMD_DIR: path.join(regDir, 'self'), TERMD_LOG: path.join(dir, 'log.jsonl'), TERMD_COOKIE: 'cb64' })
  });
  child.on('exit', function () {
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch (e) {}
    console.log('test-termd-bridge-b64: all assertions passed');
  });

  bridge.init({ termdBase: regDir });
  await waitFor(function () { return fs.readdirSync(regDir + '/self').some(function (f) { return f.endsWith('.sock'); }); }, 5000);
  var id = fs.readdirSync(path.join(regDir, 'self')).find(function (f) { return f.endsWith('.sock'); }).slice(0, -5);

  var got = null;
  var sawData = false;
  var link = bridge.termdLink('self', id);
  link.on('data', function (buf) {
    sawData = true;
    if (buf.includes(0xff)) got = buf;
  });
  // link.write is silently dropped before the socket is open: wait until the
  // shell's own output has landed through the link
  await waitFor(function () { return sawData; }, 5000);
  link.write('printf \'a\\377b\\n\'\n');
  await waitFor(function () { return got !== null; }, 5000);
  // the chunk may carry more output the daemon merged with it (pty reads
  // coalesce); what matters is that the relayed event holds the shell's
  // exact bytes, invalid byte included, verbatim in the stream
  // (a utf8 coercion would have turned 0xff into U+FFFD here)
  assert.ok(got.includes(Buffer.from([0x61, 0xff, 0x62, 0x0d, 0x0a])),
    'the relayed data event carries the exact byte chunk the shell printed, got: ' + got.toString('hex'));

  link.close();
  child.kill('SIGTERM');
}

run().catch(function (e) { console.error(e); process.exit(1); });
process.on('uncaughtException', function (e) { console.error(e); process.exit(1); });

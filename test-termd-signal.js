'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

// run: node test-termd-signal.js

const TERMD = path.join(__dirname, 'termd', 'termd.js');

function alive(pid) {
  try { process.kill(pid, 0); return true; } catch (e) { return e.code !== 'ESRCH'; }
}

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

function startDaemon(regDir, logfile, cookie) {
  return new Promise(function (resolve, reject) {
    var child = spawn(process.execPath, [TERMD, 'session', '80', '24'], {
      detached: true, stdio: 'ignore',
      env: Object.assign({}, process.env, { TERMD_DIR: regDir, TERMD_LOG: logfile, TERMD_COOKIE: cookie })
    });
    child.on('error', reject);
    resolve(child.pid);
  });
}

// the daemon names its sock and meta after the session id (a uuid), not the
// cookie, so "present" means "some .sock and some .meta appeared"
function registryHas(regDir) {
  var files = fs.readdirSync(regDir);
  return files.some(function (f) { return f.endsWith('.sock'); }) &&
    files.some(function (f) { return f.endsWith('.meta'); });
}

async function run() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'termd-signal-test-'));
  const reg = path.join(dir, 'reg');
  fs.mkdirSync(reg);

  // SIGINT: the signal that previously had no handler and so skipped cleanup
  var regInt = path.join(dir, 'reg-int'); fs.mkdirSync(regInt);
  var pidInt = await startDaemon(regInt, path.join(dir, 'int.jsonl'), 'cint');
  await waitFor(function () { return registryHas(regInt); }, 5000);
  process.kill(pidInt, 'SIGINT');
  await waitFor(function () { return !alive(pidInt) && !registryHas(regInt); }, 3000);
  assert.ok(fs.readFileSync(path.join(dir, 'int.jsonl'), 'utf8').trim(), 'SIGINT daemon flushed its log');

  // SIGTERM: the control, the path that already cleaned up correctly
  var regTerm = path.join(dir, 'reg-term'); fs.mkdirSync(regTerm);
  var pidTerm = await startDaemon(regTerm, path.join(dir, 'term.jsonl'), 'cterm');
  await waitFor(function () { return registryHas(regTerm); }, 5000);
  process.kill(pidTerm, 'SIGTERM');
  await waitFor(function () { return !alive(pidTerm) && !registryHas(regTerm); }, 3000);
  assert.ok(fs.readFileSync(path.join(dir, 'term.jsonl'), 'utf8').trim(), 'SIGTERM daemon flushed its log');

  fs.rmSync(dir, { recursive: true, force: true });
  console.log('test-termd-signal: all assertions passed');
}

run().catch(function (e) { console.error(e); process.exit(1); });
process.on('uncaughtException', function (e) { console.error(e); process.exit(1); });

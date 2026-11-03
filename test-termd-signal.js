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

  // the daemon must write its c:3 exit record on the signal path too: the
  // kill leaves the record to the pty-exit handler, cleanup's process.exit
  // is synchronous and would otherwise end the daemon before the event fires
  function hasExitRecord(file) {
    try {
      return fs.readFileSync(file, 'utf8').split('\n').filter(Boolean)
        .some(function (l) { return JSON.parse(l).c === 3; });
    } catch (e) { return false; }
  }

  // SIGINT: the signal that previously had no handler and so skipped cleanup
  var regInt = path.join(dir, 'reg-int'); fs.mkdirSync(regInt);
  var pidInt = await startDaemon(regInt, path.join(dir, 'int.jsonl'), 'cint');
  await waitFor(function () { return registryHas(regInt); }, 5000);
  process.kill(pidInt, 'SIGINT');
  await waitFor(function () { return !alive(pidInt) && !registryHas(regInt); }, 3000);
  assert.ok(fs.readFileSync(path.join(dir, 'int.jsonl'), 'utf8').trim(), 'SIGINT daemon flushed its log');
  assert.ok(hasExitRecord(path.join(dir, 'int.jsonl')), 'SIGINT daemon wrote its c:3 exit record');

  // SIGTERM: the control, the path that already cleaned up correctly
  var regTerm = path.join(dir, 'reg-term'); fs.mkdirSync(regTerm);
  var pidTerm = await startDaemon(regTerm, path.join(dir, 'term.jsonl'), 'cterm');
  await waitFor(function () { return registryHas(regTerm); }, 5000);
  process.kill(pidTerm, 'SIGTERM');
  await waitFor(function () { return !alive(pidTerm) && !registryHas(regTerm); }, 3000);
  assert.ok(fs.readFileSync(path.join(dir, 'term.jsonl'), 'utf8').trim(), 'SIGTERM daemon flushed its log');
  assert.ok(hasExitRecord(path.join(dir, 'term.jsonl')), 'SIGTERM daemon wrote its c:3 exit record');

  fs.rmSync(dir, { recursive: true, force: true });
  console.log('test-termd-signal: all assertions passed');
}

run().catch(function (e) { console.error(e); process.exit(1); });
process.on('uncaughtException', function (e) { console.error(e); process.exit(1); });

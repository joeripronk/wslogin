'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const http = require('http');
const { spawn } = require('child_process');
const audit = require('./audit');
const { createUploader } = require('./uploader.js');

// run: node test-receiver-api.js

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'receiver-api-test-'));
const PORT = 39232;
const PORT_NOAUTH = 39233;
const HOST = 'testhost';
const SESSION = '2f1c0000-0000-4000-8000-000000000000';

const keys = crypto.generateKeyPairSync('ed25519');
const keyPath = path.join(dir, 'sign.pem');
fs.writeFileSync(keyPath,
  keys.privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
const keyid = audit.keyId(keys.publicKey.export({ format: 'pem', type: 'spki' }));

function makeConfig(port, dataDir2, auth) {
  const ini = [
    'receiver_port=' + port,
    'receiver_data_dir=' + dataDir2,
    'audit_require_signature=true',
    'audit_api=true',
    'playback_active_dir=' + path.join(dataDir2, 'active'),
    'playback_archive_dir=' + path.join(dataDir2, 'archive'),
    'playback_archive_template=archive/<hostname>/<username>/<session>.json'
  ];
  if (auth !== undefined) ini.push('playback_auth=' + auth);
  const file = path.join(dir, 'config-' + port + '.ini');
  fs.writeFileSync(file, ini.join('\n') + '\n');
  return file;
}

const dataDir = path.join(dir, 'data');
fs.mkdirSync(path.join(dataDir, HOST, 'pubkeys'), { recursive: true });
fs.writeFileSync(path.join(dataDir, HOST, 'pubkeys', keyid),
  keys.publicKey.export({ format: 'pem', type: 'spki' }));

const record = (t, d) => JSON.stringify({ t: t, d: d, c: 1 }) + '\n';
const file = path.join(dir, SESSION + '.json');

const uploader = createUploader({
  upload_enabled: true,
  upload_url: 'ws://127.0.0.1:' + PORT,
  upload_hostname: HOST,
  audit_enabled: true,
  audit_sign_key: keyPath
}, { baseDir: __dirname });

function get(port, urlPath, code) {
  return new Promise(function (resolve, reject) {
    http.get('http://127.0.0.1:' + port + urlPath, function (res) {
      let body = '';
      res.on('data', function (d) { body += d; });
      res.on('end', function () {
        resolve({ status: res.statusCode, body: body, headers: res.headers });
      });
    }).on('error', reject);
  }).then(function (r) {
    assert.strictEqual(r.status, code, 'GET ' + urlPath + ' status');
    return r;
  });
}

function json(port, urlPath) {
  return get(port, urlPath, 200).then(function (r) { return JSON.parse(r.body); });
}

function waitLedger(count) {
  const t0 = Date.now();
  return new Promise(function (resolve, reject) {
    (function poll() {
      let rows = [];
      try {
        rows = fs.readFileSync(path.join(dataDir, HOST, 'ledger.jsonl'), 'utf8')
          .split('\n').filter(Boolean);
      } catch (error) {}
      if (rows.length >= count) return resolve();
      if (Date.now() - t0 > 8000) return reject(new Error('ledger timeout'));
      setTimeout(poll, 100);
    })();
  });
}

function upload(fileArg, sessionArg) {
  fileArg = fileArg || file;
  sessionArg = sessionArg || SESSION;
  return new Promise(function (resolve, reject) {
    uploader.upload_log('joeri', sessionArg, fileArg, false, null,
      function (f, success) {
        if (success) resolve(); else reject(new Error('upload failed'));
      });
  });
}

function startReceiver(port, configPath) {
  return new Promise(function (resolve) {
    const child = spawn(process.execPath, ['receiver.js'], {
      cwd: __dirname,
      env: Object.assign({}, process.env, { WSLOGIN_CONFIG: configPath })
    });
    child.stderr.on('data', function (d) { console.error('[receiver] ' + d); });
    child.stdout.on('data', function (d) {
      if (String(d).includes('listening')) resolve(child);
    });
  });
}

async function run() {
  const receiver = await startReceiver(PORT, makeConfig(PORT, dataDir, 'false'));
  const receiver2 = await startReceiver(PORT_NOAUTH, makeConfig(PORT_NOAUTH,
    path.join(dir, 'data2')));

  fs.writeFileSync(file, record(1761177600, 'one'));
  await upload();
  fs.appendFileSync(file, record(1761177660, 'two'));
  await upload();
  fs.writeFileSync(file, record(1761177600, 'uno') + record(1761177660, 'two'));
  await upload();
  await waitLedger(3);

  const SESSION2 = '3f000000-0000-4000-8000-000000000000';
  const file2 = path.join(dir, SESSION2 + '.json');
  fs.writeFileSync(file2, record(1761177800, 'clean'));
  await upload(file2, SESSION2);
  await waitLedger(4);

  let r = await json(PORT, '/api/accounting/sessions?hostname=' + HOST);
  assert.strictEqual(r.total, 2, 'two sessions');
  const s = r.items.find(function (i) { return i.session === SESSION; });
  assert.strictEqual(s.username, 'joeri');
  assert.strictEqual(s.status, 'forked', 'status');
  assert.strictEqual(s.verified, true, 'verified');
  assert.strictEqual(s.snapshots, 3, 'snapshot count');
  assert.strictEqual(s.start, 1761177600, 'start from first record t');
  assert.strictEqual(s.duration_seconds, 60, 'duration to last record');
  assert.strictEqual(s.final_sha256,
    crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex'),
    'final sha256');
  const s2 = r.items.find(function (i) { return i.session === SESSION2; });
  assert.strictEqual(s2.status, 'clean', 'clean session status');
  assert.strictEqual(s2.verified, true, 'clean session verified');

  r = await json(PORT, '/api/playback/sessions');
  const fe = r.sessions.find(function (i) { return i.session === SESSION; });
  assert.ok(fe, 'forked session listed');
  assert.strictEqual(fe.status, 'forked', 'playback status column');
  assert.strictEqual(fe.verified, true, 'playback verified column');
  assert.strictEqual(fe.audit.event, 'fork', 'banner event');
  assert.strictEqual(fe.audit.fork_offset, 66, 'banner fork offset');
  assert.ok(Number.isFinite(fe.audit.ts), 'banner event time');
  const ce = r.sessions.find(function (i) { return i.session === SESSION2; });
  assert.ok(ce, 'clean session listed');
  assert.strictEqual(ce.status, 'clean');
  assert.strictEqual(ce.verified, true);
  assert.strictEqual(ce.audit, null, 'no banner data for clean');

  r = await json(PORT, '/api/accounting/usage?group_by=host');
  assert.strictEqual(r.items.length, 1);
  assert.strictEqual(r.items[0].group, HOST);
  assert.strictEqual(r.items[0].sessions, 2);
  assert.strictEqual(r.items[0].total_minutes, 1);

  r = await json(PORT, '/api/accounting/usage?group_by=user');
  assert.strictEqual(r.items[0].group, 'joeri');

  r = await json(PORT, '/api/accounting/ledger?hostname=' + HOST
    + '&session=' + SESSION);
  assert.deepStrictEqual(r.items.map(function (row) { return row.event; }),
    ['accepted', 'append', 'fork'], 'chain order');

  r = await get(PORT, '/api/accounting/export?format=jsonl', 200);
  assert.strictEqual(r.body.split('\n').filter(Boolean).length, 4);
  r = await get(PORT, '/api/accounting/export?format=csv', 200);
  const csvLines = r.body.split('\n').filter(Boolean);
  assert.ok(csvLines[0].startsWith('ts,host,user,session,event,sigver'),
    'csv header');
  assert.strictEqual(csvLines.length, 5);

  r = await json(PORT, '/api/accounting/sessions?limit=1&offset=1');
  assert.strictEqual(r.total, 2);
  assert.strictEqual(r.items.length, 1, 'page two has one session');

  await get(PORT, '/api/accounting/nope', 404);
  await get(PORT, '/', 302); // playback is hosted on the audit server

  r = await get(PORT_NOAUTH, '/api/accounting/sessions', 401);
  assert.ok(JSON.parse(r.body).error, '401 without login');

  uploader.close();
  receiver.kill();
  receiver2.kill();
  fs.rmSync(dir, { recursive: true, force: true });
  console.log('test-receiver-api: all steps passed');
}

run().catch(function (error) {
  console.error('FAIL ' + error.message);
  process.exit(1);
});

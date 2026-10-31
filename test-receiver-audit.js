'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { spawn } = require('child_process');
const audit = require('./audit');
const { createUploader } = require('./uploader.js');

// run: node test-receiver-audit.js

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'receiver-audit-test-'));
const dataDir = path.join(dir, 'data');
const PORT = 39231;
const HOST = 'testhost';
const SESSION = '2f1c0000-0000-4000-8000-000000000000';
const alertMarker = path.join(dir, 'alerted');

const keys = crypto.generateKeyPairSync('ed25519');
const keyPath = path.join(dir, 'sign.pem');
fs.writeFileSync(keyPath,
  keys.privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
const keyid = audit.keyId(keys.publicKey.export({ format: 'pem', type: 'spki' }));

fs.writeFileSync(path.join(dir, 'config.ini'), [
  'receiver_port=' + PORT,
  'receiver_data_dir=' + dataDir,
  'audit_require_signature=true',
  'audit_alert_command=touch "' + alertMarker + '"'
].join('\n') + '\n');

fs.mkdirSync(path.join(dataDir, HOST, 'pubkeys'), { recursive: true });
fs.writeFileSync(path.join(dataDir, HOST, 'pubkeys', keyid),
  keys.publicKey.export({ format: 'pem', type: 'spki' }));

const file = path.join(dir, SESSION + '.json');
const record = (t, d) => ({ t: t, d: d, c: 1 });
fs.writeFileSync(file, JSON.stringify(record(1761177600, 'one')) + '\n');

function ledger() {
  try {
    return fs.readFileSync(path.join(dataDir, HOST, 'ledger.jsonl'), 'utf8')
      .split('\n').filter(Boolean).map(JSON.parse);
  } catch (error) {
    return [];
  }
}

function waitFor(cond, done) {
  var t0 = Date.now();
  (function poll() {
    if (cond(ledger())) return done();
    if (Date.now() - t0 > 8000) {
      return done(new Error('timeout, ledger=' + JSON.stringify(ledger())));
    }
    setTimeout(poll, 100);
  })();
}

const signedUploader = createUploader({
  upload_enabled: true,
  upload_url: 'ws://127.0.0.1:' + PORT,
  upload_hostname: HOST,
  audit_enabled: true,
  audit_sign_key: keyPath
}, { baseDir: __dirname });

const unsignedUploader = createUploader({
  upload_enabled: true,
  upload_url: 'ws://127.0.0.1:' + PORT,
  upload_hostname: HOST
}, { baseDir: __dirname });

var receiver = null;
var failures = [];

function step(name, fn) {
  return function (next) {
    console.log('step: ' + name);
    fn(function (error) {
      if (error) failures.push(name + ': ' + error.message);
      next();
    });
  };
}

function run() {
  var steps = [
    step('signed full upload accepted', function (done) {
      signedUploader.upload_log('joeri', SESSION, file, false, null,
        function (f, success) {
          assert.ok(success, 'signed upload succeeded');
          done();
        });
    }),
    step('ledger records the accepted node', function (done) {
      waitFor(function (rows) {
        return rows.length === 1 && rows[0].event === 'accepted'
          && rows[0].verified === true && rows[0].prev === null;
      }, done);
    }),
    step('append extends the chain', function (done) {
      fs.appendFileSync(file, JSON.stringify(record(1761177660, 'two')) + '\n');
      signedUploader.upload_log('joeri', SESSION, file, false, null,
        function (f, success) {
          assert.ok(success, 'append upload succeeded');
          done();
        });
    }),
    step('ledger records the append with prev', function (done) {
      waitFor(function (rows) {
        return rows.length === 2 && rows[1].event === 'append'
          && rows[1].offset === rows[0].size;
      }, done);
    }),
    step('tampered prefix re-uploads in full', function (done) {
      fs.writeFileSync(file, JSON.stringify(record(1761177600, 'uno')) + '\n'
        + JSON.stringify(record(1761177660, 'two')) + '\n');
      signedUploader.upload_log('joeri', SESSION, file, false, null,
        function (f, success) {
          assert.ok(success, 'tampered upload succeeded');
          done();
        });
    }),
    step('ledger records the fork and the alert fired', function (done) {
      waitFor(function (rows) {
        return rows.length === 3 && rows[2].event === 'fork'
          && rows[2].fork_offset === rows[1].size;
      }, function (error) {
        if (error) return done(error);
        var t0 = Date.now(); // the alert command runs fire-and-forget
        (function poll() {
          if (fs.existsSync(alertMarker)) return done();
          if (Date.now() - t0 > 3000) {
            return done(new Error('alert command did not run on fork'));
          }
          setTimeout(poll, 100);
        })();
      });
    }),
    step('deletion tombstones in the ledger', function (done) {
      fs.rmSync(file);
      assert.ok(signedUploader.session_gone('joeri', SESSION), 'gone sent');
      waitFor(function (rows) {
        return rows.length === 4 && rows[3].event === 'deleted';
      }, done);
    }),
    step('unsigned upload rejected by require_signature', function (done) {
      fs.writeFileSync(file, JSON.stringify(record(1761177720, 'four')) + '\n');
      unsignedUploader.upload_log('joeri', SESSION, file, false, null,
        function (f, success) {
          assert.ok(!success, 'unsigned upload was rejected');
          done();
        });
    })
  ];

  var i = 0;
  (function next() {
    if (i >= steps.length) return finish();
    steps[i++](next);
  })();
}

function finish() {
  signedUploader.close();
  unsignedUploader.close();
  if (receiver) receiver.kill();
  fs.rmSync(dir, { recursive: true, force: true });
  if (failures.length > 0) {
    failures.forEach(function (f) { console.error('FAIL ' + f); });
    process.exit(1);
  }
  console.log('test-receiver-audit: all steps passed');
}

receiver = spawn(process.execPath, ['receiver.js'], {
  cwd: __dirname,
  env: Object.assign({}, process.env, { WSLOGIN_CONFIG: path.join(dir, 'config.ini') })
});
receiver.stdout.on('data', function (d) {
  if (String(d).includes('listening')) run();
});
receiver.stderr.on('data', function (d) { console.error('[receiver] ' + d); });
receiver.on('exit', function (code) {
  if (code !== 0 && code !== null) {
    console.error('receiver exited with ' + code);
    process.exit(1);
  }
});
setTimeout(function () {
  failures.push('receiver did not start');
  finish();
}, 10000).unref();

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
const SESSION2 = '2f1c0000-0000-4000-8000-000000000001';
const SESSION3 = '2f1c0000-0000-4000-8000-000000000002';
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
const file2 = path.join(dir, SESSION2 + '.json');
const file3 = path.join(dir, SESSION3 + '.json');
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

function ledgerFor(session) {
  return ledger().filter(function (r) { return r.session === session; });
}
function canonicalOfRow(row) {
  return {sigver: row.sigver, hostname: row.host, username: row.user,
    session: row.session, kind: row.kind, size: row.size, sha256: row.sha256,
    offset: row.offset, startdate: row.startdate, finished: row.finished,
    prev: row.prev};
}
function digestOfRow(row) {
  return audit.nodeDigest(canonicalOfRow(row));
}
function noAlert(done) {
  return function (error) {
    if (error) return done(error);
    var t0 = Date.now();
    (function poll() {
      if (Date.now() - t0 > 2000) return done();
      if (fs.existsSync(alertMarker)) {
        return done(new Error('alert fired: chain mismatched'));
      }
      setTimeout(poll, 200);
    })();
  };
}
function settle(ms, done) {
  setTimeout(done, ms);
}
function restartReceiver(done) {
  receiver.on('exit', function () {
    startReceiver(done);
  });
  receiver.kill();
}
function uploadTo(uploader, session, file, done) {
  uploader.upload_log('joeri', session, file, false, null, function (f, success) {
    assert.ok(success, 'upload to ' + session + ' succeeded');
    done();
  });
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
var started = false;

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
  started = true;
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
    }),
    step('restart rebuilds heads; a pure in-sync confirm does not fork the chain', function (done) {
      fs.writeFileSync(file2, JSON.stringify(record(1761178000, 'a1')) + '\n');
      uploadTo(signedUploader, SESSION2, file2, function () {
        fs.appendFileSync(file2, JSON.stringify(record(1761178060, 'a2')) + '\n');
        uploadTo(signedUploader, SESSION2, file2, function () {
          waitFor(function (rows) {
            var r = rows.filter(function (x) { return x.session === SESSION2; });
            return r.length === 2 && r[0].event === 'accepted'
              && r[1].event === 'append';
          }, function (error) {
            if (error) return done(error);
            restartReceiver(function () {
              settle(1500, function () { // the uploader reconnects
                uploadTo(signedUploader, SESSION2, file2, function () {
                  // in-sync confirm: no row and no head move on either side
                  if (fs.existsSync(alertMarker)) fs.rmSync(alertMarker);
                  fs.appendFileSync(file2, JSON.stringify(record(1761178120, 'a3')) + '\n');
                  uploadTo(signedUploader, SESSION2, file2, function () {
                    waitFor(function (rows) {
                      var r = rows.filter(function (x) {
                        return x.session === SESSION2;
                      });
                      return r.length === 3 && r[2].event === 'append'
                        && r[2].prev === digestOfRow(r[1]);
                    }, noAlert(done));
                  });
                });
              });
            });
          });
        });
      });
    }),
    step('shrink row does not move the rebuilt head', function (done) {
      fs.writeFileSync(file3, JSON.stringify(record(1761178200, 'c1')) + '\n');
      uploadTo(signedUploader, SESSION3, file3, function () {
        waitFor(function (rows) {
          var r = rows.filter(function (x) { return x.session === SESSION3; });
          return r.length === 1 && r[0].event === 'accepted';
        }, function (error) {
          if (error) return done(error);
          var row1 = ledgerFor(SESSION3)[0];
          var synthetic = {
            ts: Math.floor(Date.now() / 1000), host: HOST, user: 'joeri',
            session: SESSION3, event: 'shrink', sigver: row1.sigver,
            kind: row1.kind, size: 10, sha256: 'f'.repeat(64), offset: 100,
            startdate: row1.startdate, finished: false,
            prev: digestOfRow(row1), sig: row1.sig, verified: true
          };
          fs.appendFileSync(path.join(dataDir, HOST, 'ledger.jsonl'),
            JSON.stringify(synthetic) + '\n');
          restartReceiver(function () {
            settle(1500, function () { // the uploader reconnects
              fs.appendFileSync(file3, JSON.stringify(record(1761178260, 'c2')) + '\n');
              uploadTo(signedUploader, SESSION3, file3, function () {
                // the replace path records a fork (its alert is expected);
                // the point is that no chain_mismatch precedes it
                waitFor(function (rows) {
                  var r = rows.filter(function (x) {
                    return x.session === SESSION3;
                  });
                  return r.length === 3 && r[2].event === 'fork'
                    && r[2].prev === digestOfRow(r[0])
                    && !r.some(function (x) {
                      return x.event === 'chain_mismatch';
                    });
                }, done);
              });
            });
          });
        });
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
  settle(600, function () { // let a late alert marker land before cleanup
    fs.rmSync(dir, { recursive: true, force: true });
    if (failures.length > 0) {
      failures.forEach(function (f) { console.error('FAIL ' + f); });
      process.exit(1);
    }
    console.log('test-receiver-audit: all steps passed');
  });
}

function startReceiver(onListening) {
  receiver = spawn(process.execPath, ['receiver.js'], {
    cwd: __dirname,
    env: Object.assign({}, process.env, { WSLOGIN_CONFIG: path.join(dir, 'config.ini') })
  });
  receiver.stdout.on('data', function (d) {
    if (String(d).includes('listening')) onListening();
  });
  receiver.stderr.on('data', function (d) { console.error('[receiver] ' + d); });
  receiver.on('exit', function (code) {
    if (code !== 0 && code !== null) {
      console.error('receiver exited with ' + code);
      process.exit(1);
    }
  });
}
startReceiver(run);
setTimeout(function () {
  if (!started) {
    failures.push('receiver did not start');
    finish();
  }
}, 10000).unref();

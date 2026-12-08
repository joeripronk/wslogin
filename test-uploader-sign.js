'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');
const audit = require('./audit');
const { createUploader } = require('./uploader.js');

// run: node test-uploader-sign.js

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'uploader-sign-test-'));
const keys = crypto.generateKeyPairSync('ed25519');
const pubPem = keys.publicKey.export({ format: 'pem', type: 'spki' });
const keyPath = path.join(dir, 'sign.pem');
fs.writeFileSync(keyPath,
  keys.privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });

const SESSION = '2f1c0000-0000-4000-8000-000000000000';
const file = path.join(dir, SESSION + '.json');
function writeLine(t, text) {
  fs.appendFileSync(file, JSON.stringify({ t: t, d: text, c: 1 }) + '\n');
}
writeLine(1761177600, 'one');

const ADOPTED = 'e'.repeat(64);
const announces = [];
const seen = {}; // stream id -> { announce, data }

function sha256Of(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

const wss = new WebSocketServer({ port: 0, host: '127.0.0.1' });
wss.on('connection', function (ws) {
  ws.on('message', function (data, isBinary) {
    if (isBinary) {
      const id = data.readUInt32BE(0);
      if (seen[id]) seen[id].data.push(data.subarray(4));
      return;
    }
    const message = JSON.parse(data.toString());
    if (message.type === 'upload') {
      announces.push(message);
      const round = announces.length;
      assert.ok(audit.isValidSigver(message.sigver), 'round ' + round + ' sigver');
      assert.strictEqual(audit.keyId(pubPem), message.sigver.split('/')[1],
        'round ' + round + ' keyid names the stored key');
      assert.ok(audit.isValidSig(message.sig), 'round ' + round + ' sig shape');
      assert.ok(audit.verify(pubPem, message, message.sig),
        'round ' + round + ' signature verifies over the announce');
      if (round === 1) assert.strictEqual(message.prev, null, 'round 1 prev');
      if (round === 2) {
        assert.strictEqual(message.prev, audit.nodeDigest(announces[0]),
          'round 2 prev extends the accepted node');
        ws.send(JSON.stringify({ type: 'state', id: message.id, exists: true,
          size: message.size, sha256: message.sha256, finished: false,
          synced: true, chain: ADOPTED }));
        return;
      }
      if (round === 3) {
        assert.strictEqual(message.prev, ADOPTED,
          'round 3 prev adopted the server chain');
        ws.send(JSON.stringify({ type: 'state', id: message.id, exists: true,
          size: message.size, sha256: message.sha256, finished: false,
          synced: true }));
        return;
      }
      seen[message.id] = { announce: message, data: [], offset: 0 };
      ws.send(JSON.stringify({ type: 'state', id: message.id, exists: false }));
      return;
    }
    if (message.type === 'end') {
      const stream = seen[message.id];
      // An optimistic append can put the tail and end on the wire before a
      // 'synced' reply is read; the stream is settled then. receiver.js
      // ignores frames for settled streams, so the fixture does too.
      if (!stream) return;
      const content = Buffer.concat(stream.data);
      assert.strictEqual(content.length, stream.announce.size, 'end size');
      assert.strictEqual(sha256Of(content), stream.announce.sha256, 'end sha256');
      ws.send(JSON.stringify({ type: 'ok', id: message.id }));
      return;
    }
  });
});

wss.on('listening', async function () {
  const port = wss.address().port;
  const uploader = createUploader({
    upload_enabled: true,
    upload_url: 'ws://127.0.0.1:' + port,
    upload_hostname: 'testhost',
    audit_enabled: true,
    audit_sign_key: keyPath
  }, { baseDir: __dirname });

  function upload(done) {
    uploader.upload_log('joeri', SESSION, file, false, function (f) {
      assert.strictEqual(f, file, 'callback got the uploaded file');
      done();
    });
  }

  upload(function () {           // round 1: full upload (exists:false -> data -> ok)
    writeLine(1761177660, 'two');
    upload(function () {         // round 2: verified, prev extends node 1, chain adopted
      writeLine(1761177720, 'three');
      upload(function () {       // round 3: prev is the adopted chain
        assert.strictEqual(announces.length, 3);
        uploader.close();
        wss.close(function () {
          fs.rmSync(dir, { recursive: true, force: true });
          console.log('test-uploader-sign: all assertions passed');
        });
      });
    });
  });
});

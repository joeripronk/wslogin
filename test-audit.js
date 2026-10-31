'use strict';

const assert = require('assert');
const crypto = require('crypto');
const audit = require('./audit');

// Unit tests with generated keys; run: node test-audit.js

var keys = crypto.generateKeyPairSync('ed25519');
var priv = keys.privateKey, pub = keys.publicKey;

function announce(overrides) {
  var fields = {
    sigver: null, hostname: 'shell.example.com', username: 'joeri',
    session: '2f1c0000-0000-4000-8000-000000000000', kind: 'log',
    size: 123456, sha256: '9'.repeat(64), offset: 100000,
    startdate: 1761177600, finished: false, prev: null
  };
  for (var k in overrides) fields[k] = overrides[k];
  return fields;
}

// canonical payload: fixed order, \n separated, exact renderings
var a = announce({});
var payload = audit.canonicalPayload(a);
assert.strictEqual(payload.split('\n').length, 11);
assert.strictEqual(payload.split('\n')[10], 'null');
assert.strictEqual(payload.split('\n')[5], '123456');
assert.strictEqual(payload.split('\n')[9], 'false');
assert.strictEqual(audit.canonicalPayload(a), payload, 'payload is deterministic');

// booleans render as true/false, null prev as the literal string null
assert.ok(audit.canonicalPayload(announce({ finished: true })).endsWith('\nnull'));
assert.ok(audit.canonicalPayload(announce({ finished: true }))
  .includes('\ntrue\nnull'));

// sign + verify roundtrip, sigver carries the keyid
var kid = audit.keyId(pub);
assert.ok(/^[0-9a-f]{1,16}$/.test(kid), 'keyid shape');
var sig = audit.sign(priv, a);
assert.strictEqual(sig.length, 88, 'signature is 88 base64 chars');
assert.ok(audit.isValidSig(sig));
var signedFields = Object.assign({}, a, { sigver: 'ed25519-v1/' + kid });
assert.ok(audit.verify(pub, signedFields, sig), 'roundtrip verifies');
assert.ok(!audit.verify(pub, a, sig), 'verify uses the announced sigver');

// keyid is stable across encodings: KeyObject, PEM string, DER buffer
var pubPem = pub.export({ format: 'pem', type: 'spki' });
var pubDer = pub.export({ format: 'der', type: 'spki' });
assert.strictEqual(audit.keyId(pubPem), kid);
assert.strictEqual(audit.keyId(pubDer), kid);
assert.notStrictEqual(audit.keyId(crypto.generateKeyPairSync('ed25519').publicKey), kid);

// tampering any covered field breaks the signature
var tampered = Object.assign({}, signedFields, { size: 123457 });
assert.ok(!audit.verify(pub, tampered, sig));
tampered = Object.assign({}, signedFields, { sha256: '8'.repeat(64) });
assert.ok(!audit.verify(pub, tampered, sig));
tampered = Object.assign({}, signedFields, { prev: 'e'.repeat(64) });
assert.ok(!audit.verify(pub, tampered, sig));

// wrong key does not verify
assert.ok(!audit.verify(crypto.generateKeyPairSync('ed25519').publicKey,
  signedFields, sig));

// chain: node1 (prev null) -> node2 prev = digest of node1, signed with a
// second key (rotation drill)
var keys2 = crypto.generateKeyPairSync('ed25519');
var node1 = announce({ offset: 0, finished: false, prev: null });
var digest1 = audit.nodeDigest(Object.assign({}, node1,
  { sigver: 'ed25519-v1/' + audit.keyId(keys2.publicKey) }));
var node2 = announce({ size: 200000, sha256: 'a'.repeat(64), offset: 100000,
  prev: digest1 });
var sig2 = audit.sign(keys2.privateKey, node2);
var node2signed = Object.assign({}, node2,
  { sigver: 'ed25519-v1/' + audit.keyId(keys2.publicKey) });
assert.ok(audit.verify(keys2.publicKey, node2signed, sig2));
// the old key still verifies old nodes after rotation
var sigOld = audit.sign(priv, announce({ prev: null }));
assert.ok(audit.verify(pub, Object.assign({}, announce({ prev: null }),
  { sigver: 'ed25519-v1/' + kid }), sigOld));

// digest is stable for identical fields regardless of extra properties
var node1extra = Object.assign({}, node1, { sigver: 'ed25519-v1/' + audit.keyId(keys2.publicKey), id: 7 });
assert.strictEqual(audit.nodeDigest(node1extra), digest1);

// validation
assert.ok(audit.isValidSigver('ed25519-v1/deadbeef'));
assert.ok(audit.isValidSigver('ed25519-v1/0'));
assert.ok(!audit.isValidSigver('ed25519-v2/deadbeef'));
assert.ok(!audit.isValidSigver('ed25519-v1/deadbeef0123456789abc'));
assert.ok(!audit.isValidSigver('ed25519-v1/DEADBEEF'));
assert.ok(!audit.isValidSigver('ed25519-v1/'));
assert.ok(audit.isValidPrev(null));
assert.ok(audit.isValidPrev('e'.repeat(64)));
assert.ok(!audit.isValidPrev('e'.repeat(63)));
assert.ok(!audit.isValidPrev('E'.repeat(64)));
assert.ok(!audit.isValidPrev('x'.repeat(64)));
assert.ok(audit.isValidSig(sig));
assert.ok(!audit.isValidSig(sig.slice(0, 87) + 'A'));
assert.ok(!audit.isValidSig('a'.repeat(88)));
assert.ok(!audit.isValidSig(42));

console.log('test-audit: all assertions passed');

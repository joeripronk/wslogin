'use strict';

const crypto = require('crypto');

// Shared by uploader.js (sign) and receiver.js (verify): the canonical
// announce payload, the node digest a chain link (prev) hashes, and the
// ed25519 sign/verify. Both sides must derive the same payload string for the
// same accepted announce, so the field order, separators and renderings are
// fixed here: the values exactly as announced, joined by \n, numbers via
// String(), booleans as true/false, and a null prev as the literal string
// null.

const SIGVER_PREFIX = 'ed25519-v1/';
const KEYID_RE = /^[0-9a-f]{1,16}$/;
const PREV_RE = /^[0-9a-f]{64}$/;

var FIELDS = ['sigver', 'hostname', 'username', 'session', 'kind', 'size',
  'sha256', 'offset', 'startdate', 'finished', 'prev'];

function fieldText(value) {
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  return String(value);
}

function canonicalPayload(fields) {
  var parts = [];
  for (var i = 0; i < FIELDS.length; i++) parts.push(fieldText(fields[FIELDS[i]]));
  return parts.join('\n');
}

// The digest a child node carries as its prev: sha256 hex over the canonical
// encoding of the accepted node. The first node of a chain hashes the payload
// with prev = null.
function nodeDigest(fields) {
  return crypto.createHash('sha256').update(canonicalPayload(fields), 'utf8')
    .digest('hex');
}

// The keyid a sigver names: the first 16 hex of the sha256 over the DER SPKI
// export of the public key, so the receiver can look up which stored key a
// signature claims and verify against exactly that key.
function keyId(publicKey) {
  var key = normalizePublicKey(publicKey);
  if (key.type === 'private') {
    // a private ed25519 key carries its public part in its JWK, so the keyid
    // can be derived from the private key file alone
    var jwk = key.export({ format: 'jwk' });
    key = crypto.createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x }, format: 'jwk' });
  }
  var der = key.export({ format: 'der', type: 'spki' });
  return crypto.createHash('sha256').update(der).digest('hex').slice(0, 16);
}

function normalizePublicKey(publicKey) {
  if (publicKey instanceof crypto.KeyObject) return publicKey;
  // try the public readings first (DER spki, then PEM), then the private
  // ones: keyId derives the id from the public part of a private key too
  var parsers = [
    function (k) { return crypto.createPublicKey({ key: k, format: 'der', type: 'spki' }); },
    function (k) { return crypto.createPublicKey({ key: k, format: 'pem' }); },
    function (k) { return crypto.createPrivateKey({ key: k, format: 'der', type: 'pkcs8' }); },
    function (k) { return crypto.createPrivateKey({ key: k, format: 'pem' }); }
  ];
  var lastError = null;
  for (var i = 0; i < parsers.length; i++) {
    try { return parsers[i](publicKey); } catch (error) { lastError = error; }
  }
  throw lastError;
}

function normalizePrivateKey(privateKey) {
  if (privateKey instanceof crypto.KeyObject) return privateKey;
  var parsers = [
    function (k) { return crypto.createPrivateKey({ key: k, format: 'pem' }); },
    function (k) { return crypto.createPrivateKey({ key: k, format: 'der', type: 'pkcs8' }); }
  ];
  var lastError = null;
  for (var i = 0; i < parsers.length; i++) {
    try { return parsers[i](privateKey); } catch (error) { lastError = error; }
  }
  throw lastError;
}

function sign(privateKey, fields, key) {
  var kid = key || keyId(privateKey);
  var signed = {};
  for (var i = 0; i < FIELDS.length; i++) signed[FIELDS[i]] = fields[FIELDS[i]];
  signed.sigver = SIGVER_PREFIX + kid;
  var signature = crypto.sign(null,
    Buffer.from(canonicalPayload(signed), 'utf8'), normalizePrivateKey(privateKey));
  return signature.toString('base64');
}

function verify(publicKey, fields, sigBase64) {
  var sig;
  try {
    sig = Buffer.from(sigBase64, 'base64');
  } catch (error) {
    return false;
  }
  if (sig.length !== 64) return false;
  return crypto.verify(null, Buffer.from(canonicalPayload(fields), 'utf8'),
    normalizePublicKey(publicKey), sig);
}

function isValidSigver(sigver) {
  return typeof sigver === 'string' && sigver.startsWith(SIGVER_PREFIX)
    && KEYID_RE.test(sigver.slice(SIGVER_PREFIX.length));
}

function isValidPrev(prev) {
  return prev === null || (typeof prev === 'string' && PREV_RE.test(prev));
}

// An ed25519 signature is 64 bytes, so a valid field is base64 of exactly 64
// bytes and must re-encode identically (no trailing-bit slack).
function isValidSig(sig) {
  if (typeof sig !== 'string' || sig.length !== 88) return false;
  var decoded = Buffer.from(sig, 'base64');
  return decoded.length === 64 && decoded.toString('base64') === sig;
}

module.exports = {
  canonicalPayload: canonicalPayload,
  nodeDigest: nodeDigest,
  keyId: keyId,
  normalizePublicKey: normalizePublicKey,
  sign: sign,
  verify: verify,
  isValidSigver: isValidSigver,
  isValidPrev: isValidPrev,
  isValidSig: isValidSig
};

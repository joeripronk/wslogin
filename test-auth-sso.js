'use strict';

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

// run: node test-auth-sso.js
// sso cookie selection must not reject a legitimate username that itself
// ends in -user (or a password ending in -pw): the value guard only
// disambiguates between multiple candidates

const PASS = 'test passphrase';

// standard siphash24 as auth.js implements it (aprutil-compatible): the
// module keeps it private, so the harness extracts the functions from the
// source rather than risk a diverging reimplementation
const authSource = fs.readFileSync(__dirname + '/auth.js', 'utf8');
(0, eval)(authSource.match(/const MASK64[\s\S]*?function siphash24[\s\S]*?\n}\n/)[0]);

function cookie(plaintext) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(16);
  const key = crypto.pbkdf2Sync(Buffer.from(PASS), salt, 4096, 32, 'sha1');
  const macKey = crypto.createHash('md5').update(PASS, 'utf8').digest();
  const cipher = crypto.createCipheriv('aes-256-cbc', key, iv);
  const body = Buffer.concat([cipher.update(Buffer.from(plaintext, 'utf8')), cipher.final()]);
  const mac = siphash24(macKey, Buffer.concat([salt, iv, body]));
  return base64(Buffer.concat([mac, salt, iv, body]));
}
function base64(b) { return b.toString('base64'); }

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'auth-sso-test-'));
const iniPath = path.join(dir, 'auth.ini');
fs.writeFileSync(iniPath, 'cookie_name=test_session\npassphrase=' + JSON.stringify(PASS) + '\n');

const { createSsoAuth } = require('./auth.js');
const sso = createSsoAuth(iniPath);
assert.ok(sso, 'sso auth created');

const expiry = Date.now() * 1000 + 60000000;

// a lone candidate whose value ends in -user is the username, not noise
let cred = sso.credentialsOf(cookie('/auth-user=ldap-user&/-pw=secret&expiry=' + expiry));
assert.ok(cred, 'username ending in -user accepted');
assert.equal(cred.user, 'ldap-user');
assert.equal(cred.password, 'secret');

// same for a password ending in -pw
cred = sso.credentialsOf(cookie('/auth-user=alice&/-pw=secret-pw&expiry=' + expiry));
assert.ok(cred, 'password ending in -pw accepted');
assert.equal(cred.user, 'alice');
assert.equal(cred.password, 'secret-pw');

// multiple candidates keep the old disambiguation: the value that looks
// like a continuation is not the username
cred = sso.credentialsOf(cookie('/a-user=first-user&/b-user=second&expiry=' + expiry));
assert.ok(cred, 'multi-candidate session resolved');
assert.equal(cred.user, 'second');

// multiple candidates, all looking like continuations, stay ambiguous
cred = sso.credentialsOf(cookie('/a-user=first-user&/b-user=second-user&expiry=' + expiry));
assert.equal(cred, false, 'ambiguous session stays refused');

fs.rmSync(dir, { recursive: true, force: true });
console.log('test-auth-sso: all assertions passed');

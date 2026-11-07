'use strict';

const assert = require('assert');
const { execFileSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

// run: node test-sync-auth-conf.js
// the passphrase extraction must strip the keyword from indented lines
// (the keyword is only gone from the value when the whole line was
// stripped, so test with leading whitespace) and keep leading and
// trailing whitespace inside the value itself

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sync-auth-conf-test-'));
const confPath = path.join(dir, 'auth.conf');
const iniPath = path.join(dir, 'auth.ini');
fs.writeFileSync(confPath,
  'SessionCookieName test_session path=/;domain=example.org;\n' +
  '\tSessionCryptoPassphrase secret phrase\n' +
  '  SessionCryptoPassphrase "quoted phrase "\t\n' +
  'SessionCryptoPassphrase singleword\n' +
  '  SessionCryptoPassphrase\n');

execFileSync('bash', [__dirname + '/sync-auth-conf.sh'], {
  env: Object.assign({}, process.env, {AUTH_CONF: confPath, AUTH_INI: iniPath}),
  stdio: 'pipe'
});

const ini = fs.readFileSync(iniPath, 'utf8');
const passphrases = ini.split('\n').filter((line) => line.startsWith('passphrase='));
assert.equal(passphrases.length, 3, 'keyword-only line contributes no passphrase');
assert.ok(passphrases.includes('passphrase=secret phrase'), 'indented line: keyword stripped');
assert.ok(passphrases.includes('passphrase=quoted phrase '), 'inner and trailing value whitespace kept, quotes stripped');
assert.ok(passphrases.includes('passphrase=singleword'), 'plain line unchanged');
assert.ok(ini.includes('cookie_name=test_session'), 'cookie name synced');
assert.ok(ini.includes('cookie_domain=example.org'), 'cookie domain synced');

fs.rmSync(dir, { recursive: true, force: true });
console.log('test-sync-auth-conf: all assertions passed');

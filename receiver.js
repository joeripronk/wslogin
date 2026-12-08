#!/usr/bin/env node
'use strict';

const fs = require('fs');
const http = require('http');
const https = require('https');
const net = require('net');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');
const { spawn, spawnSync } = require('child_process');
const { loadSslOptions, allowPlaintext } = require('./ssl');
const { render: renderTemplate, placeholders: templatePlaceholders,
  isSafeRelative } = require('./template');
const audit = require('./audit');

process.title = 'wslogin-receiver';

const DEFAULT_PORT = 9023;
const DEFAULT_MAX_SIZE = 64 * 1024 * 1024;
const MAX_PAYLOAD = 2 * 1024 * 1024;
const META_SUFFIX = '.meta.json';
const CORRUPT_SUFFIX = '.corrupt';
const HOSTKEY_FILE = 'hostkey.hash';
const DEFAULT_STORE_TEMPLATE =
  'archive/<hostname>/<username>/<session>.json';
const DEFAULT_ACTIVE_TEMPLATE =
  'active/<hostname>/<username>/<session>.json';

var ini = require('ini');
var configPath = process.env.WSLOGIN_CONFIG || '/etc/wslogin/config.ini';
if (!fs.existsSync(configPath)) {
  console.error('configuration file not found: ' + configPath);
  process.exit(1);
}
var config = ini.parse(fs.readFileSync(configPath, 'utf-8', true));
console.log('using configuration file ' + configPath);

function configInt(name, fallback) {
  if (!(name in config)) return fallback;
  var value = parseInt(config[name], 10);
  return Number.isFinite(value) ? value : fallback;
}
function configBool(name, fallback) {
  if (!(name in config)) return fallback;
  var value = String(config[name]).toLowerCase();
  return !(value == '0' || value == 'false' || value == 'no' || value == 'off');
}

var port = configInt('receiver_port', DEFAULT_PORT);
var dataDir = path.resolve(__dirname,
  config.receiver_data_dir || 'uploads');
var maxSize = Math.max(0, configInt('receiver_max_size', DEFAULT_MAX_SIZE));
var requireHostkey = configBool('receiver_require_hostkey', false);
var debug = configBool('receiver_debug', false);
var verbose = configBool('upload_append_verbose', false);
var fsyncOnStore = configBool('receiver_fsync', true);
var storeTemplate = config.receiver_store_template
  ? String(config.receiver_store_template)
  : DEFAULT_STORE_TEMPLATE;
var allowedNames = ['date', 'hostname', 'username', 'session', 'kind'];
var storeNames = templatePlaceholders(storeTemplate);
for (var name of storeNames) {
  if (allowedNames.indexOf(name) == -1) {
    console.error('receiver_store_template uses unknown placeholder <'
      + name + '>: ' + storeTemplate);
    process.exit(1);
  }
}
if (!storeTemplate.endsWith('.json')) {
  console.error('receiver_store_template must end in .json: '
    + storeTemplate);
  process.exit(1);
}
// Active snapshots live in their own directory and are moved to the archive
// layout when the final (finished) copy is received. receiver_active_template
// is used when set; session_template is accepted as a fallback because earlier
// receiver configurations reused it for this purpose.
var activeTemplate = config.receiver_active_template
  ? String(config.receiver_active_template)
  : (config.session_template
      && templatePlaceholders(String(config.session_template)).has('hostname')
    ? String(config.session_template)
    : DEFAULT_ACTIVE_TEMPLATE);
var activeNames = templatePlaceholders(activeTemplate);
for (var activeName of activeNames) {
  if (allowedNames.indexOf(activeName) == -1) {
    console.error('receiver_active_template uses unknown placeholder <'
      + activeName + '>: ' + activeTemplate);
    process.exit(1);
  }
}
if (!activeTemplate.endsWith('.json')) {
  console.error('receiver_active_template must end in .json: '
    + activeTemplate);
  process.exit(1);
}
fs.mkdirSync(dataDir, {recursive: true});
console.log('receiver data_dir=' + dataDir + ' max_size=' + maxSize
  + ' require_hostkey=' + requireHostkey);
console.log('receiver_active_template=' + activeTemplate);
console.log('receiver_store_template=' + storeTemplate);

// Audit server: signatures on announces are verified against stored per-host
// pubkeys (the audit server holds public keys only), every accepted node and
// every non-append transition is recorded in an append-only JSONL ledger per
// host, and audit features stay off unless configured.
var auditRequireSig = configBool('audit_require_signature', false);
var auditPubkeyDir = path.resolve(__dirname,
  String(config.audit_pubkey_dir || config.receiver_data_dir || 'uploads'));
var auditLedgerDir = path.resolve(__dirname,
  String(config.audit_ledger_dir || config.receiver_data_dir || 'uploads'));
var alertCommand = config.audit_alert_command
  ? String(config.audit_alert_command).trim() : '';
var auditActive = auditRequireSig || alertCommand !== ''
  || 'audit_pubkey_dir' in config || 'audit_ledger_dir' in config;
var LEDGER_EVENTS = ['accepted', 'append', 'fork', 'shrink', 'corrupt',
  'deleted', 'finished', 'chain_mismatch'];
var LEDGER_ALERTS = ['fork', 'shrink', 'chain_mismatch'];
var NODE_EVENTS = ['accepted', 'append', 'fork', 'finished'];
var LEDGER_QUEUE_MAX = 1000;
var LEDGER_RETRY_BASE_MS = 1000;
var LEDGER_RETRY_MAX_MS = 60000;
var chainHeads = new Map(); // hostname/username/session -> {digest, size}
var ledgerQueues = new Map(); // hostname -> [rows], null entries are dropped
var ledgerRetries = new Map(); // hostname -> next backoff ms
var ledgerTimers = new Map(); // hostname -> timer

function canonicalFromAnnounce(m) {
  return {sigver: m.sigver, hostname: m.hostname, username: m.username,
    session: m.session, kind: m.kind, size: m.size, sha256: m.sha256,
    offset: m.offset, startdate: m.startdate, finished: m.finished,
    prev: m.prev};
}

function canonicalFromRow(row) {
  return {sigver: row.sigver, hostname: row.host, username: row.user,
    session: row.session, kind: row.kind, size: row.size, sha256: row.sha256,
    offset: row.offset, startdate: row.startdate, finished: row.finished,
    prev: row.prev};
}

function headFor(host, user, session) {
  return chainHeads.get(host + '/' + user + '/' + session) || null;
}

// The state reply carries our chain head when a signed announce commits to a
// different one: the server's chain wins and the uploader adopts it for
// subsequent signatures.
function chainField(message, announcedPrev) {
  if (!auditActive) return undefined;
  var head = headFor(message.hostname, message.username, message.session);
  if (!head) return undefined;
  if ((announcedPrev == null ? null : announcedPrev) === head.digest) {
    return undefined;
  }
  return head.digest;
}

function setHead(host, user, session, canonical) {
  chainHeads.set(host + '/' + user + '/' + session,
    {digest: audit.nodeDigest(canonical), size: canonical.size});
}

var pubkeyCache = new Map();
var PUBKEY_CACHE_MAX = 1000;

function statMatches(cached, stat) {
  return cached.mtimeMs === stat.mtimeMs
    && cached.ctimeMs === stat.ctimeMs
    && cached.size === stat.size
    && cached.ino === stat.ino;
}

function storedPubkeyObject(hostname, keyid) {
  var file = path.join(auditPubkeyDir, hostname, 'pubkeys', keyid);
  var stat;
  try {
    stat = fs.statSync(file);
  } catch (error) {
    return null;
  }
  var cached = pubkeyCache.get(file);
  if (cached && statMatches(cached, stat)) return cached.entry;
  var key;
  try {
    key = fs.readFileSync(file);
  } catch (error) {
    return undefined; // unreadable
  }
  var keyObject = audit.normalizePublicKey(key);
  var entry = {keyObject: keyObject, keyid: audit.keyId(keyObject)};
  if (!pubkeyCache.has(file) && pubkeyCache.size >= PUBKEY_CACHE_MAX) {
    pubkeyCache.delete(pubkeyCache.keys().next().value);
  }
  pubkeyCache.set(file, {mtimeMs: stat.mtimeMs, ctimeMs: stat.ctimeMs,
    size: stat.size, ino: stat.ino, entry: entry});
  return entry;
}

// Returns an error string (reject, retryable:false) or {verified: true|false|null}.
// A signature that is claimed must verify when the audit server requires
// signatures; without the requirement a claim it cannot back is accepted as
// unsigned (verified:false), never as verified.
function checkSignature(message) {
  var claimed = message.sigver != null || message.prev != null
    || message.sig != null;
  if (!claimed) {
    return auditRequireSig ? 'signature required' : {verified: null};
  }
  if (!audit.isValidSigver(message.sigver || '')
      || !audit.isValidPrev(message.prev == null ? null : message.prev)
      || !audit.isValidSig(message.sig || '')) {
    return auditRequireSig ? 'bad signature fields' : {verified: false};
  }
  var requestedKeyid = message.sigver.slice('ed25519-v1/'.length);
  // a stored key file can be unparseable: an empty touched file or a
  // wrong-format PEM (RSA, a private key) makes keyId or crypto.verify
  // throw, and that must not take the whole receiver down with it
  try {
    var key = storedPubkeyObject(message.hostname, requestedKeyid);
    if (key === undefined) return auditRequireSig ? 'cannot read pubkey' : {verified: false};
    if (key === null) return auditRequireSig ? 'unknown keyid' : {verified: false};
    if (key.keyid !== requestedKeyid) {
      return auditRequireSig ? 'pubkey does not match keyid' : {verified: false};
    }
    return audit.verify(key.keyObject, canonicalFromAnnounce(message), message.sig)
      ? {verified: true}
      : (auditRequireSig ? 'bad signature' : {verified: false});
  } catch (error) {
    return auditRequireSig ? 'bad signature' : {verified: false};
  }
}

function runAlert(event, meta) {
  if (!alertCommand || LEDGER_ALERTS.indexOf(event) === -1) return;
  try {
    var child = spawn('/bin/sh', ['-c', alertCommand, 'audit-alert', event,
      meta.hostname || '', meta.username || '', meta.session || ''],
      {stdio: 'ignore', cwd: __dirname});
    if (child.unref) child.unref();
  } catch (error) {
    console.error('alert command failed: ' + error.message);
  }
}

function ledgerFile(hostname) {
  return path.join(auditLedgerDir, hostname, 'ledger.jsonl');
}

function ledgerWriteRow(hostname, row) {
  if (!auditActive) return;
  var queue = ledgerQueues.get(hostname) || [];
  ledgerQueues.set(hostname, queue);
  queue.push(row);
  if (queue.length > LEDGER_QUEUE_MAX) {
    // overflow: collapse to a summary row at the next successful write
    var dropped = queue.length - 1;
    console.error('ledger queue for ' + hostname + ' overflowed, dropping '
      + dropped + ' row(s)');
    var retained = queue[queue.length - 1];
    if (retained) retained.dropped = dropped;
    ledgerQueues.set(hostname, [retained]);
    queue = ledgerQueues.get(hostname);
  }
  flushLedger(hostname);
}

function flushLedger(hostname) {
  var queue = ledgerQueues.get(hostname);
  if (!queue || queue.length === 0) return;
  try {
    var lines = '';
    for (var i = 0; i < queue.length; i++) {
      if (queue[i] != null) lines += JSON.stringify(queue[i]) + '\n';
    }
    if (lines !== '') {
      fs.mkdirSync(path.join(auditLedgerDir, hostname), {recursive: true});
      fs.appendFileSync(ledgerFile(hostname), lines);
    }
    var written = queue.slice();
    ledgerQueues.delete(hostname);
    ledgerRetries.delete(hostname);
    var timer = ledgerTimers.get(hostname);
    if (timer) { clearTimeout(timer); ledgerTimers.delete(hostname); }
    if (written.length > 0 && auditApi) {
      var indexed = ledgerIndex.get(hostname);
      if (indexed) {
        for (var j = 0; j < written.length; j++) indexed.push(written[j]);
      } else {
        ledgerIndex.set(hostname, written.slice());
      }
      invalidateAccountingCache();
    }
  } catch (error) {
    console.error('cannot write ' + ledgerFile(hostname) + ': ' + error.message);
    var wait = Math.min(LEDGER_RETRY_MAX_MS,
      (ledgerRetries.get(hostname) || LEDGER_RETRY_BASE_MS) * 2);
    ledgerRetries.set(hostname, wait);
    if (!ledgerTimers.has(hostname)) {
      var retry = setTimeout(function() {
        ledgerTimers.delete(hostname);
        flushLedger(hostname);
      }, wait);
      if (retry.unref) retry.unref();
      ledgerTimers.set(hostname, retry);
    }
  }
}

// event: accepted|append|fork|shrink|corrupt|deleted|finished|chain_mismatch.
// Node events carry the canonical fields of the accepted announce; audit
// events carry the identity plus what happened.
function ledgerEvent(event, canonical, sig, verified, forkOffset) {
  if (!auditActive) return;
  var row = {
    ts: Date.now() / 1000,
    host: canonical.hostname, user: canonical.username,
    session: canonical.session, event: event,
    sigver: canonical.sigver == null ? null : canonical.sigver,
    kind: canonical.kind, size: canonical.size, sha256: canonical.sha256,
    offset: canonical.offset == null ? null : canonical.offset,
    startdate: canonical.startdate == null ? null : canonical.startdate,
    finished: canonical.finished == null ? null : canonical.finished === true,
    prev: canonical.prev == null ? null : canonical.prev,
    sig: sig == null ? null : sig,
    verified: verified == null ? null : verified
  };
  if (forkOffset != null) row.fork_offset = forkOffset;
  ledgerWriteRow(canonical.hostname, row);
  runAlert(event, canonical);
}

function rebuildChainHeads() {
  if (!auditActive) return;
  var hosts;
  try {
    hosts = fs.readdirSync(auditLedgerDir, {withFileTypes: true});
  } catch (error) {
    console.error('cannot scan audit_ledger_dir ' + auditLedgerDir + ': '
      + error.message);
    return;
  }
  var sessions = 0;
  for (var i = 0; i < hosts.length; i++) {
    if (!hosts[i].isDirectory()) continue;
    var file = path.join(auditLedgerDir, hosts[i].name, 'ledger.jsonl');
    var lines;
    try {
      lines = fs.readFileSync(file, 'utf8').split('\n');
    } catch (error) {
      continue; // no ledger for this host
    }
    for (var j = 0; j < lines.length; j++) {
      if (lines[j] === '') continue;
      var row;
      try {
        row = JSON.parse(lines[j]);
      } catch (error) {
        continue;
      }
      if (!row || typeof row != 'object') continue;
      if (LEDGER_EVENTS.indexOf(row.event) === -1) continue;
      if (row.event === 'deleted') {
        // a tombstone deletes the head, matching the runtime behaviour
        chainHeads.delete(row.host + '/' + row.user + '/' + row.session);
        sessions++;
        continue;
      }
      if (NODE_EVENTS.indexOf(row.event) === -1) continue;
      setHead(row.host, row.user, row.session, canonicalFromRow(row));
      sessions++;
    }
  }
  if (sessions > 0) {
    console.log('audit: rebuilt ' + chainHeads.size + ' chain head(s) from '
      + 'ledgers');
  }
}
rebuildChainHeads();
if (auditActive) {
  console.log('audit: signatures ' + (auditRequireSig ? 'required' : 'optional')
    + ', pubkeys in ' + auditPubkeyDir + ', ledgers in ' + auditLedgerDir
    + ', alert command ' + (alertCommand !== '' ? 'on' : 'off'));
}

// Accounting: derived from the ledgers plus the per-file metadata the receiver
// already keeps, with an in-memory index rebuilt at startup. Auth reuses the
// playback auth (login cookie + sso, pam); no per-user restriction by default
// (same model as playback). List endpoints paginate (default page size 100).
var auditApi = configBool('audit_api', false);
var API_PAGE_SIZE = 100;
var API_MAX_PAGE = 1000;
var ledgerIndex = new Map(); // hostname -> rows in file order
var accountingPlayback = null;
var accountingCache = {all: null};
var lastRecordCache = new Map(); // file -> {size, mtimeMs, record}

function invalidateAccountingCache() {
  accountingCache.all = null;
}

function buildLedgerIndex() {
  ledgerIndex.clear();
  var hosts;
  try {
    hosts = fs.readdirSync(auditLedgerDir, {withFileTypes: true});
  } catch (error) {
    return;
  }
  for (var i = 0; i < hosts.length; i++) {
    if (!hosts[i].isDirectory()) continue;
    var lines;
    try {
      lines = fs.readFileSync(
        path.join(auditLedgerDir, hosts[i].name, 'ledger.jsonl'), 'utf8')
        .split('\n');
    } catch (error) {
      continue; // no ledger for this host
    }
    var rows = [];
    for (var j = 0; j < lines.length; j++) {
      if (lines[j] === '') continue;
      try {
        var parsed = JSON.parse(lines[j]);
        if (parsed && typeof parsed == 'object') rows.push(parsed);
      } catch (error) {}
    }
    if (rows.length > 0) ledgerIndex.set(hosts[i].name, rows);
  }
  invalidateAccountingCache();
}

var groupCacheAudit = {time: 0, lines: []};
function userInGroupAudit(username, group) {
  var nowms = Date.now();
  if (nowms - groupCacheAudit.time > 10000) {
    try {
      groupCacheAudit.lines = fs.readFileSync('/etc/group', 'utf8').split('\n');
      groupCacheAudit.time = nowms;
    } catch (error) {
      console.error('cannot read /etc/group: ' + error.message);
      return false;
    }
  }
  var gid = null;
  for (var i = 0; i < groupCacheAudit.lines.length; i++) {
    var fields = groupCacheAudit.lines[i].split(':');
    if (fields[0] == group) {
      gid = parseInt(fields[2], 10);
      if (fields[3].split(',').includes(username)) return true;
    }
  }
  if (gid == null || !Number.isFinite(gid)) return false;
  try {
    var users = fs.readFileSync('/etc/passwd', 'utf8').split('\n');
    for (var j = 0; j < users.length; j++) {
      var pw = users[j].split(':');
      if (pw[0] == username && parseInt(pw[3], 10) == gid) return true;
    }
  } catch (error) {
    console.error('cannot read /etc/passwd: ' + error.message);
  }
  return false;
}

// Mirrors the playback server's sso checks: cookie domain, sso group, root,
// and pam verification of the password stored in the auth server session.
function ssoUserAudit(request, callback) {
  if (!accountingSsoAuth) {
    callback(false);
    return;
  }
  var cookies = parseCookieHeaderAudit(request.headers.cookie);
  var value = cookies[accountingSsoAuth.cookieName];
  if (!value) {
    callback(false);
    return;
  }
  var cred = accountingSsoAuth.credentialsOf(value);
  if (!cred || !cred.user) {
    callback(false);
    return;
  }
  if (cred.user == 'root') {
    callback(false);
    return;
  }
  if (accountingSsoAuth.domain
      && !accountingSsoAuth.inDomain(request.headers.host || '')) {
    callback(false);
    return;
  }
  if (accountingSsoAuth.ssoGroup
      && !userInGroupAudit(cred.user, accountingSsoAuth.ssoGroup)) {
    callback(false);
    return;
  }
  if (!accountingSsoAuth.verifyPassword) {
    callback(cred.user);
    return;
  }
  if (!cred.password) {
    callback(false);
    return;
  }
  accountingPam.authenticate(cred.user, cred.password, function(error) {
    if (error) {
      console.log('pam verification failed for sso user ' + cred.user
        + ': ' + error);
      callback(false);
      return;
    }
    callback(cred.user);
  }, {serviceName: accountingSsoAuth.pamService});
}

if (auditApi) {
  var accountingPam = require('authenticate-pam');
  var accountingAuth = require('./auth');
  var parseCookieHeaderAudit = accountingAuth.parseCookieHeader;
  var accountingSsoAuth = accountingAuth.createSsoAuth();
  accountingPlayback = require('./playback').createPlayback(config, {
    baseDir: __dirname,
    hostname: os.hostname(),
    auditFor: auditForEntry,
    sso: {user: ssoUserAudit},
    authenticate: function(username, password, callback) {
      accountingPam.authenticate(username, password, function(error) {
        callback(error);
      }, {serviceName: config.playback_auth_service || 'sshd'});
    }
  });
  buildLedgerIndex();
}

function paginated(query, items) {
  var offset = Math.max(0, parseInt(query.get('offset'), 10) || 0);
  var limit = parseInt(query.get('limit'), 10) || API_PAGE_SIZE;
  limit = Math.max(1, Math.min(API_MAX_PAGE, limit));
  var page = items.slice(offset, offset + limit);
  return {total: items.length, offset: offset, limit: limit, items: page};
}

// Chain order: node events walked from the root (prev null) through their
// children, audit events interleaved by time. Nodes unreachable from the root
// (lost rows) come last, in time order.
function canonicalChain(rows) {
  var nodes = rows.filter(function(r) {
    return NODE_EVENTS.indexOf(r.event) !== -1;
  });
  var events = rows.filter(function(r) {
    return NODE_EVENTS.indexOf(r.event) === -1;
  });
  var children = new Map();
  nodes.forEach(function(r) {
    var key = r.prev == null ? '' : r.prev;
    if (!children.has(key)) children.set(key, []);
    children.get(key).push(r);
  });
  var ordered = [];
  var used = new Set();
  var queue = (children.get('') || []).slice();
  var queueHead = 0;
  while (queueHead < queue.length) {
    var node = queue[queueHead++];
    if (used.has(node)) continue;
    used.add(node);
    ordered.push(node);
    var kids = children.get(audit.nodeDigest(canonicalFromRow(node))) || [];
    queue.push.apply(queue, kids);
  }
  var leftovers = nodes.filter(function(r) {
    return !used.has(r);
  }).sort(function(a, b) {
    return a.ts - b.ts;
  });
  ordered = ordered.concat(leftovers);
  events.sort(function(a, b) {
    return a.ts - b.ts;
  });
  var merged = [];
  var i = 0;
  var j = 0;
  while (i < ordered.length || j < events.length) {
    if (j >= events.length
        || (i < ordered.length && ordered[i].ts <= events[j].ts)) {
      merged.push(ordered[i++]);
    } else {
      merged.push(events[j++]);
    }
  }
  return merged;
}

// The last record of a stored file, for end times (the tailer's endtime when
// finished, the last record time otherwise). Reads only the file tail.
function lastRecordOf(host, user, session, finished, startdate) {
  var meta = {hostname: host, username: user, session: session, kind: 'log',
    startdate: startdate, finished: finished === true};
  var file;
  try {
    file = targetPaths(meta).file;
  } catch (error) {
    return null;
  }
  if (!fs.existsSync(file)) {
    var other;
    try {
      other = finished ? activePaths(meta) : archivePaths(meta);
    } catch (error) {
      return null;
    }
    file = other.file;
  }
  var stat;
  try {
    stat = fs.statSync(file);
  } catch (error) {
    lastRecordCache.delete(file);
    return null;
  }
  var cached = lastRecordCache.get(file);
  if (cached && cached.size === stat.size && cached.mtimeMs === stat.mtimeMs) {
    return cached.record;
  }
  var record = null;
  try {
    var fd = fs.openSync(file, 'r');
    try {
      var size = stat.size;
      var start = Math.max(0, size - 8192);
      var buffer = Buffer.alloc(size - start);
      fs.readSync(fd, buffer, 0, buffer.length, start);
      var lines = buffer.toString('utf8').split('\n');
      for (var i = lines.length - 1; i >= 0; i--) {
        if (lines[i] === '') continue;
        if (start > 0 && i === 0) continue; // partial first line
        try {
          record = JSON.parse(lines[i]);
          break;
        } catch (error) {
          record = null;
          break;
        }
      }
    } finally {
      fs.closeSync(fd);
    }
  } catch (error) {
    record = null;
  }
  lastRecordCache.set(file, {size: stat.size, mtimeMs: stat.mtimeMs, record: record});
  if (lastRecordCache.size > 5000) {
    lastRecordCache.delete(lastRecordCache.keys().next().value);
  }
  return record;
}

function tailerEndtime(record) {
  if (!record || record.c !== 5) return null;
  try {
    var d = JSON.parse(record.d);
    return d.endtime == null ? null : d.endtime;
  } catch (error) {
    return null;
  }
}

function chainStatus(chain) {
  var lastEvent = chain[chain.length - 1].event;
  if (lastEvent === 'deleted') return 'tombstone';
  if (chain.some(function(r) { return r.event === 'fork'; })) return 'forked';
  if (chain.some(function(r) {
    return ['shrink', 'corrupt', 'chain_mismatch'].indexOf(r.event) !== -1;
  })) return 'rewritten';
  return 'clean';
}

function chainVerified(chain) {
  var nodes = chain.filter(function(r) {
    return NODE_EVENTS.indexOf(r.event) !== -1;
  });
  if (nodes.length > 0 && nodes.every(function(r) { return r.verified === true; })) {
    return true;
  }
  if (nodes.some(function(r) { return r.verified === false; })) return false;
  return null;
}

// What playback's audit columns and banner show for one session: status and
// verification from the ledger, plus the latest divergence event for the
// banner. Null when this session has no ledger rows.
function auditForEntry(entry) {
  var rows = ledgerIndex.get(entry.hostname);
  if (!rows) return null;
  var mine = rows.filter(function(row) {
    return row.user === entry.username && row.session === entry.session;
  });
  if (mine.length === 0) return null;
  var chain = canonicalChain(mine);
  if (chain.length === 0) return null;
  var info = {status: chainStatus(chain), verified: chainVerified(chain),
    audit: null};
  for (var i = chain.length - 1; i >= 0; i--) {
    if (['fork', 'shrink', 'corrupt', 'chain_mismatch']
        .indexOf(chain[i].event) !== -1) {
      info.audit = {
        event: chain[i].event, ts: chain[i].ts,
        fork_offset: chain[i].fork_offset == null ? null : chain[i].fork_offset
      };
      break;
    }
  }
  return info;
}

function sessionSummary(host, user, session, rows) {
  var chain = canonicalChain(rows);
  var nodes = chain.filter(function(r) {
    return NODE_EVENTS.indexOf(r.event) !== -1;
  });
  if (nodes.length === 0) return null;
  var first = nodes[0];
  var last = nodes[nodes.length - 1];
  var status = chainStatus(chain);
  var verified = chainVerified(chain);
  var finished = last.finished === true;
  var end = null;
  var endRecord = finished
    ? tailerEndtime(lastRecordOf(host, user, session, true, first.startdate))
    : null;
  if (endRecord != null) end = endRecord;
  var duration = null;
  if (first.startdate != null) {
    var endish = end;
    if (endish == null) {
      var record = lastRecordOf(host, user, session, finished, first.startdate);
      if (record && Number.isFinite(record.t)) endish = record.t;
    }
    if (endish != null) duration = endish - first.startdate;
  }
  return {
    hostname: host, username: user, session: session,
    start: first.startdate == null ? null : first.startdate,
    end: end, duration_seconds: duration,
    snapshots: nodes.length,
    final_sha256: last.sha256 == null ? null : last.sha256,
    status: status,
    verified: verified,
    finished: finished
  };
}

function allSessions() {
  if (accountingCache.all) return accountingCache.all;
  var groups = new Map(); // host/user/session -> rows
  ledgerIndex.forEach(function(rows, host) {
    rows.forEach(function(row) {
      var key = [row.host, row.user, row.session].join('/');
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(row);
    });
  });
  var summaries = [];
  groups.forEach(function(rows) {
    var row = rows[0];
    var summary = sessionSummary(row.host, row.user, row.session, rows);
    if (summary) summaries.push(summary);
  });
  summaries.sort(function(a, b) {
    return a.hostname.localeCompare(b.hostname)
      || a.username.localeCompare(b.username)
      || a.session.localeCompare(b.session);
  });
  accountingCache.all = summaries;
  return summaries;
}

function accountingSessions(query) {
  var hostname = query.get('hostname');
  var username = query.get('username');
  var status = query.get('status');
  var from = query.get('from') != null ? Number(query.get('from')) : null;
  var to = query.get('to') != null ? Number(query.get('to')) : null;
  var items = allSessions().filter(function(s) {
    if (hostname && s.hostname !== hostname) return false;
    if (username && s.username !== username) return false;
    if (status && s.status !== status) return false;
    if ((from != null || to != null) && s.start != null) {
      if (from != null && s.start < from) return false;
      if (to != null && s.start > to) return false;
    }
    return true;
  });
  return paginated(query, items);
}

function accountingUsage(query) {
  var groupBy = query.get('group_by') === 'user' ? 'user' : 'host';
  var from = query.get('from') != null ? Number(query.get('from')) : null;
  var to = query.get('to') != null ? Number(query.get('to')) : null;
  var groups = new Map(); // key -> {sessions, minutes}
  allSessions().forEach(function(s) {
    if (from != null && s.start != null && s.start < from) return;
    if (to != null && s.start != null && s.start > to) return;
    var key = groupBy === 'user' ? s.username : s.hostname;
    if (!groups.has(key)) groups.set(key, {group: key, sessions: 0, total_minutes: 0});
    var g = groups.get(key);
    g.sessions++;
    if (s.duration_seconds != null) g.total_minutes += s.duration_seconds / 60;
  });
  var items = Array.from(groups.values()).sort(function(a, b) {
    return a.group.localeCompare(b.group);
  });
  items.forEach(function(g) {
    g.total_minutes = Math.round(g.total_minutes * 100) / 100;
  });
  return paginated(query, items);
}

function accountingLedger(query) {
  var hostname = query.get('hostname');
  var session = query.get('session');
  var username = query.get('username');
  if (!hostname || !session) {
    return {error: 'hostname and session are required'};
  }
  var rows = ledgerIndex.get(hostname) || [];
  var mine = rows.filter(function(row) {
    return row.session === session && (!username || row.user === username);
  });
  return paginated(query, canonicalChain(mine));
}

var EXPORT_FIELDS = ['ts', 'host', 'user', 'session', 'event', 'sigver', 'kind',
  'size', 'sha256', 'offset', 'startdate', 'finished', 'prev', 'sig', 'verified',
  'fork_offset'];

function accountingExport(query) {
  var format = query.get('format') === 'csv' ? 'csv' : 'jsonl';
  var hosts = Array.from(ledgerIndex.keys()).sort();
  var rows = [];
  hosts.forEach(function(host) {
    ledgerIndex.get(host).slice()
      .sort(function(a, b) { return a.ts - b.ts; })
      .forEach(function(row) { rows.push(row); });
  });
  if (format === 'csv') {
    var lines = [EXPORT_FIELDS.join(',')];
    rows.forEach(function(row) {
      lines.push(EXPORT_FIELDS.map(function(field) {
        var value = row[field];
        if (value == null) return '';
        value = String(value);
        if (/[",\n]/.test(value)) {
          return '"' + value.replace(/"/g, '""') + '"';
        }
        return value;
      }).join(','));
    });
    return {contentType: 'text/csv; charset=utf-8', body: lines.join('\n') + '\n'};
  }
  var out = '';
  rows.forEach(function(row) {
    out += JSON.stringify(row) + '\n';
  });
  return {contentType: 'application/x-ndjson; charset=utf-8', body: out};
}

function accountingSend(response, status, contentType, body) {
  response.statusCode = status;
  response.setHeader('Content-Type', contentType);
  response.setHeader('Cache-Control', 'no-store');
  response.end(body);
}

var ACCOUNTING_ROUTES = {
  '/api/accounting/sessions': accountingSessions,
  '/api/accounting/usage': accountingUsage,
  '/api/accounting/ledger': accountingLedger,
  '/api/accounting/export': accountingExport
};

function accounting(request, response) {
  var url;
  try {
    url = new URL(request.url, 'http://localhost');
  } catch (error) {
    accountingSend(response, 400, 'application/json; charset=utf-8',
      JSON.stringify({error: 'bad request'}));
    return;
  }
  var route = ACCOUNTING_ROUTES[url.pathname];
  if (!route || String(request.method) !== 'GET') {
    accountingSend(response, 404, 'application/json; charset=utf-8',
      JSON.stringify({error: 'not found'}));
    return;
  }
  if (!accountingPlayback) {
    accountingSend(response, 404, 'application/json; charset=utf-8',
      JSON.stringify({error: 'audit_api is not enabled'}));
    return;
  }
  accountingPlayback.checkAuth(request).then(function(result) {
    if (result !== true && result) {
      response.setHeader('Set-Cookie', result); // sso login issued a session
    }
    if (result !== true && !result) {
      accountingSend(response, 401, 'application/json; charset=utf-8',
        JSON.stringify({error: 'login required'}));
      return;
    }
    var value;
    try {
      value = route(url.searchParams);
    } catch (error) {
      accountingSend(response, 500, 'application/json; charset=utf-8',
        JSON.stringify({error: 'internal server error'}));
      return;
    }
    if (value && value.contentType != null) {
      accountingSend(response, 200, value.contentType, value.body);
      return;
    }
    if (value && value.error) {
      accountingSend(response, 400, 'application/json; charset=utf-8',
        JSON.stringify({error: value.error}));
      return;
    }
    accountingSend(response, 200, 'application/json; charset=utf-8',
      JSON.stringify(value));
  }).catch(function(error) {
    console.error('accounting request failed: ' + error.message);
    accountingSend(response, 500, 'application/json; charset=utf-8',
      JSON.stringify({error: 'internal server error'}));
  });
}

var HOSTNAME_RE = /^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/;
var USERNAME_RE = /^[A-Za-z0-9._][A-Za-z0-9._-]{0,63}$/;
var SESSION_RE = /^[A-Za-z0-9-]{1,64}$/;
var SHA256_RE = /^[0-9a-f]{64}$/;
var KEY_MIN_LENGTH = 16;

function sha256hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

// Rolling SHA-256 state per stored file. Appending a tail only hashes the new
// bytes: the append seeds its hash from the live state of the stored prefix
// instead of re-hashing it. A state is only trusted while the stored size
// matches it; renames, deletes and content changes drop the state and the file
// is hashed in full once to rebuild it.
var HASH_STATE_MAX = 10000;
var hashStates = new Map(); // stored file path -> {hash, hashed}

function rememberHashState(file, hash, hashed) {
  if (!hashStates.has(file) && hashStates.size >= HASH_STATE_MAX) {
    hashStates.delete(hashStates.keys().next().value);
  }
  hashStates.set(file, {hash: hash, hashed: hashed});
}

function liveHashState(file, hashed) {
  var state = hashStates.get(file);
  return state && state.hashed === hashed ? state : null;
}

function forgetHashState(file) {
  hashStates.delete(file);
}

// Index of active (unfinished) session copies per host so prune/list/gone can
// act without rescanning the whole data tree on every message.
var activeIndex = new Map(); // hostname -> Map(username:session -> {file, metaFile, stored})

function activeIndexKey(stored) {
  return stored.username + ':' + stored.session;
}

function indexActiveMeta(paths, stored) {
  if (!stored || stored.finished === true || !stored.hostname
      || !stored.username || !stored.session) return;
  var host = stored.hostname;
  var byHost = activeIndex.get(host);
  if (!byHost) {
    byHost = new Map();
    activeIndex.set(host, byHost);
  }
  byHost.set(activeIndexKey(stored), {
    file: paths.file,
    metaFile: paths.metaFile,
    stored: stored
  });
}

function unindexActiveMeta(paths, stored) {
  var host = stored && stored.hostname;
  var key = stored && stored.username && stored.session
    ? activeIndexKey(stored) : null;
  if (host && key) {
    var byHost = activeIndex.get(host);
    if (byHost) {
      byHost.delete(key);
      if (byHost.size === 0) activeIndex.delete(host);
    }
    return;
  }
  if (!paths || !paths.metaFile) return;
  activeIndex.forEach(function(byHost, h) {
    byHost.forEach(function(entry, k) {
      if (entry.metaFile === paths.metaFile || entry.file === paths.file) {
        byHost.delete(k);
      }
    });
    if (byHost.size === 0) activeIndex.delete(h);
  });
}

function safeEqualHex(a, b) {
  if (typeof a != 'string' || typeof b != 'string' || a.length != b.length) {
    return false;
  }
  var ab = Buffer.from(a, 'utf8');
  var bb = Buffer.from(b, 'utf8');
  try {
    return crypto.timingSafeEqual(ab, bb);
  } catch (error) {
    return false;
  }
}

function startDateFor(meta) {
  var value = Number(meta.startdate);
  return Number.isFinite(value) && value > 0 ? value : Date.now() / 1000;
}

function renderPaths(template, meta) {
  var relative = renderTemplate(template, {
    hostname: meta.hostname,
    username: meta.username,
    session: meta.session,
    kind: meta.kind,
    date: startDateFor(meta)
  });
  if (!isSafeRelative(relative)) {
    throw new Error('unsafe store path: ' + relative);
  }
  var file = path.join(dataDir, relative);
  return {
    dir: path.dirname(file),
    file: file,
    metaFile: file + META_SUFFIX,
    corruptFile: file + CORRUPT_SUFFIX
  };
}

function activePaths(meta) {
  return renderPaths(activeTemplate, meta);
}

function archivePaths(meta) {
  return renderPaths(storeTemplate, meta);
}

// Active snapshots are written to the active layout. A finished upload is
// written straight to the archive and then removes the active copy, so a
// completed session never remains in the active directory.
function targetPaths(meta) {
  return meta.finished === true ? archivePaths(meta) : activePaths(meta);
}

function hostkeyFile(hostname) {
  return path.join(dataDir, hostname, HOSTKEY_FILE);
}

// Returns true when the announce is valid, otherwise an error string.
function validate(message) {
  if (typeof message.id != 'number' || !Number.isInteger(message.id)) {
    return 'missing stream id';
  }
  if (!HOSTNAME_RE.test(message.hostname || '')) return 'bad hostname';
  if (!USERNAME_RE.test(message.username || '')) return 'bad username';
  if (!SESSION_RE.test(message.session || '')) return 'bad session';
  if (message.kind != 'log') return 'unsupported kind';
  if (!Number.isInteger(message.size) || message.size < 0) return 'bad size';
  if (message.size > maxSize) return 'upload too large';
  if (!SHA256_RE.test(message.sha256 || '')) return 'bad sha256';
  if (message.startdate != null
      && (!Number.isFinite(Number(message.startdate))
        || Number(message.startdate) <= 0)) {
    return 'bad startdate';
  }
  if (message.finished != null && typeof message.finished != 'boolean') {
    return 'bad finished';
  }
  if (message.offset != null
      && (!Number.isInteger(message.offset)
        || message.offset < 0
        || (!auditActive && message.offset > message.size))) {
    return 'bad offset';
  }
  if (message.hostkey != null
      && (typeof message.hostkey != 'string'
        || message.hostkey.length < KEY_MIN_LENGTH)) {
    return 'bad hostkey';
  }
  return null;
}

var hostkeyCache = new Map();
var HOSTKEY_CACHE_MAX = 1000;

function checkHostkey(message) {
  var file = hostkeyFile(message.hostname);
  var expected = null;
  var stat = null;
  try { stat = fs.statSync(file); } catch (error) {}
  if (stat) {
    var cached = hostkeyCache.get(file);
    if (cached && statMatches(cached, stat)) {
      expected = cached.expected;
    } else {
      expected = fs.readFileSync(file, 'utf-8').trim().toLowerCase();
      if (!hostkeyCache.has(file) && hostkeyCache.size >= HOSTKEY_CACHE_MAX) {
        hostkeyCache.delete(hostkeyCache.keys().next().value);
      }
      hostkeyCache.set(file, {mtimeMs: stat.mtimeMs, ctimeMs: stat.ctimeMs,
        size: stat.size, ino: stat.ino, expected: expected});
    }
  }
  if (expected) {
    if (!message.hostkey) return 'hostkey required';
    if (!safeEqualHex(sha256hex(message.hostkey), expected)) {
      return 'bad hostkey';
    }
    return null;
  }
  if (requireHostkey) return 'hostkey required';
  return null;
}

function loadMetaAt(paths) {
  if (!fs.existsSync(paths.metaFile)) return null;
  try {
    var stored = JSON.parse(fs.readFileSync(paths.metaFile, 'utf-8'));
    if (Number.isInteger(stored.size) && SHA256_RE.test(stored.sha256)) {
      return stored;
    }
  } catch (error) {
    console.error('error reading ' + paths.metaFile + ': ' + error.message);
  }
  return null;
}

function saveMetaAt(paths, meta) {
  var tmp = paths.metaFile + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(meta));
  fs.renameSync(tmp, paths.metaFile);
  if (meta && meta.finished === true) unindexActiveMeta(paths, meta);
  else indexActiveMeta(paths, meta);
}

function clearMetaAt(paths) {
  try { fs.rmSync(paths.metaFile, {force: true}); } catch (error) {}
  unindexActiveMeta(paths, null);
}

function removeStoredAt(paths, stored) {
  try { fs.rmSync(paths.file, {force: true}); } catch (error) {}
  try { fs.rmSync(paths.metaFile, {force: true}); } catch (error) {}
  unindexActiveMeta(paths, stored || null);
  forgetHashState(paths.file);
}

// Looks up the stored copy of a session in both layouts. The returned paths
// identify where the copy lives. Snapshots left in the archive layout by older
// receivers (finished:false) are moved back to the active layout.
function findStored(meta, activeRendered, archiveRendered) {
  var active = activeRendered || activePaths(meta);
  var archive = archiveRendered || archivePaths(meta);
  if (active.file === archive.file) {
    var stored = loadMetaAt(archive);
    if (stored) indexActiveMeta(archive, stored);
    return stored
      ? {stored: stored, paths: archive, finished: stored.finished === true}
      : null;
  }
  var activeMeta = loadMetaAt(active);
  var archiveMeta = loadMetaAt(archive);
  if (archiveMeta && archiveMeta.finished === true) {
    if (activeMeta) removeStoredAt(active, activeMeta);
    unindexActiveMeta(archive, archiveMeta);
    return {stored: archiveMeta, paths: archive, finished: true};
  }
  if (activeMeta) {
    if (archiveMeta) removeStoredAt(archive, archiveMeta);
    indexActiveMeta(active, activeMeta);
    return {stored: activeMeta, paths: active, finished: false};
  }
  if (archiveMeta) {
    if (archiveMeta.finished === false) {
      try {
        fs.mkdirSync(active.dir, {recursive: true});
        if (fs.existsSync(archive.file)) {
          fs.renameSync(archive.file, active.file);
        }
        forgetHashState(archive.file);
        unindexActiveMeta(archive, archiveMeta);
        saveMetaAt(active, archiveMeta);
        clearMetaAt(archive);
        console.log('moved active snapshot ' + archive.file + ' to '
          + active.file);
        return {stored: archiveMeta, paths: active, finished: false};
      } catch (error) {
        console.error('cannot move active snapshot ' + archive.file + ': '
          + error.message);
        indexActiveMeta(archive, archiveMeta);
      }
    }
    unindexActiveMeta(archive, archiveMeta);
    return {stored: archiveMeta, paths: archive, finished: true};
  }
  return null;
}

function markCorrupt(paths) {
  if (!fs.existsSync(paths.file)) {
    clearMetaAt(paths);
    return;
  }
  var target = paths.corruptFile;
  if (fs.existsSync(target)) {
    target = paths.corruptFile + '.' + Date.now();
  }
  fs.renameSync(paths.file, target);
  clearMetaAt(paths);
  forgetHashState(paths.file);
  console.log('moved corrupt ' + paths.file + ' to ' + target);
}

// Removes temporary files left behind by a previous receiver process. Files
// belonging to the current process are in-flight uploads and are kept.
var cleanupTempAt = new Map();
var CLEANUP_TEMP_INTERVAL_MS = 60000;
function cleanupTemp(paths) {
  var dir = paths && paths.dir;
  if (!dir) return;
  var now = Date.now();
  var last = cleanupTempAt.get(dir) || 0;
  if ((now - last) < CLEANUP_TEMP_INTERVAL_MS) return;
  cleanupTempAt.set(dir, now);
  if (cleanupTempAt.size > 5000) {
    cleanupTempAt.delete(cleanupTempAt.keys().next().value);
  }
  var prefix = path.basename(paths.file) + '.tmp.';
  var names;
  try {
    names = fs.readdirSync(dir);
  } catch (error) {
    return;
  }
  for (var i = 0; i < names.length; i++) {
    var name = names[i];
    if (!name.startsWith(prefix)) continue;
    var pid = parseInt(name.slice(prefix.length), 10);
    if (pid === process.pid) continue;
    try {
      fs.rmSync(path.join(dir, name), {force: true});
    } catch (error) {}
  }
}

var activeScanComplete = false;
var activeScanIntervalMs = 3000;
var lastActiveScanAt = 0;
function activeScanRoot() {
  var prefix = String(activeTemplate || '').split('<')[0].replace(/\/+$/, '');
  if (!prefix) return dataDir;
  var root = path.join(dataDir, prefix);
  return root;
}
function scanActiveCopies(force) {
  var now = Date.now();
  if (!force && activeScanComplete
      && (now - lastActiveScanAt) < activeScanIntervalMs) return;
  activeScanComplete = true;
  lastActiveScanAt = now;
  activeIndex.clear();
  function walk(dir) {
    var items;
    try {
      items = fs.readdirSync(dir, {withFileTypes: true});
    } catch (error) {
      return;
    }
    for (var i = 0; i < items.length; i++) {
      var item = items[i];
      var full = path.join(dir, item.name);
      if (item.isDirectory()) {
        walk(full);
        continue;
      }
      if (!item.isFile() || !item.name.endsWith(META_SUFFIX)) continue;
      var stored = loadMetaAt({metaFile: full});
      if (!stored || stored.finished === true) continue;
      var file = full.slice(0, -META_SUFFIX.length);
      indexActiveMeta({file: file, metaFile: full}, stored);
    }
  }
  var root = activeScanRoot();
  if (root === dataDir || !fs.existsSync(root)) {
    walk(dataDir);
  } else {
    walk(root);
    // Legacy/unexpected active metas outside the configured active root.
    if (path.dirname(root) === dataDir && root !== dataDir) {
      // active root is a direct child; also scan other top-level entries
      // except known large archive-only area when distinguishable? keep simple.
    }
  }
}

function restoreInPlaceAppend(stream) {
  if (!stream.inPlaceAppend) return;
  var originalSize = stream.inPlaceOriginalSize || 0;
  stream.inPlaceAppend = false;
  try {
    if (stream.fd != null) fs.ftruncateSync(stream.fd, originalSize);
    else if (stream.paths && stream.paths.file) {
      fs.truncateSync(stream.paths.file, originalSize);
    }
  } catch (error) {}
}

function abortStream(conn, stream) {
  stream.aborted = true;
  stream.writeQueue = null;
  stream.queuedBytes = 0;
  if (stream.inPlaceAppend && stream.writing) {
    stream.restoreOnWriteStop = true;
    conn.streams.delete(stream.meta.id);
    return;
  }
  restoreInPlaceAppend(stream);
  if (stream.fd != null) {
    try { fs.closeSync(stream.fd); } catch (error) {}
    stream.fd = null;
  }
  if (stream.tmpPath) {
    try { fs.rmSync(stream.tmpPath, {force: true}); } catch (error) {}
    stream.tmpPath = null;
  }
  conn.streams.delete(stream.meta.id);
}

function send(conn, message) {
  if (conn.ws.readyState === conn.ws.OPEN) {
    conn.ws.send(JSON.stringify(message));
  }
}

// High-volume per-stream lines (state replies, stored, in sync) are only shown
// when receiver_debug is on.
function debugLog(message) {
  if (debug) console.log(message);
}

function fail(conn, stream, reason) {
  var id = stream ? stream.meta.id : null;
  console.log('error for stream ' + id + ': ' + reason);
  if (stream) abortStream(conn, stream);
  send(conn, {type: 'error', id: id, message: reason, retryable: false});
}

function handleAnnounce(conn, message) {
  var error = validate(message);
  if (error) {
    send(conn, {type: 'error', id: message.id, message: error,
      retryable: false});
    return;
  }
  if (conn.streams.has(message.id)) {
    send(conn, {type: 'error', id: message.id, message: 'duplicate stream id',
      retryable: false});
    return;
  }
  var hostkeyError = checkHostkey(message);
  if (hostkeyError) {
    send(conn, {type: 'error', id: message.id, message: hostkeyError,
      retryable: false});
    return;
  }
  var sigResult = auditActive ? checkSignature(message) : null;
  if (sigResult && typeof sigResult == 'string') {
    send(conn, {type: 'error', id: message.id, message: sigResult,
      retryable: false});
    return;
  }

  var stream = {
    meta: {
      id: message.id,
      hostname: message.hostname,
      username: message.username,
      session: message.session,
      kind: message.kind,
      size: message.size,
      sha256: message.sha256,
      startdate: message.startdate != null
        ? Number(message.startdate) : Date.now() / 1000,
      finished: message.finished === true
    },
    offset: Number.isInteger(message.offset) && message.offset > 0
      ? message.offset : 0,
    storedSize: 0,
    phase: 'announced',
    mode: null,
    received: 0,
    hash: crypto.createHash('sha256'),
    fd: null,
    tmpPath: null,
    writeQueue: [],
    queuedBytes: 0,
    writing: false,
    writeError: null,
    pendingEnd: false,
    aborted: false,
    canonical: auditActive ? canonicalFromAnnounce(message) : null,
    sigClaimed: message.sig == null ? null : message.sig,
    verified: sigResult ? sigResult.verified : null,
    signedFlow: auditActive
      && (message.sigver != null || message.prev != null || message.sig != null),
    storedAtAnnounce: null,
    replaced: false,
    mismatch: false
  };
  var paths;
  var activeRendered;
  var archiveRendered;
  try {
    activeRendered = activePaths(stream.meta);
    archiveRendered = archivePaths(stream.meta);
    paths = stream.meta.finished === true ? archiveRendered : activeRendered;
    fs.mkdirSync(paths.dir, {recursive: true});
    stream.paths = paths;
  } catch (error) {
    send(conn, {type: 'error', id: message.id, message: error.message,
      retryable: false});
    return;
  }
  conn.streams.set(message.id, stream);

  var found = findStored(stream.meta, activeRendered, archiveRendered);
  if (found) {
    stream.storedSize = found.stored.size;
    if (stream.signedFlow) {
      stream.storedAtAnnounce = found.stored.size;
      var head = headFor(message.hostname, message.username, message.session);
      stream.mismatch = (message.prev == null ? null : message.prev)
        !== (head ? head.digest : null);
    }
    // Truncation: the announced size is smaller than the pointer, so the
    // sender's file shrank. Record it, report our real state and let the
    // uploader re-send in full; the fork is recorded when that lands.
    if (auditActive && stream.offset > 0 && stream.meta.size < stream.offset) {
      ledgerEvent('shrink', stream.canonical, stream.sigClaimed, stream.verified);
      send(conn, {type: 'state', id: message.id, exists: true,
        size: found.stored.size, sha256: found.stored.sha256,
        finished: found.finished, chain: chainField(message, message.prev)});
      debugLog('state for ' + message.hostname + '/' + message.username + '/'
        + message.session + ': shrink');
      return;
    }
    // The announce carries the size and hash the uploader wants to send, so a
    // full match is confirmed in this single reply and no data is transferred.
    var same = found.stored.size === stream.meta.size
      && found.stored.sha256 === stream.meta.sha256
      && !(stream.meta.finished === true && found.finished !== true);
    if (same) {
      conn.streams.delete(message.id);
      send(conn, {type: 'state', id: message.id, exists: true,
        size: found.stored.size, sha256: found.stored.sha256,
        finished: found.finished, synced: true,
        chain: chainField(message, message.prev)});
      debugLog('state for ' + message.hostname + '/' + message.username + '/'
        + message.session + ': in sync');
      return;
    }
    // The uploader announced a file pointer (offset): the bytes it believes we
    // already have. When our stored size equals it, the uploader sends only the
    // tail and we append it to the stored prefix. Append is the default and
    // needs no confirmation: in non-verbose mode we stay silent and only react
    // on end. A stored size that differs from the pointer is the go-wrong
    // signal, so we report our real size and the uploader uploads in full.
    var append = stream.meta.finished === false
      && found.finished === false
      && stream.offset > 0
      && found.stored.size === stream.offset;
    if (append) {
      stream.mode = 'append';
      var live = liveHashState(paths.file, found.stored.size);
      if (live) {
        stream.hash = live.hash.copy();
        stream.hashSeeded = true;
      }
      if (!verbose) {
        cleanupTemp(paths);
        cleanupTemp(activeRendered);
        cleanupTemp(archiveRendered);
        debugLog('state for ' + message.hostname + '/' + message.username + '/'
          + message.session + ': append at ' + found.stored.size + ' bytes');
        return;
      }
    }
    // Only clean stale temp files when we are about to receive/replace data.
    cleanupTemp(paths);
    cleanupTemp(activeRendered);
    cleanupTemp(archiveRendered);
    send(conn, {type: 'state', id: message.id, exists: true,
      size: found.stored.size, sha256: found.stored.sha256,
      finished: found.finished, chain: chainField(message, message.prev)});
    var label = append
      ? 'append at ' + found.stored.size + ' bytes'
      : 'exists (' + found.stored.size + ' bytes'
        + (found.finished ? ', finished)' : ', active)');
    debugLog('state for ' + message.hostname + '/' + message.username + '/'
      + message.session + ': ' + label);
  } else {
    if (stream.signedFlow) {
      var firstHead = headFor(message.hostname, message.username, message.session);
      stream.mismatch = (message.prev == null ? null : message.prev)
        !== (firstHead ? firstHead.digest : null);
    }
    // Only clean stale temp files when we are about to receive data.
    cleanupTemp(paths);
    send(conn, {type: 'state', id: message.id, exists: false,
      chain: chainField(message, message.prev)});
    debugLog('state for ' + message.hostname + '/' + message.username + '/'
      + message.session + ': empty');
  }
}

var reflinkSupport = null;

function appendCanUseReflink() {
  if (reflinkSupport != null) return reflinkSupport;
  var supported = false;
  var stamp = process.pid + '.' + crypto.randomBytes(6).toString('hex');
  var source = path.join(dataDir, '.reflink-probe-' + stamp + '.src');
  var target = path.join(dataDir, '.reflink-probe-' + stamp + '.dst');
  try {
    fs.writeFileSync(source, Buffer.alloc(4096, 1));
    fs.rmSync(target, {force: true});
    var result = null;
    if (process.platform == 'linux') {
      result = spawnSync('cp', ['--reflink=always', source, target],
        {stdio: 'ignore'});
    } else if (process.platform == 'darwin') {
      result = spawnSync('cp', ['-c', source, target], {stdio: 'ignore'});
    }
    supported = !!result && !result.error && result.status === 0;
  } catch (error) {}
  try { fs.rmSync(source, {force: true}); } catch (error) {}
  try { fs.rmSync(target, {force: true}); } catch (error) {}
  reflinkSupport = supported;
  return supported;
}

function openTemp(stream) {
  stream.tmpPath = stream.paths.file + '.tmp.' + process.pid + '.'
    + stream.meta.id;
  // An append verifies that the stored prefix plus tail matches sha256. With
  // reflink/CoW support, copy the prefix to a temporary file, append and rename;
  // otherwise append in place. When the prefix has a rolling hash state, the
  // stream hash was seeded from it and the prefix does not hash again.
  if (stream.mode == 'append') {
    if (appendCanUseReflink()) {
      var copied = false;
      try {
        if (fs.copyFileSync && fs.constants && fs.constants.COPYFILE_FICLONE) {
          fs.copyFileSync(stream.paths.file, stream.tmpPath,
            fs.constants.COPYFILE_FICLONE);
          copied = true;
        }
      } catch (error) {}
      if (!copied && fs.copyFileSync) {
        try {
          fs.copyFileSync(stream.paths.file, stream.tmpPath);
          copied = true;
        } catch (error) {}
      }
      if (copied) {
        stream.fd = fs.openSync(stream.tmpPath, 'r+');
        if (!stream.hashSeeded) {
          var inFd = fs.openSync(stream.paths.file, 'r');
          try {
            var buffer = Buffer.alloc(64 * 1024);
            var read;
            while ((read = fs.readSync(inFd, buffer, 0, buffer.length, null)) > 0) {
              stream.hash.update(buffer.subarray(0, read));
            }
          } finally {
            fs.closeSync(inFd);
          }
        }
        var stat = fs.fstatSync(stream.fd);
        stream.received = stat.size;
        return;
      }
      try { fs.rmSync(stream.tmpPath, {force: true}); } catch (error) {}
    }
    return openTempAppendInPlace(stream);
  }
  stream.fd = fs.openSync(stream.tmpPath, 'w');
}

function openTempAppendInPlace(stream) {
  stream.tmpPath = null;
  stream.inPlaceAppend = true;
  stream.inPlaceOriginalSize = 0;
  stream.fd = fs.openSync(stream.paths.file, 'r+');
  var stat = fs.fstatSync(stream.fd);
  stream.inPlaceOriginalSize = stat.size;
  stream.received = stat.size;
  if (!stream.hashSeeded) {
    var buffer2 = Buffer.alloc(64 * 1024);
    var readOffset = 0;
    while (readOffset < stat.size) {
      var read2 = fs.readSync(stream.fd, buffer2, 0,
        Math.min(buffer2.length, stat.size - readOffset), readOffset);
      if (read2 <= 0) break;
      stream.hash.update(buffer2.subarray(0, read2));
      readOffset += read2;
    }
  }
}

var STREAM_WRITE_QUEUE_MAX = 32 * 1024 * 1024;

function flushStreamWrites(conn, stream) {
  if (stream.writing || stream.aborted || !stream.writeQueue) return;
  if (stream.writeError) {
    if (stream.pendingEnd) {
      stream.pendingEnd = false;
      fail(conn, stream, stream.writeError);
    }
    return;
  }
  if (stream.writeQueue.length === 0) {
    if (stream.pendingEnd) {
      stream.pendingEnd = false;
      finalizeEnd(conn, stream);
    }
    return;
  }
  var item = stream.writeQueue.shift();
  stream.queuedBytes = Math.max(0, (stream.queuedBytes || 0) - item.data.length);
  var fd = stream.fd;
  if (fd == null) return;
  stream.writing = true;
  fs.write(fd, item.data, 0, item.data.length, item.offset,
    function(error) {
      stream.writing = false;
      if (stream.aborted) {
        if (stream.restoreOnWriteStop) {
          stream.restoreOnWriteStop = false;
          restoreInPlaceAppend(stream);
          if (stream.fd != null) {
            try { fs.closeSync(stream.fd); } catch (closeError) {}
            stream.fd = null;
          }
        }
        return;
      }
      if (stream.fd !== fd) return;
      if (error) {
        stream.writeError = 'cannot write temporary file: ' + error.message;
        stream.writeQueue = [];
        stream.queuedBytes = 0;
        if (stream.pendingEnd) {
          stream.pendingEnd = false;
          fail(conn, stream, stream.writeError);
        }
        return;
      }
      flushStreamWrites(conn, stream);
    });
}

function queueStreamWrite(conn, stream, data, offset) {
  stream.writeQueue.push({data: data, offset: offset});
  stream.queuedBytes = (stream.queuedBytes || 0) + data.length;
  flushStreamWrites(conn, stream);
}

function handleData(conn, stream, data) {
  if (stream.received + data.length > stream.meta.size) {
    fail(conn, stream, 'received more than the announced size');
    return;
  }
  if (stream.writeError) {
    fail(conn, stream, stream.writeError);
    return;
  }
  if ((stream.queuedBytes || 0) + data.length > STREAM_WRITE_QUEUE_MAX) {
    fail(conn, stream, 'write backlog too large');
    return;
  }
  try {
    if (stream.fd == null) openTemp(stream);
  } catch (error) {
    fail(conn, stream, 'cannot write temporary file: ' + error.message);
    return;
  }
  var offset = stream.received;
  stream.hash.update(data);
  stream.received += data.length;
  if (stream.phase == 'announced') stream.phase = 'data';
  queueStreamWrite(conn, stream, data, offset);
}

function handleEnd(conn, stream) {
  if (stream.writeError) {
    fail(conn, stream, stream.writeError);
    return;
  }
  if (stream.writing || (stream.writeQueue && stream.writeQueue.length > 0)) {
    stream.pendingEnd = true;
    return;
  }
  finalizeEnd(conn, stream);
}

function finalizeEnd(conn, stream) {
  if (stream.aborted) return;
  var fullState = stream.hash.copy();
  var digest = stream.hash.digest('hex');
  var append = stream.mode == 'append';
  // A full-mode tail we could not append (pointer not honored), or an append
  // whose prefix turned out stale, is reported as go-wrong: we send our real
  // size and keep the stream so the following replace resets it for a full
  // upload.
  if ((append && digest != stream.meta.sha256)
      || (!append && stream.received < stream.meta.size)) {
    send(conn, {type: 'state', id: stream.meta.id, exists: true,
      size: stream.storedSize, sha256: stream.meta.sha256,
      finished: stream.meta.finished,
      chain: chainField(stream.canonical || stream.meta,
        stream.canonical ? stream.canonical.prev : null)});
    resetForReplace(stream);
    debugLog('report size for ' + stream.meta.hostname + '/'
      + stream.meta.username + '/' + stream.meta.session + ': '
      + stream.storedSize + ' bytes');
    return;
  }
  if (stream.received != stream.meta.size) {
    fail(conn, stream, 'size mismatch, received ' + stream.received
      + ' of ' + stream.meta.size);
    return;
  }
  if (digest != stream.meta.sha256) {
    fail(conn, stream, 'sha256 mismatch');
    return;
  }
  if (stream.fd != null) {
    if (fsyncOnStore) {
      try { fs.fsyncSync(stream.fd); } catch (error) {}
    }
    try { fs.closeSync(stream.fd); } catch (error) {}
    stream.fd = null;
  }
  var paths = stream.paths || targetPaths(stream.meta);
  try {
    if (stream.tmpPath) {
      fs.renameSync(stream.tmpPath, paths.file);
      stream.tmpPath = null;
    } else if (!stream.inPlaceAppend) {
      fs.writeFileSync(paths.file, Buffer.alloc(0));
    }
    // Persist metadata after file content is in place; meta is saved atomically.
    if (fsyncOnStore) {
      try {
        var dirFd = fs.openSync(paths.dir, 'r');
        try { fs.fsyncSync(dirFd); } catch (ignored) {}
        try { fs.closeSync(dirFd); } catch (ignored) {}
      } catch (ignored) {}
    }
    saveMetaAt(paths, {
      hostname: stream.meta.hostname,
      username: stream.meta.username,
      session: stream.meta.session,
      kind: stream.meta.kind,
      size: stream.meta.size,
      sha256: digest,
      startdate: stream.meta.startdate,
      finished: stream.meta.finished === true,
      time: Date.now() / 1000
    });
    stream.inPlaceAppend = false;
    rememberHashState(paths.file, fullState, stream.meta.size);
    if (stream.meta.finished === true) {
      var active = activePaths(stream.meta);
      if (active.file !== paths.file) {
        removeStoredAt(active);
        console.log('archived ' + stream.meta.hostname + '/'
          + stream.meta.username + '/' + stream.meta.session);
      }
    }
  } catch (error) {
    fail(conn, stream, 'cannot store file: ' + error.message);
    return;
  }
  auditCompletion(stream);
  conn.streams.delete(stream.meta.id);
  send(conn, {type: 'ok', id: stream.meta.id});
  debugLog('stored ' + stream.meta.hostname + '/' + stream.meta.username
    + '/' + stream.meta.session + ' (' + stream.meta.size + ' bytes)');
}

// The transition this accepted node represents: append continues the chain,
// the first node has no predecessor, a full upload that replaces a stored
// copy or does not extend the chain is a fork, and a final copy that extends
// the chain exactly is a finished node. Only signed flows are recorded.
function auditCompletion(stream) {
  if (!auditActive || !stream.signedFlow) return;
  var prev = stream.canonical.prev == null ? null : stream.canonical.prev;
  var head = headFor(stream.meta.hostname, stream.meta.username,
    stream.meta.session);
  if (stream.mismatch) {
    ledgerEvent('chain_mismatch', stream.canonical, stream.sigClaimed,
      stream.verified);
  }
  var event;
  var forkOffset = null;
  if (stream.meta.finished === true) {
    if (!head && prev === null) event = 'accepted';
    else if (head && prev === head.digest) event = 'finished';
    else { event = 'fork'; forkOffset = head ? head.size : null; }
  } else if (stream.storedAtAnnounce == null && prev === null) {
    // the first node of a chain: the full upload the exists:false state
    // triggered is normal, not a fork
    event = 'accepted';
  } else if (stream.replaced) {
    // the go-wrong/replace path: content that is not the extension implied
    // by prev
    event = 'fork';
    forkOffset = stream.storedAtAnnounce != null
      ? stream.storedAtAnnounce : (head ? head.size : null);
  } else if (stream.mode === 'append') {
    event = 'append';
  } else if (head && prev === head.digest && !stream.mismatch) {
    event = 'append';
  } else {
    event = 'fork';
    forkOffset = head ? head.size : null;
  }
  ledgerEvent(event, stream.canonical, stream.sigClaimed, stream.verified,
    forkOffset);
  setHead(stream.meta.hostname, stream.meta.username, stream.meta.session,
    stream.canonical);
}

function handleSynced(conn, stream) {
  var found = findStored(stream.meta);
  if (!found || found.stored.sha256 != stream.meta.sha256) {
    fail(conn, stream, 'cannot confirm, remote state changed');
    return;
  }
  if (stream.meta.finished === true && !found.finished) {
    fail(conn, stream, 'cannot confirm, remote state changed');
    return;
  }
  conn.streams.delete(stream.meta.id);
  send(conn, {type: 'ok', id: stream.meta.id});
  debugLog('in sync ' + stream.meta.hostname + '/' + stream.meta.username
    + '/' + stream.meta.session);
}

// A replace/corrupt after a go-wrong tail: discard any partial temporary file,
// restore an in-place append to its original size and restart as a full upload.
function resetForReplace(stream) {
  stream.writeQueue = [];
  stream.queuedBytes = 0;
  stream.writing = false;
  stream.writeError = null;
  stream.pendingEnd = false;
  restoreInPlaceAppend(stream);
  if (stream.fd != null) {
    try { fs.closeSync(stream.fd); } catch (error) {}
    stream.fd = null;
  }
  if (stream.tmpPath) {
    try { fs.rmSync(stream.tmpPath, {force: true}); } catch (error) {}
    stream.tmpPath = null;
  }
  stream.mode = null;
  stream.received = 0;
  stream.hash = crypto.createHash('sha256');
  stream.phase = 'data';
  stream.replaced = true;
}

async function handleCorrupt(conn, stream) {
  try {
    if (stream.inPlaceAppend) {
      if (stream.writing) {
        stream.aborted = true;
        stream.writeQueue = [];
        stream.queuedBytes = 0;
        stream.pendingEnd = false;
        stream.restoreOnWriteStop = true;
        while (stream.writing || stream.restoreOnWriteStop) {
          await new Promise(function(resolve) { setTimeout(resolve, 1); });
        }
        stream.aborted = false;
      } else {
        restoreInPlaceAppend(stream);
        if (stream.fd != null) {
          try { fs.closeSync(stream.fd); } catch (error) {}
          stream.fd = null;
        }
      }
    }
    markCorrupt(stream.paths || targetPaths(stream.meta));
  } catch (error) {
    fail(conn, stream, 'cannot mark corrupt: ' + error.message);
    return;
  }
  if (stream.signedFlow) {
    ledgerEvent('corrupt', stream.canonical, stream.sigClaimed,
      stream.verified);
  }
  resetForReplace(stream);
}

var PRUNE_MAX_SESSIONS = 100000;
var LIST_KEY_CAP = 200000;

// Appends the tailer record (c:5, same shape as wslogin-server.js) to a log that is
// archived by pruning, with a note marking it as a deleted session. The
// payload records the size and SHA-256 of the file without the tailer.
// Empty logs get no tailer (same rule as wslogin-server.js write_tailer). Returns
// the final size and SHA-256 of the complete archived file.
function appendDeletedTailer(file) {
  var stat = fs.statSync(file);
  var size = stat.size;
  var endtime = Date.now() / 1000;
  if (size === 0) {
    return {size: 0, sha256: sha256hex(Buffer.alloc(0))};
  }
  var hash = crypto.createHash('sha256');
  var fd = fs.openSync(file, 'r');
  try {
    var buffer = Buffer.alloc(256 * 1024);
    var offset = 0;
    while (offset < size) {
      var read = fs.readSync(fd, buffer, 0, Math.min(buffer.length, size - offset),
        offset);
      if (read <= 0) break;
      hash.update(buffer.subarray(0, read));
      offset += read;
    }
  } finally { fs.closeSync(fd); }
  var contentSha256 = hash.copy().digest('hex');
  var tail = {t: endtime, c: 5, d: JSON.stringify({
    size: size,
    sha256: contentSha256,
    endtime: endtime,
    note: 'deleted session'
  })};
  var tailText = JSON.stringify(tail) + '\n';
  fs.appendFileSync(file, tailText);
  lastRecordCache.delete(file);
  hash.update(Buffer.from(tailText, 'utf8'));
  return {size: size + Buffer.byteLength(tailText), sha256: hash.digest('hex')};
}

// Moves a pruned active copy into the archive layout, appends the deleted-
// session tailer and updates the meta. When the final copy is already
// archived, the active copy is stale and is discarded. Returns true when a
// copy was archived, false when it was discarded.
function archiveDeletedCopy(stored, paths) {
  var meta = {
    hostname: stored.hostname,
    username: stored.username,
    session: stored.session,
    kind: stored.kind || 'log',
    startdate: stored.startdate
  };
  var archive = archivePaths(meta);
  var existing = loadMetaAt(archive);
  if (existing && existing.finished === true && archive.file !== paths.file) {
    removeStoredAt(paths, stored);
    return false;
  }
  if (archive.file !== paths.file) {
    fs.mkdirSync(archive.dir, {recursive: true});
    fs.renameSync(paths.file, archive.file);
    forgetHashState(paths.file);
  }
  unindexActiveMeta(paths, stored);
  var final = appendDeletedTailer(archive.file);
  forgetHashState(archive.file);
  saveMetaAt(archive, {
    hostname: meta.hostname,
    username: meta.username,
    session: meta.session,
    kind: meta.kind,
    size: final.size,
    sha256: final.sha256,
    startdate: meta.startdate,
    finished: true,
    time: Date.now() / 1000
  });
  if (archive.metaFile !== paths.metaFile) clearMetaAt(paths);
  if (auditActive) {
    var head = headFor(meta.hostname, meta.username, meta.session);
    ledgerEvent('deleted', {
      sigver: null, hostname: meta.hostname, username: meta.username,
      session: meta.session, kind: meta.kind, size: final.size,
      sha256: final.sha256, offset: 0, startdate: meta.startdate,
      finished: true, prev: head ? head.digest : null
    }, null, null);
    chainHeads.delete(meta.hostname + '/' + meta.username + '/' + meta.session);
  }
  return true;
}

// Prunes active copies of a host whose (username, session) key is in the
// action set. mode 'delete' prunes exactly the listed sessions (gone
// signal), mode 'keep' prunes every active copy of the host not listed
// (full list sync). Pruned copies are archived with a deleted-session
// tailer, never deleted. Finished archives are final records and are never
// touched.
function pruneActiveCopies(hostname, keys, mode) {
  // Rebuild on demand so externally added/restored active copies are found
  // even after the initial scan on a long-lived receiver. Throttled to avoid
  // a full dataDir walk on every prune/list/gone message.
  scanActiveCopies(false);
  var byHost = activeIndex.get(hostname);
  if (!byHost) return 0;
  var pruned = 0;
  var entries = Array.from(byHost.entries());
  for (var i = 0; i < entries.length; i++) {
    var key = entries[i][0];
    var entry = entries[i][1];
    if ((mode == 'keep') === keys.has(key)) continue;
    var stored = entry.stored;
    var paths = {file: entry.file, metaFile: entry.metaFile};
    try {
      if (!fs.existsSync(entry.file)) {
        removeStoredAt(paths, stored);
        continue;
      }
      // Re-read meta defensively; index may be stale after external changes.
      var current = loadMetaAt(paths) || stored;
      if (current.finished === true) {
        unindexActiveMeta(paths, current);
        continue;
      }
      if (archiveDeletedCopy(current, paths)) {
        console.log('archived deleted session ' + paths.file);
        pruned++;
      } else {
        unindexActiveMeta(paths, current);
      }
    } catch (error) {
      console.error('cannot archive ' + paths.file + ': ' + error.message);
    }
  }
  return pruned;
}

// gone/list: the uploader reports sessions it no longer has locally, so
// active snapshots of cleaned-up sessions do not linger as strays. A list
// may arrive in chunks; the keys accumulate on the connection until the
// chunk with last:true triggers the prune. An empty list is ignored: a
// scan that finds nothing (unmounted session_dir, config change) must not
// archive every active copy of the host as deleted.
function handlePrune(conn, message) {
  if (!HOSTNAME_RE.test(message.hostname || '')) return;
  var hostkeyError = checkHostkey(message);
  if (hostkeyError) {
    console.log('prune from ' + message.hostname + ' rejected: ' + hostkeyError);
    return;
  }
  var entries = message.type == 'gone'
    ? [{username: message.username, session: message.session}]
    : message.sessions;
  if (!Array.isArray(entries) || entries.length > PRUNE_MAX_SESSIONS) return;
  var keys = new Set();
  for (var i = 0; i < entries.length; i++) {
    var entry = entries[i] || {};
    if (!USERNAME_RE.test(entry.username || '')
        || !SESSION_RE.test(entry.session || '')) {
      if (conn.listKeys) { conn.listHost = null; conn.listKeys = null; }
      return;
    }
    keys.add(entry.username + ':' + entry.session);
  }
  if (message.type == 'gone') {
    var removed = pruneActiveCopies(message.hostname, keys, 'delete');
    var line = 'prune gone from ' + message.hostname + ': '
      + removed + ' active copy/copies archived as deleted';
    if (removed > 0) console.log(line);
    else debugLog(line);
    return;
  }
  if (conn.listHost !== message.hostname) {
    conn.listHost = message.hostname;
    conn.listKeys = new Set();
  }
  keys.forEach(function(key) { conn.listKeys.add(key); });
  if (conn.listKeys.size > LIST_KEY_CAP) {
    console.log('prune list from ' + message.hostname + ': too many entries, ignored');
    conn.listHost = null;
    conn.listKeys = null;
    return;
  }
  if (message.last !== true) return;
  keys = conn.listKeys;
  conn.listHost = null;
  conn.listKeys = null;
  if (keys.size === 0) {
    debugLog('prune list from ' + message.hostname + ': empty list, nothing pruned');
    return;
  }
  var archived = pruneActiveCopies(message.hostname, keys, 'keep');
  var line = 'prune list from ' + message.hostname + ': '
    + archived + ' active copy/copies archived as deleted';
  if (archived > 0) console.log(line);
  else debugLog(line);
}

function handleText(conn, raw) {
  var message;
  try {
    message = JSON.parse(raw);
  } catch (error) {
    send(conn, {type: 'error', id: null, message: 'invalid json',
      retryable: false});
    return;
  }
  if (message.type == 'upload') {
    handleAnnounce(conn, message);
    return;
  }
  if (message.type == 'gone' || message.type == 'list') {
    handlePrune(conn, message);
    return;
  }
  if (message.id == null) return;
  var stream = conn.streams.get(message.id);
  if (!stream) return;
  switch (message.type) {
    case 'synced': handleSynced(conn, stream); break;
    case 'corrupt':
      handleCorrupt(conn, stream).catch(function(error) {
        console.error('message handler failed: ' + error.message);
      });
      break;
    case 'replace': resetForReplace(stream); break;
    case 'end': handleEnd(conn, stream); break;
    default: break;
  }
}

function handleBinary(conn, data) {
  if (data.length < 4) return;
  var id = data.readUInt32BE(0);
  var stream = conn.streams.get(id);
  if (!stream) return;
  handleData(conn, stream, data.subarray(4));
}

function handleConnection(ws, request) {
  var remote = request && request.socket
    ? request.socket.remoteAddress : 'unknown';
  var conn = {ws: ws, streams: new Map()};
  console.log('connection from ' + remote);
  ws.on('message', function(data, isBinary) {
    try {
      if (isBinary) {
        handleBinary(conn, Buffer.isBuffer(data) ? data : Buffer.from(data));
      } else {
        handleText(conn, Buffer.isBuffer(data) ? data.toString()
          : String(data));
      }
    } catch (error) {
      // one handler throwing must not take down the receiver for every
      // other host that happens to be connected on this port
      console.error('message handler failed: ' + error.message);
    }
  });
  ws.on('close', function() {
    for (var stream of conn.streams.values()) {
      abortStream(conn, stream);
    }
    conn.streams.clear();
    console.log('connection from ' + remote + ' closed');
  });
  ws.on('error', function(error) {
    console.error('websocket error: ' + error.message);
  });
}

function requestHandler(request, response) {
  if (auditApi) {
    var url;
    try {
      url = new URL(request.url, 'http://localhost');
    } catch (error) {
      accountingSend(response, 400, 'application/json; charset=utf-8',
        JSON.stringify({error: 'bad request'}));
      return;
    }
    if (url.pathname.indexOf('/api/accounting/') === 0) {
      accounting(request, response);
      return;
    }
    if (accountingPlayback && accountingPlayback.enabled) {
      if (url.pathname === '/api/playback'
          || url.pathname.startsWith('/api/playback/')) {
        accountingPlayback.handle(request, response, url).catch(function(error) {
          console.error('playback request failed: ' + error.message);
          if (!response.headersSent) {
            accountingSend(response, 500, 'application/json; charset=utf-8',
              JSON.stringify({error: 'internal server error'}));
          } else if (!response.writableEnded) {
            response.end();
          }
        });
        return;
      }
      if (url.pathname === '/' || url.pathname === '/playback') {
        response.statusCode = 302;
        response.setHeader('Location', '/playback/');
        response.end('');
        return;
      }
      if (url.pathname === '/playback/login') {
        accountingPlayback.serveStatic(response, 'login.html');
        return;
      }
      if (url.pathname === '/playback/' || url.pathname.startsWith('/playback/')) {
        var asset = url.pathname.slice('/playback/'.length) || 'index.html';
        accountingPlayback.serveStatic(response, asset);
        return;
      }
    }
  }
  response.statusCode = 404;
  response.end('');
}

var httpServer = http.createServer(requestHandler);

var httpsServer = null;
var sslOptions = null;
try {
  sslOptions = loadSslOptions(config, {baseDir: __dirname});
} catch (error) {
  console.error('ssl configuration error: ' + error.message);
  process.exit(1);
}
if (sslOptions) {
  httpsServer = https.createServer(sslOptions, requestHandler);
  console.log('https enabled using ' + sslOptions.certFile
    + (sslOptions.selfSigned ? ' (self-signed)' : ''));
}

var allowHttp = allowPlaintext(config);
if (!httpsServer && !allowHttp) {
  console.error('plain http is disabled but https is not enabled, '
    + 'there is nothing to serve');
  process.exit(1);
}

var server;
if (httpsServer && allowHttp) {
  server = net.createServer(function(socket) {
    socket.once('data', function(chunk) {
      socket.pause();
      socket.unshift(chunk);
      if (chunk[0] === 0x16) {
        httpsServer.emit('connection', socket);
      } else {
        httpServer.emit('connection', socket);
        socket.resume();
      }
    });
  });
} else if (httpsServer) {
  server = httpsServer;
} else {
  server = httpServer;
}

// In combined ws/wss mode the net server forwards the socket to the http or
// https server, so upgrade events happen on those servers, not on the net
// server. Handle upgrades on both and let ws complete the handshake.
var wss = new WebSocketServer({noServer: true, maxPayload: MAX_PAYLOAD});
wss.on('connection', handleConnection);
function handleUpgrade(request, socket, head) {
  wss.handleUpgrade(request, socket, head, function(ws) {
    wss.emit('connection', ws, request);
  });
}
httpServer.on('upgrade', handleUpgrade);
if (httpsServer) httpsServer.on('upgrade', handleUpgrade);

server.listen(port, function() {
  console.log('receiver listening on port ' + port
    + (httpsServer ? (allowHttp ? ' (ws and wss)' : ' (wss only)') : ' (ws)')
    + '.');
});

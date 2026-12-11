'use strict';

// termd-bridge.js - wslogin side of the bundled termd daemon (termd/termd.js).
//
// In termd mode wslogin-server is a thin proxy: a per-session termd
// daemon (spawned as the session user) owns the shell pty, the terminal
// model and the recording; wslogin authenticates browser clients and
// relays frames between the websocket and the daemon's unix socket.
// termdLink returns a node-pty compatible adapter so wire_session works
// unchanged: file=false (the daemon logs).

const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');
const { EventEmitter } = require('events');
const WebSocket = require('ws');

var deps = null;

function init(d) {
  deps = d;
}

function termdDir(username) {
  return path.join(deps.termdBase, username);
}

function termdSockPath(username, id) {
  return path.join(termdDir(username), id + '.sock');
}

// Helper commands (setfacl, the per-user mkdir) run asynchronously with a
// timeout instead of spawnSync: a lost child-exit event in libuv hung the
// whole daemon in spawnSync's nested loop on the first login after boot
// (the child was already a zombie, the event never arrived, and only a
// restart recovered). Async keeps the event loop serving, and the timeout
// bounds the damage when the event is lost again.
var HELPER_TIMEOUT_MS = 10000;
function runHelper(cmd, args, cb) {
  var child;
  try {
    child = deps.spawn(cmd, args, { stdio: ['ignore', 'ignore', 'pipe'] });
  } catch (e) {
    cb({ status: null, error: e, stderr: '' });
    return;
  }
  var stderr = '';
  if (child.stderr) child.stderr.on('data', function (chunk) {
    if (stderr.length < 65536) stderr += chunk.toString('utf8').slice(0, 65536 - stderr.length);
  });
  var done = false;
  var finish = function (result) {
    if (done) return;
    done = true;
    clearTimeout(timer);
    result.stderr = (result.stderr || '') + stderr;
    cb(result);
  };
  var timer = setTimeout(function () {
    try { child.kill('SIGKILL'); } catch (e) {}
    finish({ status: null, timedOut: true });
  }, HELPER_TIMEOUT_MS);
  child.on('error', function (e) { finish({ status: null, error: e }); });
  child.on('exit', function (code, signal) { finish({ status: code, signal: signal }); });
}

// Directory layout: the base is owned by
// the service user with the session user ACL-granted +wx, the per-user
// directory is created (as the service user, then handed to the user) and
// inherits the base default ACL that keeps the service user in.
// The ACLs are per-boot state in /run, so a user is prepared once per
// process lifetime: repeat logins skip the helper forks entirely.
var termd_ready = Object.create(null);
function ensureTermdDir(username, cb) {
  var base = deps.termdBase;
  try { fs.mkdirSync(base, { recursive: true, mode: 0o755 }); } catch (e) {}
  if (termd_ready[username]) { cb(); return; }
  // one setfacl call sets both the user's access entry (the mask is set
  // explicitly: '+wx' is rejected as EINVAL by setfacl 2.3.x on tmpfs) and
  // the base default ACL that keeps the service user in
  runHelper('setfacl', ['-m', 'u:' + username + ':rwx,m::rwx',
    '-m', 'd:u:' + deps.wsloginUser + ':rwx', base], function (acl) {
    if (acl.status !== 0) console.error('setfacl ' + base + ' for ' + username + ' failed: ' + acl.stderr);
    var dir = termdDir(username);
    var u = deps.lookupUser(username);
    try {
      fs.mkdirSync(dir, { recursive: true, mode: 0o750 });
      var stat = fs.statSync(dir);
      if (u && u.uid != null && stat.uid !== u.uid) {
        // the service umask masks the inherited ACL, so restore the mask
        // before handing the dir to the user; afterwards only the user
        // could change it
        fs.chmodSync(dir, 0o770);
        fs.chownSync(dir, u.uid, u.gid);
      }
      termd_ready[username] = true;
    } catch (e) {
      console.error('cannot prepare ' + dir + ': ' + e.message);
    }
    cb();
  });
}

// The session log dir of a user: created by wslogin (so it lives in
// session_dir, which the service user owns) with the session user
// ACL-granted rwx (daemons started by the user write the recording
// there) and a default ACL that keeps the service user rw on the logs
// (tailer, finish rename) and their dir.
// Like the termd registry, the ACLs are prepared once per user.
var log_ready = Object.create(null);
function ensureLogDir(username, cb) {
  var dir;
  try {
    dir = path.dirname(deps.sessionLogPath(username, 'x'));
  } catch (e) {
    cb(e);
    return;
  }
  if (log_ready[username]) { cb(); return; }
  try { fs.mkdirSync(dir, { recursive: true }); } catch (e) {}
  runHelper('setfacl', ['-m', 'u:' + username + ':rwx',
    '-m', 'd:u:' + deps.wsloginUser + ':rw', dir], function (acl) {
    if (acl.status !== 0) {
      console.error('setfacl log dir for ' + username + ' failed: ' + acl.stderr);
    } else {
      log_ready[username] = true;
    }
    cb();
  });
}

function readFirstLine(file) {
  var fd = null;
  try {
    fd = fs.openSync(file, 'r');
    var buffer = Buffer.alloc(64 * 1024);
    var read = fs.readSync(fd, buffer, 0, buffer.length, 0);
    var text = buffer.toString('utf8', 0, read);
    var newline = text.indexOf('\n');
    return newline >= 0 ? text.slice(0, newline) : text;
  } catch (e) { return null; } finally {
    if (fd != null) { try { fs.closeSync(fd); } catch (e) {} }
  }
}

function termdSpawn(username, sessioncookie, cols, rows, meta, cb) {
  var u = deps.lookupUser(username);
  if (!u) { cb(new Error('user ' + username + ' not found')); return; }
  var logfile;
  try {
    logfile = deps.sessionLogPath(username, sessioncookie);
  } catch (e) {
    cb(e);
    return;
  }
  ensureTermdDir(username, function () {
    ensureLogDir(username, function () {
      spawnTermd(u, logfile, username, sessioncookie, cols, rows, meta, cb);
    });
  });
}

function spawnTermd(u, logfile, username, sessioncookie, cols, rows, meta, cb) {
  var prefix = deps.userRunPrefix(username);
  var args = ['env',
    'HOME=' + u.home, 'USER=' + username, 'LOGNAME=' + username,
    'SHELL=' + (u.shell || '/bin/bash'), 'PATH=/usr/local/bin:/usr/bin:/bin',
    'LANG=en_US.UTF-8', 'COLORTERM=truecolor',
    'TERMD_DIR=' + termdDir(username),
    'TERMD_LOG=' + logfile,
    'TERMD_PROXY_UID=' + process.getuid(),
    'TERMD_COOKIE=' + sessioncookie];
  if (meta.viewid) args.push('VIEWID=' + meta.viewid);
  if (meta.viewurl) args.push('VIEWURL=' + meta.viewurl);
  if (meta.shareid) args.push('SHAREID=' + meta.shareid);
  if (meta.shareurl) args.push('SHAREURL=' + meta.shareurl);
  args.push(deps.nodeCommand, deps.termdCommand, 'session', String(cols), String(rows));
  var child = spawn(prefix[0], prefix.slice(1).concat(args), { detached: true, stdio: 'ignore', cwd: '/' });
  child.unref();
  // Identify the daemon by its own log header (c:4 carries the cookie it
  // was spawned with and its socket path): scanning the registry by mtime
  // is racy, socket connects update the mtime and concurrent spawns are
  // indistinguishable. The daemon writes the header before it listens.
  var header = function () {
    var d;
    try {
      var line = readFirstLine(logfile);
      if (line == null) return null;
      d = JSON.parse(line);
    } catch (e) { return null; }
    if (!d || d.c !== 4) return null;
    try {
      var m = JSON.parse(d.d);
      if (m.sessioncookie !== sessioncookie || !m.termd) return null;
      return path.basename(String(m.termd)).replace(/\.sock$/, '');
    } catch (e) { return null; }
  };
  // Ramped poll: the daemon usually writes its header in tens of ms, so
  // start fast and back off instead of paying a flat 200 ms per try; the
  // deadline keeps the old ~10 s bound.
  var deadline = Date.now() + 10000;
  var delay = 25;
  var poll = function () {
    var id = header();
    if (id) { cb(null, id); return; }
    if (Date.now() > deadline) { cb(new Error('termd daemon did not write its log header')); return; }
    setTimeout(poll, delay);
    delay = Math.min(delay * 2, 200);
  };
  poll();
}

function probeSock(sockPath, cb) {
  var ws = new WebSocket('ws+unix://' + sockPath);
  var done = false;
  var finish = function (info) { if (done) return; done = true; try { ws.close(); } catch (e) {} cb(info); };
  var timer = setTimeout(function () { finish(null); }, 1000);
  ws.on('open', function () {
    ws.on('message', function (raw) {
      var m = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
      if (String.fromCharCode(m[0]) !== '\x00') return;
      var j;
      try { j = JSON.parse(m.slice(1).toString('utf8')); } catch (e) { return; }
      if (j.cmd === 'sessions' && j.list && j.list.length) { clearTimeout(timer); finish(j.list[0]); }
    });
    ws.send('\x00' + JSON.stringify({ cmd: 'list' }));
  });
  ws.on('error', function () { clearTimeout(timer); finish(null); });
}

function termdList(username, cb) {
  var ids = [];
  try {
    for (const f of fs.readdirSync(termdDir(username))) {
      if (f.endsWith('.sock')) ids.push(f.slice(0, -5));
    }
  } catch (e) { cb([]); return; }
  var out = [];
  var pending = ids.length;
  if (pending === 0) { cb(out); return; }
  ids.forEach(function (id) {
    probeSock(termdSockPath(username, id), function (info) {
      if (info) out.push(info);
      if (--pending === 0) cb(out);
    });
  });
}

// The rendered screen of a daemon (picker snapshots): attach read-only,
// collect the snapshot frames, settle when the frames stop arriving.
function termdSnapshot(username, id, cb) {
  var ws = new WebSocket('ws+unix://' + termdSockPath(username, id));
  var snap = '';
  var snapshotSeen = false;
  var cols = 80, rows = 24;
  var done = false;
  var settle = null;
  var finish = function () {
    if (done) return;
    done = true;
    if (settle) clearTimeout(settle);
    try { ws.close(); } catch (e) {}
    cb(snapshotSeen ? { serialized: snap, cols: cols, rows: rows } : null);
  };
  var timer = setTimeout(finish, 2000);
  ws.on('open', function () { ws.send('\x00' + JSON.stringify({ cmd: 'attach', id: id, view: true })); });
  var settleOn = function () {
    if (!snapshotSeen) return;
    if (settle) clearTimeout(settle);
    settle = setTimeout(function () { clearTimeout(timer); finish(); }, 250);
  };
  ws.on('message', function (raw) {
    var m = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
    var kind = String.fromCharCode(m[0]);
    var body = m.slice(1).toString('utf8');
    if (kind === '\x01') {
      if (!snapshotSeen) { snap = body; snapshotSeen = true; }
      if (settle) clearTimeout(settle);
      settle = setTimeout(function () { clearTimeout(timer); finish(); }, 250);
      return;
    }
    try {
      var j = JSON.parse(body);
      if (j.cmd === 'attached') { cols = j.cols; rows = j.rows; }
      else if (j.cmd === 'resize' && snapshotSeen) {
        // a live resize landing during the settle window is already baked
        // into the collected snapshot, so the geometry must follow it
        cols = j.cols; rows = j.rows;
        settleOn();
      } else if (j.cmd === 'b64' && snapshotSeen) {
        // binary output landing after the snapshot cannot be embedded in
        // this collector's string contract (the browser picker writes the
        // string as utf8, which would corrupt the bytes); the daemon's
        // serialize already carries everything the model saw up to the
        // snapshot, so the thumbnail stays best-effort: only the settle
        // window extends, the bytes themselves are not appended
        settleOn();
      }
    } catch (e) {}
  });
  ws.on('error', function () { clearTimeout(timer); finish(); });
  ws.on('close', function () { if (settle) clearTimeout(settle); settle = setTimeout(function () { clearTimeout(timer); finish(); }, 250); });
}

// node-pty compatible adapter over the daemon socket. wire_session uses
// .on('data'|'resize'|'exit'), .write(), .resize(), .kill(), .cols/.rows,
// .main and .file (false: the daemon writes the session log itself).
function termdLink(username, id, view) {
  var link = new EventEmitter();
  link.cols = 80;
  link.rows = 24;
  link.main = false;
  link.file = false;
  link.termd = id;
  var ws = new WebSocket('ws+unix://' + termdSockPath(username, id));
  var opened = false;
  var pendingResize = null;
  ws.on('open', function () {
    opened = true;
    ws.send('\x00' + JSON.stringify({ cmd: 'attach', id: id, view: view === true }));
    if (pendingResize) {
      ws.send('\x00' + JSON.stringify({ cmd: 'resize', cols: pendingResize[0], rows: pendingResize[1] }));
      pendingResize = null;
    }
  });
  ws.on('message', function (raw) {
    var m = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
    var kind = String.fromCharCode(m[0]);
    var body = m.slice(1);
    if (kind === '\x01') { link.emit('data', body); return; }
    var j;
    try { j = JSON.parse(body.toString('utf8')); } catch (e) { return; }
    if (j.cmd === 'resize') {
      link.cols = j.cols; link.rows = j.rows;
      link.emit('resize');
    } else if (j.cmd === 'b64') {
      // the daemon sends this for every non-utf8 pty chunk; decode it back to
      // the raw bytes so wire_session's utf8 check routes it to the b64
      // channel and binary output reaches the browser like in cli mode
      link.emit('data', Buffer.from(j.data, 'base64'));
    } else if (j.cmd === 'exit') {
      link.exitCode = j.status;
      link.emit('exit', j.status);
    }
  });
  ws.on('close', function () { link.dead = true; link.emit('linkclose'); });
  ws.on('error', function (e) {
    if (!opened) link.emit('linkerror', e);
  });
  link.write = function (s) { if (ws.readyState === 1) ws.send('\x01' + s); };
  link.resize = function (c, r) {
    if (ws.readyState === 1) ws.send('\x00' + JSON.stringify({ cmd: 'resize', cols: c, rows: r }));
    else if (!opened) pendingResize = [c, r];
  };
  link.kill = function () { if (ws.readyState === 1) ws.send('\x00' + JSON.stringify({ cmd: 'kill' })); };
  link.close = function () { try { ws.close(); } catch (e) {} };
  return link;
}

module.exports = {
  init: init,
  ensureTermdDir: ensureTermdDir,
  ensureLogDir: ensureLogDir,
  termdSpawn: termdSpawn,
  termdList: termdList,
  termdSnapshot: termdSnapshot,
  termdLink: termdLink,
  probeSock: probeSock,
  termdSockPath: termdSockPath
};

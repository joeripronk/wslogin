#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const { WebSocket } = require('ws');
const { match: matchTemplate } = require('./template');
const audit = require('./audit');

const MAX_ATTEMPTS = 5;
const UPLOAD_TIMEOUT_MS = 300000;
const CHUNK_SIZE = 1024 * 1024;
const DEFAULT_HIGH_WATER_MARK = 4 * 1024 * 1024;
const DEFAULT_CONNECTIONS = 4;
const RETRY_BASE_MS = 1000;
const LOG_SUFFIX = '.json';
const FINISHED_SUFFIX = '.done';
const UPLOADED_SUFFIX = '.uploaded';
const MAX_UPLOADED_TRACKED = 10000;
const MIN_ACTIVE_SNAPSHOT_MS = 250;

function configBool(config, name, fallback) {
  if (!(name in config)) return fallback;
  var value = String(config[name]).toLowerCase();
  return !(value == '0' || value == 'false' || value == 'no' || value == 'off');
}

function configInt(config, name, fallback) {
  if (!(name in config)) return fallback;
  var value = parseInt(config[name], 10);
  return Number.isFinite(value) ? value : fallback;
}

function delay(ms) {
  return new Promise(function(resolve) { setTimeout(resolve, ms); });
}

function websocketUrl(url) {
  var target = new URL(url);
  if (target.protocol == 'http:') target.protocol = 'ws:';
  else if (target.protocol == 'https:') target.protocol = 'wss:';
  if (target.protocol != 'ws:' && target.protocol != 'wss:') {
    throw new Error('unsupported protocol ' + target.protocol);
  }
  return target;
}

var MAX_HASH_STATES = 10000;

function rememberHashState(states, file, hash, size, mtimeMs) {
  if (!states) return;
  if (!states.has(file) && states.size >= MAX_HASH_STATES) {
    states.delete(states.keys().next().value);
  }
  states.set(file, {hash: hash, size: size, mtimeMs: mtimeMs});
}

async function hashFileRange(file, start, size, hash) {
  var target = size - start;
  var read = 0;
  if (target > 0) {
    var stream = fs.createReadStream(file, {start: start, end: size - 1});
    await new Promise(function(resolve, reject) {
      stream.on('data', function(chunk) {
        var remaining = target - read;
        if (chunk.length > remaining) chunk = chunk.subarray(0, remaining);
        if (chunk.length > 0) {
          hash.update(chunk);
          read += chunk.length;
        }
      });
      stream.on('error', reject);
      stream.on('end', resolve);
    });
  }
  return read;
}

// Reads exactly [start, size) into memory, or returns null when the file
// cannot provide that range (shrunk or unreadable while reading).
async function readRange(file, start, size) {
  var length = size - start;
  if (length <= 0) return Buffer.alloc(0);
  var handle = null;
  try {
    handle = await fs.promises.open(file, 'r');
    var buffer = Buffer.allocUnsafe(length);
    var read = 0;
    while (read < length) {
      var result = await handle.read(buffer, read, length - read, start + read);
      if (!result.bytesRead) break;
      read += result.bytesRead;
    }
    return read === length ? buffer : null;
  } catch (error) {
    return null;
  } finally {
    if (handle) { try { await handle.close(); } catch (ignored) {} }
  }
}

// A snapshot's new bytes are hashed before they can be announced, and then
// read from disk a second time to be sent. Deltas up to this size are read
// once into memory instead: hashed here and handed to the transport.
var MAX_TAIL_CACHE = 4 * 1024 * 1024;

// Hashes a snapshot of the file. Active logs keep growing while they are read,
// so the size is fixed up front and only those bytes are hashed. The uploaded
// snapshot is therefore always a consistent prefix of the log. A rolling hash
// state per file keeps the hot path cheap: pure growth only hashes the new
// bytes; a shrink or a same-size change invalidates the state and the whole
// file is hashed again, so a rewrite is still detected.
async function hashFileStream(file, states, knownStat) {
  // knownStat comes from the scan that queued this upload: reusing it saves a
  // stat, and a file rewritten since then cannot slip through because the
  // exact byte count is verified below
  var stat = knownStat || await fs.promises.stat(file);
  var state = states ? states.get(file) : null;
  var hash;
  var tailStart = 0;
  if (state && stat.size >= state.size
      && (stat.size > state.size || stat.mtimeMs === state.mtimeMs)) {
    hash = state.hash;
    tailStart = state.size;
  } else {
    hash = crypto.createHash('sha256');
  }
  var delta = stat.size - tailStart;
  var tail = delta > 0 && delta <= MAX_TAIL_CACHE
    ? await readRange(file, tailStart, stat.size) : null;
  var read = tail ? tail.length : await hashFileRange(file, tailStart,
    stat.size, hash);
  if (read !== delta) {
    // the file shrank or was rewritten while being read: the hash covers
    // fewer bytes than the announced size would claim, and the rolling state
    // no longer matches the file. Drop it and let the retry start over.
    if (states) states.delete(file);
    var error = new Error('file changed while hashing');
    error.retryable = true;
    throw error;
  }
  if (tail) hash.update(tail);
  rememberHashState(states, file, hash, stat.size, stat.mtimeMs);
  return {size: stat.size, sha256: hash.copy().digest('hex'),
    tail: tail ? {start: tailStart, data: tail} : null};
}

// Session logs are JSON lines; the first record's timestamp is the start time.
// Fall back to the file modification time when it cannot be read.
var startDateCache = new Map();
async function readStartDate(file) {
  var cached = startDateCache.get(file);
  if (cached && Number.isFinite(cached.value)) return cached.value;
  var handle = null;
  try {
    handle = await fs.promises.open(file, 'r');
    var buffer = Buffer.alloc(4096);
    var result = await handle.read(buffer, 0, buffer.length, 0);
    var line = buffer.toString('utf-8', 0, result.bytesRead).split('\n')[0];
    var record = JSON.parse(line);
    if (Number.isFinite(record.t) && record.t > 0) {
      startDateCache.set(file, {value: record.t});
      if (startDateCache.size > 10000) startDateCache.delete(startDateCache.keys().next().value);
      return record.t;
    }
  } catch (error) {
  } finally {
    if (handle) {
      try { await handle.close(); } catch (error) {}
    }
  }
  try {
    var stat = await fs.promises.stat(file);
    var value = stat.mtimeMs / 1000;
    startDateCache.set(file, {value: value});
    if (startDateCache.size > 10000) startDateCache.delete(startDateCache.keys().next().value);
    return value;
  } catch (error) {
    return Date.now() / 1000;
  }
}

// Session meta (viewid/share links) travels inside the log as its header
// record; the whole file is uploaded, so nothing extra is announced.
/**
 * Multiplexes uploads over one or more WebSocket connections. Several streams
 * (files) can be interleaved on a single connection. When a connection cannot
 * keep up with the receiver (its send buffer stays above the high water mark)
 * it is marked saturated and additional connections are opened, up to
 * maxConnections, so uploads are spread out.
 */
function createTransport(target, ca, identity, maxConnections, highWaterMark,
  onReconnect, onDisconnect, verbose, signer) {
  var lowWaterMark = Math.max(1, Math.floor(highWaterMark / 4));
  var connections = [];
  var pending = [];
  var connecting = 0;
  var nextStreamId = 1;
  var closed = false;

  function chainKey(job) {
    return job.kind + ':' + job.username + ':' + job.sessioncookie;
  }

  function acceptChain(stream, chain) {
    if (!signer || !stream.sentAnnounce) return;
    signer.chainHeads.set(chainKey(stream.job),
      chain || audit.nodeDigest(stream.sentAnnounce));
  }

  function sendMessage(conn, message) {
    return new Promise(function(resolve, reject) {
      conn.ws.send(JSON.stringify(message), function(error) {
        if (error) reject(error); else resolve();
      });
    });
  }

  // Binary frames are prefixed with the 4 byte big endian stream id so several
  // interleaved streams can share one socket.
  function sendChunk(conn, stream, data) {
    return new Promise(function(resolve, reject) {
      var frame = Buffer.allocUnsafe(4 + data.length);
      frame.writeUInt32BE(stream.id >>> 0, 0);
      data.copy(frame, 4);
      conn.ws.send(frame, {binary: true}, function(error) {
        if (error) reject(error); else resolve();
      });
    });
  }

  // Parks the pump while the socket send buffer is over the high water mark.
  // The 50ms monitor wakes it once the buffer drains, so a slow receiver does
  // not turn into a 2ms polling loop.
  function waitDrain(conn) {
    return new Promise(function(resolve) {
      if (conn.dead || conn.ws.bufferedAmount <= highWaterMark) {
        resolve();
        return;
      }
      startMonitor(conn);
      conn.drainWaiters.push(resolve);
    });
  }

  function wakeDrain(conn) {
    if (!conn.drainWaiters.length) return;
    var waiters = conn.drainWaiters;
    conn.drainWaiters = [];
    for (var i = 0; i < waiters.length; i++) waiters[i]();
  }

  // Parks a pump that has nothing it can send right now until a reply, a new
  // stream or a failure wakes it; the timeout only guards a missed wake.
  function waitPump(conn, ms) {
    return new Promise(function(resolve) {
      if (conn.dead) { resolve(); return; }
      var timer = setTimeout(done, ms);
      if (timer.unref) timer.unref();
      function done() {
        clearTimeout(timer);
        var i = conn.pumpWaiters.indexOf(done);
        if (i >= 0) conn.pumpWaiters.splice(i, 1);
        resolve();
      }
      conn.pumpWaiters.push(done);
    });
  }

  function wakePump(conn) {
    if (!conn.pumpWaiters.length) return;
    var waiters = conn.pumpWaiters;
    conn.pumpWaiters = [];
    for (var i = 0; i < waiters.length; i++) waiters[i]();
  }

  // The send-buffer monitor only has work while a stream is active or a pump
  // is parked on the buffer: run it then and stop it when the connection goes
  // idle, instead of ticking 20 times a second forever.
  function startMonitor(conn) {
    if (conn.monitor || conn.dead) return;
    conn.monitor = setInterval(function() {
      if (conn.dead) { stopMonitor(conn); return; }
      if (conn.ws.bufferedAmount > highWaterMark) {
        if (!conn.saturated) {
          conn.saturated = true;
          maybeConnect();
        }
      } else {
        wakeDrain(conn);
        if (conn.saturated && conn.ws.bufferedAmount < lowWaterMark) {
          conn.saturated = false;
          schedulePending();
        }
      }
    }, 50);
    if (conn.monitor.unref) conn.monitor.unref();
  }

  function stopMonitor(conn) {
    if (!conn.monitor) return;
    clearInterval(conn.monitor);
    conn.monitor = null;
  }

  function stopMonitorIfIdle(conn) {
    if (conn.streams.size === 0 && conn.drainWaiters.length === 0) {
      stopMonitor(conn);
    }
  }

  function makeError(message) {
    var error = new Error(message.message || message.error || 'upload rejected');
    error.retryable = message.retryable !== false;
    return error;
  }

  function clearStreamTimer(stream) {
    if (stream.timer) {
      clearTimeout(stream.timer);
      stream.timer = null;
    }
  }

  function armStreamTimer(conn, stream) {
    clearStreamTimer(stream);
    stream.timer = setTimeout(function() {
      failStream(conn, stream, new Error('upload timed out'));
    }, UPLOAD_TIMEOUT_MS);
    if (stream.timer.unref) stream.timer.unref();
  }

  function failStream(conn, stream, error) {
    if (stream.settled) return;
    conn.streams.delete(stream.id);
    stopMonitorIfIdle(conn);
    wakePump(conn);
    stream.settled = true;
    clearStreamTimer(stream);
    if (stream.reader && stream.reader.return) {
      try { stream.reader.return(); } catch (ignored) {}
    }
    if (error.retryable !== false) error.retryable = true;
    stream.reject(error);
    schedulePending();
  }

  function failConnection(conn, error) {
    if (conn.dead) return;
    conn.dead = true;
    conn.open = false;
    stopMonitor(conn);
    wakeDrain(conn);
    wakePump(conn);
    var index = connections.indexOf(conn);
    if (index >= 0) connections.splice(index, 1);
    var failure = error || new Error('connection closed');
    failure.retryable = true;
    var streams = Array.from(conn.streams.values());
    conn.streams.clear();
    for (var i = 0; i < streams.length; i++) {
      var stream = streams[i];
      if (stream.settled) continue;
      stream.settled = true;
      clearStreamTimer(stream);
      if (stream.reader && stream.reader.return) {
        try { stream.reader.return(); } catch (ignored) {}
      }
      stream.reject(failure);
    }
    if (!closed) {
      schedulePending();
      // The last live connection is gone: the receiver's state is unknown
      // again, so drop the local belief and let the caller rescan. The
      // resulting uploads reconnect and re-announce every present log.
      if (!hasLiveConnection() && onDisconnect) {
        try { onDisconnect(); } catch (ignored) {}
      }
      ensureConnection();
    }
  }

  // The server reports the state of the file it already has for a stream. The
  // announce carries our size, hash and file pointer (offset). A full match is
  // confirmed with synced:true (no data, no second roundtrip). When the stored
  // size equals our pointer the server appends the tail we stream. When it
  // cannot honor the pointer it reports its real size (the go-wrong signal) and
  // we upload in full. In non-verbose mode the server is silent for the normal
  // append, so we stream the tail optimistically and react to a go-wrong report
  // arriving from the announce or from end.
  function handleState(conn, stream, message) {
    if (stream.settled || stream.phase == 'reset') return;
    if (signer && message.chain) {
      // the server's chain wins: adopt its head for subsequent signatures
      signer.chainHeads.set(chainKey(stream.job), message.chain);
    }
    if (message.synced === true) {
      conn.streams.delete(stream.id);
      stopMonitorIfIdle(conn);
      stream.settled = true;
      stream.phase = 'synced';
      clearStreamTimer(stream);
      // a pure in-sync confirm records no new node on the server, so our
      // head must not move either; adoption is handled above
      stream.resolve();
      schedulePending();
      return;
    }
    var replace = stream.job.finished === false || message.finished !== true;
    // Non-verbose optimistic append: the server is silent when it appends, so
    // any state that arrives after we started streaming the tail is a go-wrong
    // report. Re-send the whole file in full.
    if (stream.phase == 'streaming' || stream.phase == 'waitingEnd') {
      resetToFull(conn, stream, replace);
      return;
    }
    var goWrong = message.exists === false
      || (message.exists === true && message.size !== stream.offset);
    if (goWrong) {
      resetToFull(conn, stream, replace);
      return;
    }
    // exists and size equals our pointer: append. Verbose confirms it here;
    // non-verbose is silent and is already streaming the tail.
    if (stream.phase == 'announce') {
      armStreamTimer(conn, stream);
      stream.start = stream.offset;
      stream.phase = 'streaming';
      pump(conn);
    }
  }

  function handleMessage(conn, data) {
    var message;
    try {
      message = JSON.parse(data.toString());
    } catch (error) {
      return;
    }
    wakePump(conn);
    if (message.id == null) {
      if (message.type == 'error') failConnection(conn, makeError(message));
      return;
    }
    var stream = conn.streams.get(message.id);
    if (!stream || stream.settled) return;
    if (message.type == 'state') {
      handleState(conn, stream, message);
      return;
    }
    if (message.type != 'ok' && message.type != 'error') return;
    conn.streams.delete(message.id);
    stopMonitorIfIdle(conn);
    stream.settled = true;
    clearStreamTimer(stream);
    if (message.type == 'ok') {
      acceptChain(stream);
      stream.resolve();
    } else {
      stream.reject(makeError(message));
    }
    schedulePending();
  }

  function connect() {
    connecting++;
    return new Promise(function(resolve, reject) {
      var socketOptions = {handshakeTimeout: 30000, maxPayload: 64 * 1024};
      if (target.protocol == 'wss:' && ca) socketOptions.ca = ca;
      var ws = new WebSocket(target.toString(), socketOptions);
      var conn = {
        ws: ws,
        streams: new Map(),
        open: false,
        dead: false,
        saturated: false,
        pumpRunning: false,
        drainWaiters: [],
        pumpWaiters: []
      };
      var opened = false;
      var released = false;
      function release() {
        if (released) return;
        released = true;
        connecting--;
      }
      ws.on('open', function() {
        release();
        opened = true;
        conn.open = true;
        // A connection opened when none was live is a (re)connect: the local
        // view of what the receiver already has is no longer trusted, so the
        // caller resyncs it and re-announces every present log.
        var firstLive = !hasLiveConnection();
        connections.push(conn);
        resolve(conn);
        schedulePending();
        if (firstLive && onReconnect) {
          try { onReconnect(); } catch (ignored) {}
        }
      });
      ws.on('error', function(error) {
        if (!opened) { release(); reject(error); return; }
        failConnection(conn, error);
      });
      ws.on('close', function() {
        if (!opened) {
          release();
          reject(new Error('connection closed during handshake'));
          return;
        }
        failConnection(conn, new Error('connection closed'));
      });
      ws.on('message', function(data, isBinary) {
        if (!isBinary) handleMessage(conn, data);
      });
    });
  }

  async function pump(conn) {
    if (conn.pumpRunning || conn.dead) return;
    conn.pumpRunning = true;
    try {
      while (!closed && conn.open && conn.streams.size > 0) {
        if (conn.ws.bufferedAmount > highWaterMark) {
          if (!conn.saturated) {
            conn.saturated = true;
            maybeConnect();
          }
          await waitDrain(conn);
          continue;
        }
        if (conn.saturated && conn.ws.bufferedAmount < lowWaterMark) {
          conn.saturated = false;
          schedulePending();
        }
        var ids = Array.from(conn.streams.keys());
        var progressed = false;
        var readable = false;
        for (var i = 0; i < ids.length; i++) {
          var stream = conn.streams.get(ids[i]);
          if (!stream || stream.settled || stream.phase != 'streaming') continue;
          readable = true;
          if (conn.ws.bufferedAmount > highWaterMark) {
            if (!conn.saturated) {
              conn.saturated = true;
              maybeConnect();
            }
            break;
          }
          if (stream.size - (stream.start || 0) == 0) {
            // The tail of an optimistic append may already be on the wire when
            // the receiver answers 'synced' (it already has this snapshot):
            // let that reply land before deciding to send 'end', so a settled
            // stream is not followed by end/data the receiver must ignore.
            await new Promise(function(resolve) { setImmediate(resolve); });
            if (stream.settled || conn.dead) continue;
            stream.phase = 'waitingEnd';
            try {
              await sendMessage(conn, {type: 'end', id: stream.id});
            } catch (error) {
              failStream(conn, stream, error);
            }
            continue;
          }
          var tail = stream.tail;
          var tailEnd = tail ? tail.start + tail.data.length : 0;
          // the cached new bytes: send them from memory instead of re-reading
          // them from the file (start only moves forward, so this is a prefix
          // walk; a reset to 0 falls back to the file until it reaches it)
          if (tail && stream.start >= tail.start && stream.start < tailEnd) {
            var offset = stream.start - tail.start;
            var chunk = tail.data.subarray(offset,
              Math.min(offset + CHUNK_SIZE, tail.data.length));
            try {
              await sendChunk(conn, stream, chunk);
            } catch (error) {
              failStream(conn, stream, error);
              continue;
            }
            stream.start += chunk.length;
            if (stream.start >= tailEnd) stream.tail = null;
            armStreamTimer(conn, stream);
            progressed = true;
            continue;
          }
          if (!stream.reader) {
            // do not read into the cached range: after it is exhausted the
            // tail branch above takes over
            var end = stream.size - 1;
            if (tail && (stream.start || 0) < tail.start) {
              end = Math.min(end, tail.start - 1);
            }
            stream.reader = fs.createReadStream(stream.job.file, {
              start: stream.start || 0,
              end: end,
              highWaterMark: CHUNK_SIZE
            })[Symbol.asyncIterator]();
          }
          var result;
          try {
            result = await stream.reader.next();
          } catch (error) {
            failStream(conn, stream, error);
            continue;
          }
          if (result.done) {
            stream.reader = null;
            if (tail && stream.start < tailEnd) continue;
            stream.phase = 'waitingEnd';
            try {
              await sendMessage(conn, {type: 'end', id: stream.id});
            } catch (error) {
              failStream(conn, stream, error);
            }
            continue;
          }
          try {
            await sendChunk(conn, stream, result.value);
          } catch (error) {
            failStream(conn, stream, error);
            continue;
          }
          stream.start += result.value.length;
          armStreamTimer(conn, stream);
          progressed = true;
        }
        if (!readable) break;
        if (!progressed) {
          if (conn.ws.bufferedAmount > highWaterMark) {
            // the buffer filled mid-pass: wait for it to drain (this also
            // starts the monitor) rather than for a reply
            await waitDrain(conn);
            continue;
          }
          // a cached tail ready for sending is worth an immediate re-pass;
          // otherwise wait for the next message/stream instead of polling
          var ready = false;
          conn.streams.forEach(function(s) {
            if (s.tail && s.start >= s.tail.start
                && s.start < s.tail.start + s.tail.data.length) ready = true;
          });
          if (!ready) await waitPump(conn, 250);
        }
      }
    } finally {
      conn.pumpRunning = false;
      stopMonitorIfIdle(conn);
    }
  }

  async function attach(conn, stream) {
    conn.streams.set(stream.id, stream);
    armStreamTimer(conn, stream);
    stream.sentAnnounce = stream.announce();
    try {
      await sendMessage(conn, stream.sentAnnounce);
    } catch (error) {
      failStream(conn, stream, error);
      return;
    }
    // Non-verbose: the receiver is silent when it can append, so start the tail
    // right away. A go-wrong state (from the announce or from end) resets us to
    // a full upload. Verbose: wait for the state reply before sending anything.
    if (!verbose && stream.offset > 0) {
      stream.start = stream.offset;
      stream.phase = 'streaming';
    }
    wakePump(conn);
    pump(conn);
  }

  // A go-wrong report (pointer not honored): stop the optimistic tail, tell the
  // server to reset, and re-send the whole file from the start.
  function resetToFull(conn, stream, replace) {
    if (stream.reader && stream.reader.return) {
      try { stream.reader.return(); } catch (ignored) {}
    }
    stream.reader = null;
    stream.start = 0;
    stream.phase = 'reset';
    sendMessage(conn, {type: replace ? 'replace' : 'corrupt', id: stream.id})
      .then(function() {
        stream.phase = 'streaming';
        armStreamTimer(conn, stream);
        pump(conn);
      }, function(error) {
        failStream(conn, stream, error);
      });
  }

  function hasLiveConnection() {
    for (var i = 0; i < connections.length; i++) {
      if (connections[i].open && !connections[i].dead) return true;
    }
    return false;
  }

  // After the last live connection is lost the uploader stays connected to the
  // receiver even while idle, so a dropped link is noticed and re-established
  // and the reconnect resyncs the receiver's state.
  function ensureConnection() {
    if (closed || hasLiveConnection() || connecting > 0) return;
    connect().catch(function(error) {
      if (connections.length === 0 && connecting === 0) rejectPending(error);
    });
  }

  function pickConnection() {
    var best = null;
    for (var i = 0; i < connections.length; i++) {
      var conn = connections[i];
      if (!conn.open || conn.dead || conn.saturated) continue;
      if (!best || conn.streams.size < best.streams.size) best = conn;
    }
    return best;
  }

  // Fire-and-forget control messages (gone/list) on one live connection.
  // When no connection is live, start one (the reconnect triggers a rescan
  // which re-sends the list), so pruning also works when this host has no
  // sessions left to upload. Returns false when nothing was sent. All
  // messages go out on the same connection so a chunked list arrives in
  // order on the connection that accumulates it.
  function sendControl(messages) {
    if (!Array.isArray(messages)) messages = [messages];
    var conn = pickConnection();
    if (!conn) {
      for (var i = 0; i < connections.length; i++) {
        if (connections[i].open && !connections[i].dead) { conn = connections[i]; break; }
      }
    }
    if (!conn) {
      ensureConnection();
      return false;
    }
    for (var j = 0; j < messages.length; j++) {
      sendMessage(conn, messages[j]).catch(function() {});
    }
    return true;
  }

  function rejectPending(error) {
    error.retryable = true;
    var waiting = pending.splice(0);
    for (var i = 0; i < waiting.length; i++) {
      if (waiting[i].settled) continue;
      waiting[i].settled = true;
      waiting[i].reject(error);
    }
  }

  function maybeConnect() {
    if (closed) return;
    if (connections.length + connecting >= maxConnections) return;
    if (connections.length + connecting === 0) {
      connect().catch(function(error) {
        if (connections.length === 0 && connecting === 0) rejectPending(error);
      });
      return;
    }
    // wait for connections that are still being established
    if (!hasLiveConnection()) return;
    // every live connection is saturated: open another one
    var saturated = true;
    for (var i = 0; i < connections.length; i++) {
      var conn = connections[i];
      if (conn.open && !conn.dead && !conn.saturated) { saturated = false; break; }
    }
    if (!saturated) return;
    connect().catch(function(error) {
      if (connections.length === 0 && connecting === 0) rejectPending(error);
    });
  }

  function schedulePending() {
    if (closed) return;
    while (pending.length > 0) {
      var stream = pending.shift();
      if (stream.settled) continue;
      var conn = pickConnection();
      if (conn) {
        attach(conn, stream);
        continue;
      }
      pending.unshift(stream);
      maybeConnect();
      return;
    }
  }

  function send(job, info) {
    return new Promise(function(resolve, reject) {
      if (closed) {
        var error = new Error('uploader is closed');
        error.retryable = false;
        reject(error);
        return;
      }
      var stream = {
        id: nextStreamId++,
        job: job,
        size: info.size,
        sha256: info.sha256,
        offset: info.offset || 0,
        start: 0,
        // new bytes already hashed in memory: sent from here instead of a
        // second read of the same range from disk
        tail: info.tail || null,
        resolve: resolve,
        reject: reject,
        settled: false,
        phase: 'announce',
        reader: null,
        announce: function() {
          var message = {
            type: 'upload',
            id: this.id,
            hostname: identity.hostname,
            hostkey: identity.hostkey || undefined,
            username: job.username,
            session: job.sessioncookie,
            kind: job.kind,
            size: info.size,
            sha256: info.sha256,
            offset: info.offset || 0,
            startdate: info.startdate,
            finished: job.finished !== false
          };
          if (signer) {
            message.sigver = 'ed25519-v1/' + signer.keyid;
            message.prev = signer.chainHeads.get(chainKey(job)) || null;
            message.sig = signer.sign(message);
          }
          return message;
        }
      };
      var conn = pickConnection();
      if (conn) {
        attach(conn, stream);
      } else {
        pending.push(stream);
        maybeConnect();
      }
    });
  }

  function close() {
    closed = true;
    var error = new Error('uploader is closed');
    error.retryable = false;
    var waiting = pending.splice(0);
    for (var i = 0; i < waiting.length; i++) {
      if (waiting[i].settled) continue;
      waiting[i].settled = true;
      waiting[i].reject(error);
    }
    var list = connections.splice(0);
    for (var j = 0; j < list.length; j++) {
      var conn = list[j];
      conn.dead = true;
      conn.open = false;
      stopMonitor(conn);
      try { conn.ws.close(); } catch (ignored) {}
    }
  }

  return {
    send: send,
    sendControl: sendControl,
    close: close,
    connectionCount: function() { return connections.length; }
  };
}

/**
 * Uploads session logs to a remote receiver: active logs as periodic snapshots
 * and finished logs as their final copy. The remote server is identified by
 * hostname and an optional hostkey. See RECEIVER.md for
 * the protocol.
 */
function createUploader(config, options) {
  options = options || {};
  var baseDir = options.baseDir || __dirname;

  var enabled = configBool(config, 'upload_enabled', false);
  var url = config.upload_url ? String(config.upload_url) : '';
  var hostname = config.upload_hostname
    ? String(config.upload_hostname)
    : os.hostname();
  var hostkey = config.upload_hostkey ? String(config.upload_hostkey) : '';
  var maxConnections = Math.max(1, configInt(config, 'upload_connections',
    DEFAULT_CONNECTIONS));
  var highWaterMark = Math.max(64 * 1024, configInt(config,
    'upload_high_water_bytes', DEFAULT_HIGH_WATER_MARK));
  var debug = configBool(config, 'upload_debug', false);
  var verbose = configBool(config, 'upload_append_verbose', false);
  var target = null;
  var ca = null;

  if (enabled) {
    try {
      target = websocketUrl(url);
    } catch (error) {
      throw new Error('invalid upload_url "' + url + '": ' + error.message);
    }
    if (config.upload_ca) {
      var caPath = path.resolve(baseDir, String(config.upload_ca));
      try {
        ca = fs.readFileSync(caPath);
      } catch (error) {
        throw new Error('cannot read upload_ca "' + caPath + '": '
          + error.message);
      }
    }
  }

  var signer = null;
  if (configBool(config, 'audit_enabled', false)) {
    var keyPath = config.audit_sign_key ? String(config.audit_sign_key) : '';
    if (!path.isAbsolute(keyPath)) {
      throw new Error('audit_sign_key must be an absolute path: ' + keyPath);
    }
    try {
      var keyPem = fs.readFileSync(keyPath);
      if ((fs.statSync(keyPath).mode & 0o077) !== 0) {
        console.log('[uploader] warning: audit_sign_key ' + keyPath
          + ' is readable by group or others; the session users must not be'
          + ' able to read the signing key');
      }
      var keyid = audit.keyId(keyPem);
      signer = {
        keyid: keyid,
        chainHeads: new Map(),
        sign: function(fields) { return audit.sign(keyPem, fields, keyid); }
      };
    } catch (error) {
      throw new Error('cannot use audit_sign_key "' + keyPath + '": '
        + error.message);
    }
  }

  function resync() {
    // The receiver's state is unknown again: forget what we thought it had and
    // let the caller rescan, so every present log is re-announced and the
    // receiver's true state is re-synced.
    state.uploaded = new Map();
    if (options.onReconnect) {
      try { options.onReconnect(); } catch (ignored) {}
    }
  }

  var transport = enabled
    ? createTransport(target, ca, {hostname: hostname, hostkey: hostkey},
        maxConnections, highWaterMark, resync, resync, verbose, signer)
    : null;

  var state = {
    active: 0,
    stopped: false,
    queue: [],
    uploaded: new Map(),
    hashStates: new Map(),
    idleWaiters: []
  };

  function log(message) {
    console.log('[uploader] ' + message);
  }

  // High-volume per-upload lines are only shown when upload_debug is on.
  function debugLog(message) {
    if (debug) console.log('[uploader] ' + message);
  }

  function notifyIdle() {
    if (state.active > 0 || state.queue.length > 0) return;
    var waiters = state.idleWaiters.splice(0);
    for (var i = 0; i < waiters.length; i++) waiters[i]();
  }

  function callUploaded(job) {
    if (!job.onUploaded) return;
    try {
      job.onUploaded(job.file);
    } catch (error) {
      console.error('[uploader] upload callback failed: ' + error.message);
    }
  }

  async function runJob(job) {
    var key = job.kind + ':' + job.username + ':' + job.sessioncookie;
    var success = false;
    try {
      var info;
      try {
        info = await hashFileStream(job.file, state.hashStates, job.stat);
      } catch (error) {
        if (error.code == 'ENOENT') {
          debugLog('skipping missing ' + job.file);
          return;
        }
        throw error;
      }
      info.startdate = await readStartDate(job.file);
      var stored = state.uploaded.get(key);
      if (stored && stored.sha256 === info.sha256) {
        callUploaded(job);
        success = true;
        return;
      }
      // File pointer: the number of bytes the receiver is known to hold. An
      // active log only grows, so the last snapshot is a prefix of this file
      // and only the tail after the pointer has to be sent. The receiver
      // appends that tail by default; it only reports back (its real size) when
      // the pointer cannot be honored, which makes us upload in full. A
      // finished log is the final copy and is always sent in full.
      var pointer = 0;
      if (stored && job.finished === false && stored.offset <= info.size) {
        pointer = stored.offset;
      }
      info.offset = pointer;

      for (var attempt = 0; ; attempt++) {
        try {
          await transport.send(job, info);
          state.uploaded.set(key, {offset: info.size, sha256: info.sha256});
          if (state.uploaded.size > MAX_UPLOADED_TRACKED) {
            state.uploaded.delete(state.uploaded.keys().next().value);
          }
          debugLog('uploaded ' + job.kind + ' for ' + job.username + '/'
            + job.sessioncookie + ' (' + info.size + ' bytes)');
          callUploaded(job);
          success = true;
          return;
        } catch (error) {
          if (state.stopped) return; // shutting down, fail quietly
          if (error.retryable === false) {
            log('upload rejected for ' + job.kind + ' ' + job.username + '/'
              + job.sessioncookie + ': ' + error.message);
            return;
          }
          if (attempt + 1 >= MAX_ATTEMPTS) {
            console.error('[uploader] giving up on ' + job.kind + ' for '
              + job.username + '/' + job.sessioncookie + ': ' + error.message);
            return;
          }
          var wait = RETRY_BASE_MS * Math.pow(2, attempt);
          debugLog(job.kind + ' upload failed (' + error.message
            + '), retrying in ' + wait + 'ms');
          await delay(wait);
        }
      }
    } finally {
      if (job.onDone) {
        try {
          job.onDone(job.file, success);
        } catch (error) {
          console.error('[uploader] done callback failed: ' + error.message);
        }
      }
    }
  }

  function pump() {
    while (!state.stopped && state.active < maxConnections
        && state.queue.length > 0) {
      var job = state.queue.shift();
      state.active++;
      runJob(job).catch(function(error) {
        console.error('[uploader] unexpected error: ' + error.message);
      }).then(function() {
        state.active--;
        notifyIdle();
        pump();
      });
    }
    notifyIdle();
  }

  function enqueue(job) {
    if (!enabled || !job.file || state.stopped) return;
    state.queue.push(job);
    pump();
  }

  return {
    enabled: enabled,
    hostname: hostname,
    hasHostkey: !!hostkey,
    maxConnections: maxConnections,
    upload_log: function(username, sessioncookie, file, finished, onUploaded,
      onDone) {
      enqueue({kind: 'log', username: username, sessioncookie: sessioncookie,
        file: file, finished: finished !== false, onUploaded: onUploaded,
        onDone: onDone});
    },
    idle: function() {
      if (state.active == 0 && state.queue.length == 0) return Promise.resolve();
      return new Promise(function(resolve) { state.idleWaiters.push(resolve); });
    },
    // Tell the receiver a session log is gone from the local disk: the
    // receiver drops its active copy (finished archives stay).
    session_gone: function(username, sessioncookie) {
      if (!enabled || !transport) return false;
      return transport.sendControl({type: 'gone', hostname: hostname,
        hostkey: hostkey || undefined, username: username,
        session: sessioncookie});
    },
    // Send the full set of local sessions so the receiver can prune strays.
    // Chunked to stay well under the receiver's 1 MB max payload; the last
    // chunk carries last:true and triggers the prune.
    send_list: function(sessions) {
      if (!enabled || !transport) return false;
      var chunkSize = 5000;
      var messages = [];
      for (var i = 0; i < sessions.length || i === 0; i += chunkSize) {
        messages.push({type: 'list', hostname: hostname,
          hostkey: hostkey || undefined,
          sessions: sessions.slice(i, i + chunkSize),
          last: i + chunkSize >= sessions.length});
      }
      return transport.sendControl(messages);
    },
    close: function() {
      state.stopped = true;
      // Queued jobs are dropped; idle must not block on them. Their onDone
      // callbacks are not called and run() keeps its busy keys set.
      state.queue.length = 0;
      notifyIdle();
      if (transport) transport.close();
    }
  };
}

function resolveSessionDir(config) {
  return config.session_dir
    ? path.resolve(__dirname, config.session_dir)
    : path.join(__dirname, 'sessions');
}

// One session log entry for a path relative to session_dir, or null when the
// path is not a session log. Shared by the full walk and the incremental scan
// the watcher drives.
function sessionFileEntry(sessionDir, template, relative) {
  var rel = String(relative || '').replace(/\\/g, '/');
  var finished = rel.endsWith(FINISHED_SUFFIX);
  var activeRel = finished ? rel.slice(0, -FINISHED_SUFFIX.length) : rel;
  if (!activeRel.endsWith(LOG_SUFFIX)) return null;
  if (activeRel.endsWith('.meta.json')) return null;
  var values = matchTemplate(template || '<username>/<session>.json',
    activeRel, ['username', 'session']);
  if (!values) return null;
  return {
    kind: 'log',
    username: values.username,
    sessioncookie: values.session,
    file: path.join(sessionDir, rel),
    finished: finished
  };
}

/**
 * Lists the session logs in session_dir. Active logs are uploaded as
 * snapshots; once wslogin-server.js renames a log to <sessioncookie>.json.done its
 * final copy is uploaded.
 */
async function listSessionFiles(sessionDir, template) {
  var entries = [];
  async function walk(dir, relative) {
    var items;
    try {
      items = await fs.promises.readdir(dir, {withFileTypes: true});
    } catch (error) {
      if (relative == '' && error.code == 'ENOENT') return;
      return;
    }
    for (var i = 0; i < items.length; i++) {
      var item = items[i];
      var rel = relative ? relative + '/' + item.name : item.name;
      if (item.isDirectory()) {
        await walk(path.join(dir, item.name), rel);
        continue;
      }
      if (!item.isFile()) continue;
      var entry = sessionFileEntry(sessionDir, template, rel);
      if (entry) entries.push(entry);
    }
  }
  await walk(sessionDir, '');
  return entries;
}

function createSessionWatcher(sessionDir, onEvent, onError) {
  var root = sessionDir;
  var watchers = new Map();
  var closed = false;
  var syncing = null;

  function report(error) {
    if (onError) onError(error);
  }

  function closeKey(key) {
    var current = watchers.get(key);
    if (!current) return;
    watchers.delete(key);
    try { current.close(); } catch (ignored) {}
  }

  function eventIgnored(name) {
    return name.endsWith('.meta') || name.endsWith('.meta.json')
      || name.endsWith('.tmp') || name.endsWith('.reconnect');
  }

  // normalizes once: this runs for every filesystem event of every session
  function emit(eventType, relative) {
    var name = String(relative || '').replace(/\\/g, '/');
    if (eventIgnored(name)) return;
    onEvent(eventType, name);
  }

  function watchFile(file, relative) {
    if (closed || watchers.has(file)) return;
    try {
      var fileWatcher = fs.watch(file, function(eventType) {
        // relative is fixed for this watcher: a chatty log fires many events
        // and path.relative on every one of them is pure overhead
        emit(eventType, relative);
        if (eventType == 'rename') {
          closeKey(file);
          sync().catch(report);
        }
      });
      fileWatcher.on('error', function(error) {
        report(error);
        closeKey(file);
      });
      watchers.set(file, fileWatcher);
    } catch (error) { report(error); }
  }

  function watchDir(dir, relative) {
    if (closed || watchers.has(dir)) return;
    try {
      var dirWatcher = fs.watch(dir, function(eventType, filename) {
        // build the relative path from the known one instead of resolving
        // it against root on every event
        var name = filename
          ? (relative ? relative + '/' + filename : String(filename))
          : relative;
        emit(eventType, name);
        if (eventType == 'rename') sync().catch(report);
      });
      dirWatcher.on('error', function(error) {
        report(error);
        closeKey(dir);
      });
      watchers.set(dir, dirWatcher);
    } catch (error) { report(error); }
  }

  async function walk(dir, relative) {
    if (closed) return;
    var items;
    try {
      items = await fs.promises.readdir(dir, {withFileTypes: true});
    } catch (error) { return; }
    for (var i = 0; i < items.length; i++) {
      var item = items[i];
      var full = path.join(dir, item.name);
      var rel = relative ? relative + '/' + item.name : item.name;
      if (item.isDirectory() && !item.isSymbolicLink()) {
        watchDir(full, rel);
        await walk(full, rel);
      } else if (item.isFile() && item.name.endsWith(LOG_SUFFIX)
          && !item.name.endsWith('.meta.json')) {
        // linux inotify already reports child writes on the directory watch,
        // so a per-file watch would only double the descriptors; kqueue-based
        // platforms need the file watch because their dir watch is silent
        // about file contents
        if (process.platform !== 'linux') watchFile(full, rel);
      }
    }
  }

  async function sync() {
    if (closed) return;
    if (syncing) return syncing;
    syncing = (async function() {
      watchDir(root, '');
      await walk(root, '');
    })();
    try { await syncing; } finally { syncing = null; }
  }

  return {
    sync: sync,
    close: function() {
      closed = true;
      var keys = Array.from(watchers.keys());
      for (var i = 0; i < keys.length; i++) closeKey(keys[i]);
      watchers.clear();
    }
  };
}

/**
 * Scans session_dir and uploads active and finished session logs. Runs as its
 * own process so uploads can never interfere with wslogin-server.js.
 */
async function run(config, options) {
  options = options || {};
  var uploader = createUploader(config, {
    baseDir: __dirname,
    onReconnect: function() {
      // After a reconnect the receiver's state is unknown again: drop the
      // local scan cache and rescan so every present log is re-announced.
      seen.clear();
      forceList = true;
      fullScanNeeded = true;
      requestScan(0);
    }
  });
  if (!uploader.enabled) {
    console.log('uploads are disabled (upload_enabled=false)');
    return 0;
  }

  var sessionDir = resolveSessionDir(config);
  var sessionTemplate = config.session_template
    ? String(config.session_template)
    : '<username>/<session>.json';
  var interval = Math.max(1, configInt(config, 'upload_interval_seconds', 60));
  var uploadActive = configBool(config, 'upload_active_enabled', true);
  var removeUploaded = configBool(config, 'upload_remove_uploaded', false);
  var seen = new Map();
  var busy = new Set();
  var pending = new Map();
  var lastPresent = null;
  var lastSentList = null;
  var forceList = false;
  var lastActiveScheduled = new Map();
  var retryTimers = new Map();
  var stopping = false;
  var timer = null;
  var scanTimer = null;
  var watcher = null;
  var scanning = false;
  var scanAgain = false;
  var lastScanAt = 0;
  // The watcher names the path it saw change, so an ordinary write only needs
  // that one file stat'ed and queued instead of a full walk of session_dir.
  // Renames (create/delete) and reconnects still force a full scan.
  var pendingFiles = new Set();
  var fullScanNeeded = true;

  console.log('uploading active and finished sessions matching '
    + sessionTemplate + ' from ' + sessionDir + ' to ' + config.upload_url
    + ' as host ' + uploader.hostname
    + (uploader.hasHostkey ? ' with hostkey' : ' without hostkey')
    + ' (up to ' + uploader.maxConnections + ' connections)');
  if (!uploadActive) {
    console.log('uploading active sessions is disabled '
      + '(upload_active_enabled=false)');
  }

  function markUploaded(file) {
    if (!file.endsWith(FINISHED_SUFFIX)) return;
    if (removeUploaded) {
      fs.promises.unlink(file).catch(function(error) {
        if (error.code != 'ENOENT') {
          console.error('[uploader] cannot remove ' + file + ': ' + error.message);
        }
      });
      return;
    }
    var uploadedFile = file.slice(0, -FINISHED_SUFFIX.length) + UPLOADED_SUFFIX;
    fs.promises.rename(file, uploadedFile).catch(function(error) {
      console.error('[uploader] cannot mark ' + file + ' as uploaded: '
        + error.message);
    });
  }

  // Uploads of one session are serialized so a slow snapshot can never
  // overwrite a newer one on the receiver. When the log changes while an
  // upload is running, only the latest entry is kept and uploaded afterwards.
  function sessionKey(entry) {
    return entry.kind + ':' + entry.username + ':' + entry.sessioncookie;
  }

  function scheduleUpload(entry) {
    if (stopping) return;
    var key = sessionKey(entry);
    var wait = 0;
    if (!entry.finished) {
      // Floor the snapshot rate of chatty sessions so a continuous stream of
      // filesystem events does not turn into a continuous full-file upload.
      // The entry is kept in pending and retried when the floor expires, so
      // no change is ever dropped.
      var last = lastActiveScheduled.get(key) || 0;
      var nowms = Date.now();
      if (nowms - last < MIN_ACTIVE_SNAPSHOT_MS) {
        wait = MIN_ACTIVE_SNAPSHOT_MS - (nowms - last);
      }
    }
    if (wait > 0) {
      pending.set(key, entry);
      if (!retryTimers.has(key)) {
        var timer = setTimeout(function() {
          retryTimers.delete(key);
          var next = pending.get(key);
          if (next) {
            pending.delete(key);
            scheduleUpload(next);
          }
        }, wait);
        if (timer.unref) timer.unref();
        retryTimers.set(key, timer);
      }
      return;
    }
    if (!entry.finished) lastActiveScheduled.set(key, Date.now());
    if (busy.has(key)) {
      pending.set(key, entry);
      return;
    }
    busy.add(key);
    uploader.upload_log(entry.username, entry.sessioncookie, entry.file,
      entry.finished, markUploaded, function(file, success) {
        busy.delete(key);
        if (!success && entry.finished) {
          // Let the next scan retry a finished log that failed to upload.
          seen.delete(file);
        }
        var next = pending.get(key);
        if (!next) return;
        pending.delete(key);
        scheduleUpload(next);
      });
  }

  async function scan() {
    if (stopping) return;
    if (scanning) {
      scanAgain = true;
      return;
    }
    scanning = true;
    try {
      // A watcher event for a plain write: only the named files changed, so
      // stat and queue those instead of walking the whole session_dir. The
      // present/gone bookkeeping is unchanged and runs on the next full scan.
      if (!fullScanNeeded && pendingFiles.size > 0 && lastPresent) {
        var changed = Array.from(pendingFiles);
        pendingFiles.clear();
        for (var c = 0; c < changed.length; c++) {
          var centry = sessionFileEntry(sessionDir, sessionTemplate, changed[c]);
          if (!centry) continue;
          var cstat;
          try {
            cstat = await fs.promises.stat(centry.file);
          } catch (error) {
            fullScanNeeded = true;
            continue;
          }
          var cstamp = cstat.size + ':' + cstat.mtimeMs;
          if (seen.get(centry.file) == cstamp) continue;
          if (!centry.finished && !uploadActive) continue;
          seen.set(centry.file, cstamp);
          centry.stat = cstat;
          scheduleUpload(centry);
        }
        if (!fullScanNeeded) return;
      }
      fullScanNeeded = false;
      pendingFiles.clear();
      var entries;
      try {
        entries = await listSessionFiles(sessionDir, sessionTemplate);
      } catch (error) {
        console.error('[uploader] cannot read ' + sessionDir + ': '
          + error.message);
        return;
      }
      var present = new Set();
      var presentKeys = new Set();
      var presentSessions = new Map();
      var statResults = new Array(entries.length);
      var statConcurrency = 32;
      for (var i = 0; i < entries.length; i += statConcurrency) {
        var batch = [];
        for (var j = i; j < entries.length && j < i + statConcurrency; j++) {
          (function(index, file) {
            batch.push(fs.promises.stat(file).then(function(stat) {
              statResults[index] = stat;
            }, function() {
              statResults[index] = null;
            }));
          })(j, entries[j].file);
        }
        await Promise.all(batch);
      }
      for (var k = 0; k < entries.length; k++) {
        var entry = entries[k];
        present.add(entry.file);
        presentKeys.add(sessionKey(entry));
        presentSessions.set(sessionKey(entry),
          {username: entry.username, session: entry.sessioncookie});
        var stat = statResults[k];
        if (!stat) continue;
        var stamp = stat.size + ':' + stat.mtimeMs;
        if (seen.get(entry.file) == stamp) continue;
        if (!entry.finished && !uploadActive) continue;
        seen.set(entry.file, stamp);
        entry.stat = stat;
        scheduleUpload(entry);
      }
      seen.forEach(function(value, file) {
        if (!present.has(file)) seen.delete(file);
      });
      lastActiveScheduled.forEach(function(value, key) {
        if (!presentKeys.has(key)) lastActiveScheduled.delete(key);
      });
      // Feedback loop: sessions that were present at the previous scan and
      // are gone now (cleaned up, removed after upload) are signalled so the
      // receiver drops its active copy; the full list lets it prune strays
      // that accumulated while this host was offline.
      if (lastPresent) {
        lastPresent.forEach(function(sess, key) {
          if (presentKeys.has(key)) return;
          if (uploader.session_gone(sess.username, sess.session)) {
            console.log('[uploader] signalled gone: ' + sess.username + '/'
              + sess.session);
          }
        });
      }
      lastPresent = presentSessions;
      // The list only needs sending when the session set changed since the
      // last one, or after a reconnect when the receiver's state is unknown.
      // A chatty session must not turn every scan into a full receiver prune.
      var keys = new Set(presentSessions.keys());
      var listChanged = forceList || !lastSentList || keys.size !== lastSentList.size;
      if (!listChanged) {
        keys.forEach(function(key) {
          if (!lastSentList.has(key)) listChanged = true;
        });
      }
      if (!listChanged) return;
      lastSentList = keys;
      var list = [];
      presentSessions.forEach(function(sess) { list.push(sess); });
      uploader.send_list(list);
    } finally {
      scanning = false;
      lastScanAt = Date.now();
      if (scanAgain && !stopping) {
        scanAgain = false;
        requestScan(0);
      }
    }
  }

  // Coalesce a burst of filesystem events into one scan. Events that arrive
  // while a scan is running are picked up by a follow-up scan, so a snapshot
  // is taken as soon as the log is ready (data has arrived) and the previous
  // upload of that session has finished.
  function requestScan(delay) {
    if (stopping || scanTimer) return;
    var requestedDelay = delay || 0;
    var scanFloor = requestedDelay === 0 && lastScanAt > 0
      ? Math.max(0, MIN_ACTIVE_SNAPSHOT_MS - (Date.now() - lastScanAt)) : 0;
    scanTimer = setTimeout(function() {
      scanTimer = null;
      scan().catch(function(error) {
        console.error('[uploader] scan failed: ' + error.message);
      });
    }, Math.max(requestedDelay, scanFloor));
  }

  function closeWatcher() {
    if (!watcher) return;
    var current = watcher;
    watcher = null;
    try { current.close(); } catch (ignored) {}
  }

  function startWatcher() {
    if (stopping || watcher) return;
    try {
      watcher = createSessionWatcher(sessionDir,
        function(eventType, relative) {
          // a rename can create or remove entries, so the directory set must
          // be re-read; a plain write only touches the named file
          if (eventType == 'rename' || !relative) fullScanNeeded = true;
          else pendingFiles.add(relative);
          requestScan(0);
        },
        function(error) { console.error('[uploader] file monitor failed: ' + error.message); });
      watcher.sync().catch(function(error) {
        console.error('[uploader] cannot monitor ' + sessionDir + ': '
          + error.message + ' (falling back to a scan every ' + interval + 's)');
      });
      console.log('monitoring ' + sessionDir + ' for changes');
    } catch (error) {
      watcher = null;
      console.error('[uploader] cannot monitor ' + sessionDir + ': '
        + error.message + ' (falling back to a scan every ' + interval + 's)');
    }
  }

  // The interval is a safety net for missed filesystem events; normal uploads
  // are triggered by the file monitor.
  function schedule() {
    if (stopping) return;
    timer = setTimeout(function() {
      timer = null;
      if (!watcher) startWatcher();
      // the interval is the safety net for missed events: always walk fully
      fullScanNeeded = true;
      scan().then(function() {
        schedule();
      }, function(error) {
        console.error('[uploader] scan failed: ' + error.message);
        schedule();
      });
    }, interval * 1000);
  }

  function stop() {
    if (stopping) return;
    stopping = true;
    if (timer) clearTimeout(timer);
    if (scanTimer) clearTimeout(scanTimer);
    closeWatcher();
    pending.clear();
    retryTimers.forEach(function(timer) { clearTimeout(timer); });
    retryTimers.clear();
    // Close the transport first so in-flight uploads fail fast instead of
    // waiting for their stream timeouts.
    uploader.close();
    uploader.idle().then(function() {
      process.exit(0);
    });
  }
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);

  await scan();
  if (options.once) {
    await uploader.idle();
    uploader.close();
    return 0;
  }
  startWatcher();
  schedule();
  return new Promise(function() {});
}

module.exports = {
  createUploader: createUploader,
  listSessionFiles: listSessionFiles,
  resolveSessionDir: resolveSessionDir,
  run: run
};

if (require.main === module) {
  var ini = require('ini');
  var configPath = process.env.WSLOGIN_CONFIG || '/etc/wslogin/config.ini';
  if (!fs.existsSync(configPath)) {
    console.error('configuration file not found: ' + configPath);
    process.exit(1);
  }
  var config = ini.parse(fs.readFileSync(configPath, 'utf-8', true));
  console.log('using configuration file ' + configPath);
  var once = process.argv.indexOf('--once') != -1;
  run(config, {once: once}).then(function(code) {
    if (once) process.exit(code);
  }, function(error) {
    console.error('[uploader] ' + error.message);
    process.exit(1);
  });
}

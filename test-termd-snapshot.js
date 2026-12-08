'use strict';

const assert = require('assert');
const { createSnapshotGate } = require('./termd/termd.js');

// run: node test-termd-snapshot.js

function gate() {
  var sent = [];
  var g = createSnapshotGate(function (data) { sent.push(data); });
  return { g: g, sent: sent };
}

// before the handshake starts, frames go straight out
var t = gate();
t.g.deliver('early');
assert.deepStrictEqual(t.sent, ['early']);

// while the snapshot is being taken, live frames are held, not sent: sending
// them first would let the snapshot (an older model state) wipe them and
// split a control sequence across the snapshot
t = gate();
t.g.hold();
t.g.deliver('live-1');
t.g.deliver('live-2');
assert.deepStrictEqual(t.sent, [], 'held frames are not delivered yet');

// release sends the snapshot first, then the held frames in arrival order
t.g.release('SNAP');
assert.deepStrictEqual(t.sent, ['SNAP', 'live-1', 'live-2']);

// after release, delivery is direct again
t.g.deliver('live-3');
assert.deepStrictEqual(t.sent, ['SNAP', 'live-1', 'live-2', 'live-3']);

// a release without a snapshot (snapshot failed or socket closed) still
// flushes the held frames in order
t = gate();
t.g.hold();
t.g.deliver('a');
t.g.release(undefined);
assert.deepStrictEqual(t.sent, ['a']);

// hold() resets any previous backlog; a half-open attach cannot resend stale
// frames from an earlier attempt
t = gate();
t.g.hold();
t.g.deliver('stale');
t.g.hold();
t.g.deliver('fresh');
t.g.release('SNAP2');
assert.deepStrictEqual(t.sent, ['SNAP2', 'fresh']);

// a stale release (a duplicate attach superseded its hold) is ignored, so an
// older barrier cannot flush frames that belong to the newer snapshot
t = gate();
var tok1 = t.g.hold();
t.g.deliver('old-1');
var tok2 = t.g.hold();
t.g.deliver('new-1');
t.g.release('OLD', tok1);
assert.deepStrictEqual(t.sent, [], 'stale release is ignored');
t.g.release('NEW', tok2);
assert.deepStrictEqual(t.sent, ['NEW', 'new-1']);

// discard() supersedes any pending release too
t = gate();
var tok3 = t.g.hold();
t.g.deliver('dropped');
t.g.discard();
t.g.release('STALE', tok3);
assert.deepStrictEqual(t.sent, [], 'release after discard is ignored');
assert.strictEqual(t.g.isCurrent(tok3), false);

// discard() (connection closed mid-handshake) drops the backlog and stops
// holding; nothing is delivered afterwards
t = gate();
t.g.hold();
t.g.deliver('dropped');
t.g.discard();
t.g.deliver('after');
assert.deepStrictEqual(t.sent, ['after']);

// peek() reports the last held frame without consuming it, so sendSnapshot
// can notice a resize that landed during the hold and send its geometry in
// the handshake before the snapshot; the peeked frame is still flushed after
t = gate();
t.g.hold();
t.g.deliver('live');
assert.strictEqual(t.g.peek(), 'live');
assert.strictEqual(t.g.peek(), 'live', 'peek does not consume');
t.g.deliver('\x00{"cmd":"resize","cols":40,"rows":10}');
assert.strictEqual(t.g.peek(), '\x00{"cmd":"resize","cols":40,"rows":10}');
t.g.release('SNAP3');
assert.deepStrictEqual(t.sent, ['SNAP3', 'live', '\x00{"cmd":"resize","cols":40,"rows":10}']);

// an empty backlog peeks as null
t = gate();
t.g.hold();
assert.strictEqual(t.g.peek(), null);
t.g.discard();

console.log('test-termd-snapshot: ok');

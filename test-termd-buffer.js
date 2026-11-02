'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createWriteBuffer } = require('./termd/termd.js');

// run: node test-termd-buffer.js

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'termd-buffer-test-'));
const LOG = path.join(dir, 'log.jsonl');

function lines(file) {
  return fs.readFileSync(file, 'utf8').split('\n').filter(function (l) { return l; })
    .map(function (l) { return JSON.parse(l); });
}

// normal path: records are written straight through, queue stays empty
var b = createWriteBuffer(LOG);
b.appendLog({ t: 1, d: 'one', c: 1 });
b.appendLog({ t: 2, d: 'two', c: 2 });
assert.strictEqual(b.pending(), 0);
assert.strictEqual(lines(LOG).length, 2);

// failure path: a failed append keeps the record queued and retries on the
// next event; order is preserved and nothing is lost
fs.mkdirSync(path.join(dir, 'sub'));
var b2 = createWriteBuffer(path.join(dir, 'sub', 'missing', 'log.jsonl'),
  { retryMs: 50 });
b2.appendLog({ t: 3, d: 'three', c: 1 }); // fails (ENOENT), queued, timer armed
assert.strictEqual(b2.pending(), 1);
b2.appendLog({ t: 4, d: 'four', c: 1 }); // fails again, both queued
assert.strictEqual(b2.pending(), 2);
fs.mkdirSync(path.join(dir, 'sub', 'missing')); // path recovers
b2.appendLog({ t: 5, d: 'five', c: 1 }); // flushes 3,4,5 in order
assert.strictEqual(b2.pending(), 0);
assert.deepStrictEqual(lines(path.join(dir, 'sub', 'missing', 'log.jsonl'))
  .map(function (r) { return r.d; }), ['three', 'four', 'five']);

// retry timer flushes on its own once the path recovers
var b3 = createWriteBuffer(path.join(dir, 'late', 'log.jsonl'), { retryMs: 60 });
b3.appendLog({ t: 6, d: 'six', c: 1 });
assert.strictEqual(b3.pending(), 1);
fs.mkdirSync(path.join(dir, 'late'));
setTimeout(function () {
  assert.strictEqual(b3.pending(), 0, 'retry timer flushed the queue');
  assert.deepStrictEqual(lines(path.join(dir, 'late', 'log.jsonl'))
    .map(function (r) { return r.d; }), ['six']);

  // overflow: cap of four records, and the queue only fills while flushes
  // fail (otherwise it drains on every append); records past the cap are
  // dropped (the gap record itself takes a slot, so the first record after
  // recovery counts as dropped too), and the gap reports the drops when the
  // path recovers
  var b4 = createWriteBuffer(path.join(dir, 'ov', 'log.jsonl'),
    { maxRecords: 4, retryMs: 1000 });
  b4.appendLog({ t: 7, d: 'a', c: 1 });   // fails, queued
  b4.appendLog({ t: 8, d: 'b', c: 1 });   // fails, queued
  b4.appendLog({ t: 9, d: 'c', c: 1 });   // fails, queued
  b4.appendLog({ t: 10, d: 'd', c: 1 });  // fails, queued (cap reached)
  b4.appendLog({ t: 11, d: 'e', c: 1 });  // over cap -> dropped
  fs.mkdirSync(path.join(dir, 'ov'));
  b4.appendLog({ t: 12, d: 'f', c: 1 });  // gap takes the slot, f is dropped too
  var out = lines(path.join(dir, 'ov', 'log.jsonl'));
  assert.deepStrictEqual(out.map(function (r) { return r.c; }), [1, 1, 1, 1, 6]);
  assert.deepStrictEqual(out.map(function (r) { return r.d; }),
    ['a', 'b', 'c', 'd', '{"dropped":1,"note":"buffered gap"}']);

  // byte cap: same shape via bytes - the record that no longer fits is
  // dropped, the gap reports the drops counted when it was enqueued (the
  // record dropped after it is counted by the next gap)
  var b5 = createWriteBuffer(path.join(dir, 'bytes', 'log.jsonl'),
    { maxBytes: 200, retryMs: 1000 });
  b5.appendLog({ t: 13, d: 'a'.repeat(100), c: 1 }); // fails, queued (fits)
  b5.appendLog({ t: 14, d: 'b'.repeat(100), c: 1 }); // would exceed cap -> dropped
  fs.mkdirSync(path.join(dir, 'bytes'));
  b5.appendLog({ t: 15, d: 'c'.repeat(20), c: 1 });  // gap enqueued, itself too big
  var out5 = lines(path.join(dir, 'bytes', 'log.jsonl'));
  assert.deepStrictEqual(out5.map(function (r) { return r.c; }), [1, 6]);
  assert.deepStrictEqual(out5.map(function (r) { return r.d; }),
    ['a'.repeat(100), '{"dropped":1,"note":"buffered gap"}']);

  // multibyte pty output is routine shell text (box drawing, accents, emoji)
  // and must count in utf8 bytes, the unit bufferFlush deducts in: if
  // enqueue counted utf16 code units, pendingBytes would drift negative
  // here and the byte cap would admit three times more than it reports
  fs.mkdirSync(path.join(dir, 'utf8'));
  var b6 = createWriteBuffer(path.join(dir, 'utf8', 'log.jsonl'));
  var wide = '\u2500'.repeat(3000);
  b6.appendLog({ t: 16, d: wide, c: 1 });
  assert.equal(b6.pending(), 0);
  assert.equal(b6.bytes(), 0);
  assert.equal(JSON.parse(fs.readFileSync(path.join(dir, 'utf8', 'log.jsonl'), 'utf8')).d, wide);

  var b7 = createWriteBuffer(path.join(dir, 'utf8b', 'log.jsonl'),
    { maxBytes: 78, retryMs: 1000 });
  b7.appendLog({ t: 17, d: 'a'.repeat(30), c: 1 }); // fails, queued (52 bytes)
  b7.appendLog({ t: 18, d: '\u2500'.repeat(3), c: 1 }); // 22 code units would
  // fit the remaining 26, the 31 utf8 bytes do not -> dropped
  assert.equal(b7.pending(), 1);
  assert.equal(b7.bytes(), 52);
  fs.mkdirSync(path.join(dir, 'utf8b'));
  b7.appendLog({ t: 19, d: 'x', c: 1 }); // the gap takes its slot unchecked
  // (63 bytes, itself over the cap), so this record no longer fits and is
  // dropped along with it
  assert.equal(b7.pending(), 0);
  assert.equal(b7.bytes(), 0);
  var outb = lines(path.join(dir, 'utf8b', 'log.jsonl'));
  assert.equal(outb.length, 2);
  assert.deepStrictEqual([outb[0].t, outb[0].c], [17, 1]);
  assert.equal(outb[1].c, 6);
  assert.deepStrictEqual(JSON.parse(outb[1].d),
    { dropped: 1, note: 'buffered gap' });

  fs.rmSync(dir, { recursive: true, force: true });
  console.log('test-termd-buffer: all assertions passed');
}, 150);

'use strict';

const assert = require('assert');
const { createModeTracker } = require('./termd/termd.js');

// run: node test-termd-modes.js

function tracker() { return createModeTracker(); }

// DEC private modes set by mouse reporting / bracketed paste are tracked, so
// cleanup() can turn them back off when the client detaches
var t = tracker();
t.track('\x1b[?1000h\x1b[?2004h');
assert.strictEqual(t.active[1000], true, 'mouse reporting on');
assert.strictEqual(t.active[2004], true, 'bracketed paste on');

t.track('\x1b[?1000l');
assert.strictEqual(t.active[1000], false, 'mouse reporting off');
assert.strictEqual(t.active[2004], true, 'bracketed paste still on');

// multiple parameters in one sequence
t = tracker();
t.track('\x1b[?1000;1006;1015h');
assert.strictEqual(t.active[1000], true);
assert.strictEqual(t.active[1006], true);
assert.strictEqual(t.active[1015], true);

// a mode sequence split across chunks is recognized once, whole
t = tracker();
t.track('\x1b[?10');
assert.strictEqual(t.active[1002], undefined, 'partial sequence not applied yet');
t.track('02h');
assert.strictEqual(t.active[1002], true, 'split sequence applied after completion');

// a split that only completes the numbers still works
t = tracker();
t.track('\x1b[?10;10');
t.track('06h');
assert.strictEqual(t.active[1006], true);

// a split even between ESC and '[' is stitched together
t = tracker();
t.track('\x1b');
t.track('[?1000h');
assert.strictEqual(t.active[1000], true, 'sequence split after ESC');

t = tracker();
t.track('\x1b[');
t.track('?2004h');
assert.strictEqual(t.active[2004], true, 'sequence split after ESC [');

// an incomplete sequence at the end of one chunk does not eat the next
// complete sequence, and a completed sequence is not carried over
t = tracker();
t.track('\x1b[?1000h\x1b[?10');
t.track('02h');
assert.strictEqual(t.active[1000], true);
assert.strictEqual(t.active[1002], true);

// plain escape output, OSC titles and normal text are ignored and do not
// poison the carry buffer
t = tracker();
t.track('\x1b]0;some title\x07hello \x1b(B\x1b[?1000h');
assert.strictEqual(t.active[1000], true, 'mode after OSC still parsed');

// modes outside RESET_MODES are not remembered
t = tracker();
t.track('\x1b[?1049h');
assert.strictEqual(t.active[1049], undefined);

// a very long unterminated tail is dropped rather than buffered forever, and
// parsing recovers on the next chunk
t = tracker();
t.track('\x1b[' + '9'.repeat(200));
t.track('\x1b[?1000h');
assert.strictEqual(t.active[1000], true, 'recovers after oversized tail');

console.log('test-termd-modes: ok');

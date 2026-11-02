const assert = require('assert');
const { Terminal } = require('@xterm/headless');
const { SerializeAddon } = require('@xterm/addon-serialize');
const termd = require('./termd/termd.js');

var createOscState = termd.createOscState;
var applyColorEvents = termd.applyColorEvents;
var oscPreamble = termd.oscPreamble;

// unit: preamble format and the restore semantics xterm actually implements
var state = createOscState();
applyColorEvents(state, {type: 1, index: 5, color: [255, 0, 0]});
applyColorEvents(state, [
  {type: 1, index: 256, color: [0, 255, 0]},
  {type: 1, index: 0, color: [3, 4, 5]}
]);
assert.equal(oscPreamble(state), '\u001b]4;0;#030405;5;#ff0000\u001b\\\u001b]10;#00ff00\u001b\\');
// report replies change nothing
applyColorEvents(state, {type: 0, index: 256});
assert.equal(oscPreamble(state), '\u001b]4;0;#030405;5;#ff0000\u001b\\\u001b]10;#00ff00\u001b\\');
// restore of one listed palette entry
applyColorEvents(state, {type: 2, index: 0});
assert.equal(oscPreamble(state), '\u001b]4;5;#ff0000\u001b\\\u001b]10;#00ff00\u001b\\');
// bare restore wipes the palette and leaves the specials alone
applyColorEvents(state, {type: 2});
assert.equal(oscPreamble(state), '\u001b]10;#00ff00\u001b\\');
// restore of foreground only (osc 110)
applyColorEvents(state, {type: 2, index: 256});
assert.equal(oscPreamble(state), '');
// background set and restored again (osc 11/111)
applyColorEvents(state, {type: 1, index: 257, color: [1, 2, 3]});
assert.equal(oscPreamble(state), '\u001b]11;#010203\u001b\\');
applyColorEvents(state, {type: 2, index: 257});
assert.equal(oscPreamble(state), '');
// unknown special indices change nothing
applyColorEvents(state, {type: 1, index: 259, color: [1, 2, 3]});
assert.equal(oscPreamble(state), '');

// fresh terminal wired like the daemon: xterm colour events feed a mirror state
function freshTerminal(cols, rows) {
  var term = new Terminal({ allowProposedApi: true, cols: cols, rows: rows, scrollback: 2000 });
  var ser = new SerializeAddon();
  term.loadAddon(ser);
  var state = createOscState();
  term._core._inputHandler._onColor.event(function (events) { applyColorEvents(state, events); });
  return {
    term: term,
    state: state,
    serialize: ser.serialize.bind(ser),
    idle: function () { return new Promise(function (resolve) { term.write('', function () { resolve(); }); }); }
  };
}

// stream like the daemon might have seen: colours across chunks, split OSC 4
// payload, wrapped writes, a rejected named colour, a restored palette entry
var stream = [
  ['\u001b]10;#111111\u001b\\', '\u001b[1;31m', 'RED'],
  ['TAIL', '\u001b[39m', '\u001b]4;1;#ff00ff\u001b\\'],
  ['\u001b]4;3;#00ff', 'ff\u001b\\', 'text'],
  ['tail', '\u001b[32m', 'GREEN'],
  ['\u001b[m', 'plain', 'tail'],
  ['\u001b]4;2;blue\u001b\\'],
  ['\u001b]104;1\u001b\\', '\u001b[3J', 'CLEARED']
];
var raw = stream.map(function (chunk) { return chunk.join(''); }).join('');

var t1 = freshTerminal(80, 24);

var queue = Promise.resolve();
function step(f) { queue = queue.then(f); return queue; }

step(function () {
  stream.forEach(function (chunk) { t1.term.write(chunk.join('')); });
});
step(function () { return t1.idle(); });
step(function () {
  var snapshot = t1.serialize();
  var preamble = oscPreamble(t1.state);
  // only the live entry survives: the restored entry and the rejected named
  // colour never reach the state, the split write still fully applied
  assert.equal(preamble, '\u001b]4;3;#00ffff\u001b\\\u001b]10;#111111\u001b\\');

  var t2 = freshTerminal(80, 24);
  t2.term.write(preamble + snapshot);
  var tR = freshTerminal(80, 24);
  tR.term.write(raw);
  return Promise.all([t2.idle(), tR.idle()]).then(function () {
    // the terminal that got preamble + snapshot must end up with exactly the
    // colour state of the terminal that lived through the raw stream
    assert.deepStrictEqual(t2.state, tR.state);
    // and the same screen contents, so the two serialize identically
    assert.equal(t2.serialize(), tR.serialize());
    console.log('test-termd-osc: all assertions passed');
  });
});

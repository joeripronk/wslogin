const assert = require('assert');
const { Terminal } = require('@xterm/headless');
const { SerializeAddon } = require('@xterm/addon-serialize');
const pty = require('node-pty');
const { createPtySizeWatcher } = require('./termd/termd.js');

// when the shell resizes its own terminal the daemon must resize its model
// at once: later prompts redraw with relative cursor moves, so at a stale
// width they land on the wrong rows; test that a model resized at the resize
// moment ends up exactly like one that was born at the size the shell took
function freshTerminal(cols, rows) {
  var term = new Terminal({ allowProposedApi: true, cols: cols, rows: rows, scrollback: 2000 });
  var ser = new SerializeAddon();
  term.loadAddon(ser);
  return {
    term: term,
    serialize: ser.serialize.bind(ser),
    idle: function () { return new Promise(function (resolve) { term.write('', function () { resolve(); }); }); }
  };
}

// bytes like a readline prompt that redraws its line: a write long enough to
// wrap at 40 and not at 80, then a redraw that moves up one row and clears
// the rest, so the width decides where the relative moves land
var stream = 'Q'.repeat(51) + '\u001b[1A\u001b[K' + 'M' + '\r\n$ READY\r\n';

var t1 = freshTerminal(80, 24);   // resized with the pty, like the fixed handler
var tF = freshTerminal(40, 24);   // born at the size the shell took
var tU = freshTerminal(80, 24);   // the old handler: only session.cols/rows moved

var queue = Promise.resolve();
function step(f) { queue = queue.then(f); return queue; }

step(function () {
  t1.term.resize(40, 24);
  t1.term.write(stream);
  tF.term.write(stream);
  tU.term.write(stream);
});
step(function () { return Promise.all([t1.idle(), tF.idle(), tU.idle()]); });
step(function () {
  assert.equal(t1.term.cols, 40);
  assert.equal(t1.term.rows, 24);
  // the model after the fix holds exactly what a client attached at the
  // shell's real size renders
  assert.equal(t1.serialize(), tF.serialize());
  // what the old handler left behind: at the stale width the redraw landed
  // on the wrong row, so the snapshot is already garbled
  assert.notEqual(tU.serialize(), tF.serialize());
});
// the model resize above is only worth something if the daemon learns about
// the resize at all: node-pty 1.1.0 never emits resize, so the watcher has
// to read the winsize the shell took for itself off the pty
step(function () {
  return new Promise(function (resolve, reject) {
    var p = pty.spawn('/bin/sh', ['-c', 'sleep 0.2; stty rows 10 cols 40; sleep 0.8'],
      { cols: 80, rows: 24, encoding: null });
    var got = null;
    var w = createPtySizeWatcher(p, function (size) { got = size; }, 50);
    if (!w) { reject(new Error('no pty size watcher on this platform')); return; }
    setTimeout(function () {
      try {
        assert.deepEqual(got, { cols: 40, rows: 10 });
        w.stop();
        p.kill();
        console.log('test-termd-resize: all assertions passed');
        resolve();
      } catch (e) { reject(e); }
    }, 700);
  });
});
step(function () { process.exitCode = 0; });
process.on('uncaughtException', function (e) { console.error(e); process.exit(1); });

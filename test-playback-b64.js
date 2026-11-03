const assert = require('assert');
const { Terminal } = require('@xterm/headless');
const { SerializeAddon } = require('@xterm/addon-serialize');
const { applyRecord, flushTerminal } = require('./playback');

// a pty chunk that cut a multibyte character in half is not valid utf8, so
// the daemon records it as a c:0 b64 command; playback must feed those bytes
// to the terminal, not skip them
var part1 = Buffer.from([0x63, 0x61, 0x66, 0xc3]);
var part2 = Buffer.from([0xa9]);
assert.notDeepEqual(Buffer.from(part1.toString('utf8'), 'utf8'), part1);

function freshTerminal() {
  var term = new Terminal({ allowProposedApi: true, cols: 80, rows: 24, scrollback: 2000 });
  var ser = new SerializeAddon();
  term.loadAddon(ser);
  return { term: term, serialize: ser.serialize.bind(ser) };
}

var withB64 = freshTerminal();
var old = freshTerminal();

async function main() {
  var b64 = function (b) { return { t: 0, c: 0, d: JSON.stringify({ cmd: 'b64', data: b.toString('base64') }) }; };
  applyRecord(withB64.term, { t: 1, c: 1, d: 'start ' });
  applyRecord(withB64.term, b64(part1));
  applyRecord(withB64.term, b64(part2));
  applyRecord(old.term, { t: 1, c: 1, d: 'start ' });
  applyRecord(old.term, b64(part1));
  applyRecord(old.term, b64(part2));
  applyRecord(old.term, { t: 4, c: 1, d: 'caf\u00e9' });
  await flushTerminal(withB64.term);
  await flushTerminal(old.term);
  assert.equal(withB64.serialize(), 'start caf\u00e9');
  // without the b64 branch the split bytes are dropped and the same text
  // arriving as a normal record lands as garbled output
  assert.notEqual(old.serialize(), 'start caf00e9');
  assert.ok(old.serialize().includes('caf\u00e9'));
  console.log('test-playback-b64: all assertions passed');
}

main().catch(function (e) { console.error(e); process.exit(1); });

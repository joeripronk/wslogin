# Audit server — signed uploads, session accounting, replay and reconnect

Plan for turning the receiver into an audit server and teaching the uploader
to sign what it uploads. Working branch: `wslogin-audit`.

## Why

The security review of the log pipeline concluded:

1. Session logs are user-writable. The termd daemon runs as the session user
   and creates the log with mode 0660 owned by that user, so the user can
   truncate, rewrite or append their own log at any time, and in
   CLI/termd-created directories (mode 0750, user-owned) also delete or rename
   it.
2. Tampering propagates. The uploader hashes files from the user-writable disk
   and re-uploads whatever it finds, so a mid-session rewrite lands in the
   receiver archive as if it were genuine. Receiver hashes certify transport,
   not integrity.
3. Deletion is recorded but only as "last snapshot + tombstone". A session
   deleted before its first accepted snapshot leaves only the tombstone.

What is missing is tamper *evidence*: something the session user cannot forge
or strip, on a machine the session user cannot write. This plan adds it, plus
the accounting and replay/reconnect surface that naturally sits on top of it.

## Core idea

- The uploader signs every announce with a key the session user cannot read.
  Ed25519: the source machine holds the private key
  (`root:wslogin 0640`), the audit server stores only the public key per host
  (like `hostkey.hash` today), so the audit server needs no secret and a
  stolen pubkey cannot forge signatures.
- Tamper evidence comes from the snapshot chain. Normal operation is pure
  append: each active snapshot extends the previously accepted one, and the
  final copy extends the last snapshot and carries the self-verifying tailer.
  A mid-log rewrite necessarily breaks that chain: the announced sha256 can
  no longer be an extension of the accepted prefix, the receiver reports the
  go-wrong size, and the full re-upload is recorded as a **fork** event with
  the fork offset. Every non-append transition (first, full-after-mismatch,
  shrink, corrupt, delete) is recorded in an append-only ledger.
- The signature covers the chain link (`prev`), so the uploader cannot
  silently rebase history: each signature commits it to extending the exact
  node the audit server accepted last.

What an attacker can still do (see Limitations): append fabricated lines
(chain continues, undetectable), delete the log (recorded), or fill the disk.
Detection, not prevention — the audit server never rewrites what it accepted;
it records both the attacker's bytes and the moment the chain forked.

## Components

| Piece                     | Role                                                    |
|---------------------------|---------------------------------------------------------|
| `audit.js` (new)          | canonical sign payload, sign, verify (shared by uploader and receiver, like `template.js`) |
| `termd/termd.js`          | write buffer: unconfirmed-record queue so failed appends are retried, not lost |
| `uploader.js`             | sign every announce, track per-session chain head       |
| `receiver.js`             | verify signatures, maintain ledger, audit API, require-hostkey-style `audit_require_signature` |
| `playback.js`             | replay (already works on receiver layouts), integrity column + banner |
| `install-audit.sh` (new)  | generate host keypair, print the pubkey to place on the audit server |

The audit server is one process: `receiver.js` extended with verification and
the ledger, hosting `playback` (via `createPlayback`, as `playback-server.js`
does today) and the accounting API on one HTTP listener when `audit_api=true`.

## Protocol additions (backward compatible)

Announce gains three optional fields; old uploaders/receivers keep working
when audit is off:

```json
{
  "type": "upload", "id": 7,
  "hostname": "shell.example.com", "hostkey": "<secret>",
  "username": "joeri", "session": "2f1c...", "kind": "log",
  "size": 123456, "sha256": "9f86d0818...", "offset": 100000,
  "startdate": 1761177600, "finished": false,
  "sigver": "ed25519-v1",
  "prev": "<sha256 of previous accepted chain node, null on the first>",
  "sig":  "<base64 ed25519 signature>"
}
```

Canonical payload (fixed field order, `\n` separated, exact values as
announced — `prev` is the literal string `null` for the first node):

```text
sigver hostname username session kind size sha256 offset startdate finished prev
```

Canonical node encoding (what `prev` hashes): the same fields, same order, same
`\n` separators, computed on the accepted announce — so both sides derive the
same digest for the same node. `sigver` is `ed25519-v1/<keyid>` (keyid 1–16
hex chars), so signatures stay attributable per key across rotations.

Validation before verification: `prev` is 64-char lowercase hex or `null`,
`sig` is 88-char standard base64; an unknown `sigver` is rejected
`retryable:false` when `audit_require_signature=true` and treated as unsigned
otherwise. Announces with `sig`+`prev` are ~200 bytes larger; the existing
announce maxPayload budget (256 KiB) covers it.

Chain rules on the audit server:

- First accepted node: `prev = null`.
- Append (the silent default): new node `prev` = sha256 over the canonical
  encoding of the previously accepted node; `offset` equals the previous
  node's `size`. This is the only transition that does *not* produce a ledger
  event of its own — appends are recorded as the normal accepted-node rows.
- Full upload whose content is not the extension implied by `prev` (the go-
  wrong/replace path): accepted, ledger event `fork`, `fork_offset` = previous
  accepted size.
- Announced `size` smaller than `offset` (truncation): the current protocol
  rejects this as `bad offset` and drops the stream. With audit enabled the
  receiver instead records a `shrink` event, reports its real state and lets
  the uploader re-send in full; the uploader announces with `prev` = its
  believed chain head and the fork gets recorded at `end`.
- `finished` copy must extend the last accepted node exactly (tailer
  included); a final copy that does not match the chain is a `fork` event with
  `finished:true`.
- Prune/gone: tombstone event, as today, now also a ledger row with the last
  accepted node.

Chain head tracking: the uploader keeps the per-session chain head in its scan
cache. When the connection drops it already forgets local knowledge and
re-announces everything; the audit server compares the announced `prev` with
its own chain head and on mismatch logs `chain_mismatch` (the server's chain
wins; the uploader adopts it for subsequent signatures via the state reply,
which gains an optional `chain` field). Unsigned announces are accepted
unchanged unless `audit_require_signature=true`. `chain_mismatch` is only
logged for data-bearing announces whose `prev` differs from the server's chain
head; a pure state confirmation (the post-reconnect full-match check) is
adoption, not divergence.

## Ledger and accounting

Append-only JSONL ledger, one file per host under the receiver data dir:

```text
uploads/<hostname>/ledger.jsonl
```

One row per node/event:

```json
{"ts":1761177600.5,"host":"shell.example.com","user":"joeri","session":"2f1c...",
 "event":"accepted|append|fork|shrink|corrupt|deleted|finished|chain_mismatch",
 "size":123456,"sha256":"9f86d0818...","offset":100000,
 "prev":"<hex|null>","sig":"<base64>","verified":true,"fork_offset":100000}
```

The ledger is the audit record; log files stay stored as-is. Ledger writes are
append-only `appendFileSync` lines, never rewritten. A failed ledger append
(disk full) queues the row in memory and retries with backoff; a queue overflow
(1000 rows) collapses into one summary row at the next successful write and
logs the loss. Retention: the ledger is never rewritten or pruned
automatically — export is the archival path and yearly rotation is
admin-driven after export, under the same retention policy as the stored logs.

Accounting is derived from the ledger plus the per-file metadata the receiver
already keeps, with an in-memory index rebuilt at startup:

| Endpoint (audit API)                          | Returns |
|-----------------------------------------------|---------|
| `GET /api/accounting/sessions?hostname=&username=&from=&to=&status=` | per session: identity, start (first record `t`), end (tailer `endtime` when finished), duration, snapshot count, final sha256, status `clean` / `rewritten` / `forked` / `tombstone`, signature verification result |
| `GET /api/accounting/usage?group_by=host\|user` | session counts and total minutes per host/user over a time window |
| `GET /api/accounting/ledger?hostname=&session=` | the full chain for one session, canonical order |
| `GET /api/accounting/export?format=jsonl\|csv` | the ledger, for archival |

Auth reuses the playback auth (login cookie + SSO, PAM); no per-user
restriction on the audit API by default (same model as playback today), with
the sso-group option already available. All list endpoints support
`offset`/`limit` pagination (default page size 100). Duration for unfinished
sessions is last-record time minus start; snapshot count measures the chain,
not output.

## Replay

Reuse `playback.js` on the audit server exactly as `playback-server.js` does
today (it already understands the active/archive layouts and reads the header
record). Additions:

- Session list rows gain `status` and `verified` columns from the ledger index.
- Sessions with status `rewritten`/`forked` replay with a banner naming the
  fork offset and event time; `clean` sessions may show a verified badge.
  Replay shows the bytes as accepted — the audit trail records detection, it
  does not restore the pre-fork view beyond the last accepted prefix.
- Replay of `tombstone` sessions shows the last accepted snapshot plus the
  deleted-session tailer.

## Reconnect

Live access stays where it lives today: on the source host, through the
`viewurl`/`shareurl` in the stored header record (playback already offers
these live links). On the audit server:

- Sessions in the active layout are reconnectable: the replay page shows the
  header's view/share links as reconnect links.
- Once a session is pruned (gone/list), the links are dead and the session
  becomes replay-only; the ledger tombstone records when.
- Reconnect links are secrets, same handling as on the source host.

No live proxying through the audit server in this plan: the uploader keeps
near-real-time snapshots, which is enough for audit viewing, and reconnect
means "go back to the host that owns the live terminal".

## termd write buffer

When the audit/uploader daemon is down, the log file is already the durable
buffer: the uploader re-announces every present log after it reconnects, so
nothing that reached disk is lost. The termd-side buffer covers what the file
path does not:

1. **Failed writes.** termd appends each event immediately and currently
   swallows errors silently (`catch (e) {}` in `appendLog`, termd.js:224-226):
   a failed append — disk full, directory or file tampered with by the user —
   loses the record and the chain continues as if nothing happened.
2. **RAM-only state.** Between appends the daemon's terminal emulator holds
   the screen; if the daemon dies before the next append, those events exist
   only in RAM.
3. **Direct audit push (future phase).** If termd ever pushes events straight
   to the daemon instead of relying on the uploader's file scan, records not
   yet confirmed by the daemon need the same queue.

Design:

- termd keeps every record in a bounded in-RAM queue of unconfirmed records;
  a record leaves the queue only after its append to the log file succeeded.
- A failed append keeps the record in the queue and is retried on the next
  event or a timer; the queue preserves per-session order and flushing is
  always append — the buffer never rewrites history, so the audit chain is
  unaffected and buffered flushes are normal append nodes.
- On overflow (cap reached, e.g. 100000 records or 50 MiB) the oldest records
  are kept, newer ones are counted as dropped, and when the path recovers
  termd appends an explicit gap record (`c:6`, "buffered gap, dropped N
  records") instead of losing data silently; the ledger records the gap.
- RAM-only losses are explicit: a killed or crashed daemon loses its
  unconfirmed queue; what is on disk survives. Documented, not fixed — a
  disk spool for unconfirmed records would sit in the user-owned registry dir
  and inherit the user-writability problem the buffer is meant to escape.
- Playback and tailer readers must ignore unknown record types (`c >= 6`,
  including the gap record) without failing on them.

## Configuration

Uploader side (source machines):

```ini
audit_enabled=false
audit_sign_key=/etc/wslogin/audit-ed25519.pem   # absolute, root:wslogin 0640
```

Audit server side:

```ini
audit_require_signature=false
audit_require_hostkey=true          # audit deployments should require hostkeys
audit_ledger_dir=uploads            # ledger.jsonl lives per host under data_dir
audit_pubkey_dir=uploads            # <hostname>/pubkeys/<keyid>, multiple allowed
audit_alert_command=                # optional: run on fork/shrink/chain_mismatch
audit_api=true
```

`install-audit.sh` generates the host keypair (`ssh-keygen -t ed25519`
style file the uploader can read), prints the public key to paste on the
audit server as `uploads/<hostname>/pubkeys/<keyid>`, and the audit server admin stores
it; verification is by stored pubkey, constant-time where applicable. Multiple
keys per host are allowed: rotation means adding a new keyid (the uploader's
key file carries its id), and the old pubkey stays verifiable until no chain
references it — historical signatures must keep validating. `audit_alert_command`
is a shell command run on fork/shrink/chain_mismatch events (no command
by default: logging only; gaps are recorded in ledger rows and do not alert);
it must not receive log content.

## Limitations (state them in RECEIVER.md)

- Fabricated appends are undetectable: a user can append fake output lines to
  their own log and the chain continues normally.
- A session deleted before its first accepted snapshot leaves only a tombstone.
- Users cannot stop or block the uploader (it runs as the service user), but a
  shared primary group gives group members rw on each other's recordings
  (termd.js comment); audit assumes private groups — enforce it.
- The signing key lives on the source machine readable by the service user: a
  root-level compromiser of that host can forge its whole chain. The threat
  model is other users of the host, not its root.
- The audit server trusts the uploader's word for *when* it saw bytes (chain
  order), not for what they meant.

## Implementation order

1. `audit.js`: canonical payload, sign, verify; unit tests with generated keys.
2. termd: write buffer — unconfirmed-record queue with retry and explicit gap
   records (`c:6`); no silent append failures.
3. Uploader: load key when `audit_enabled`, sign announces, track chain head,
   adopt server chain after resync; `--once` mode signs too.
4. Receiver: pubkey lookup, verify announces with `sig`, reject bad signatures
   (`retryable:false`) when `audit_require_signature`; ledger writer; shrink
   event path; `chain` field on state replies.
5. Ledger index + accounting endpoints + export.
6. Playback: status/verified columns, fork banner.
7. `install-audit.sh` + systemd notes + RECEIVER.md protocol section update.

## Test plan

- End-to-end on localhost: uploader (signed) → receiver (audit on) → playback.
- Tamper drills: mid-log rewrite while active (expect `fork` at the right
  offset), truncate (expect `shrink` then re-upload), delete active log
  (expect tombstone + last snapshot archived), delete before first snapshot
  (tombstone only), fabricated append (stays `accepted`, documented).
- Chain integrity: replay ledger after restart, chain head survives
  reconnect/resync (`chain_mismatch` on forced divergence).
- Compatibility: unsigned uploader against audit-on receiver (rejected only
  when required); signed uploader against plain receiver (fields ignored).
- Buffer drills: failed append (disk full) keeps the record and retries;
  daemon killed with a non-empty queue loses only RAM-only records (documented);
  queue overflow records the gap; flush order preserved after uploader downtime.
- Signature verify cost per announce (should be negligible next to hashing).
- Canonical encoding test vectors shared by sign and verify.
- Key rotation drill: new keyid signs while old signatures still verify.
- Ledger failure drill: failed append queues and retries; overflow collapses
  into a summary row.
- Alert hook fires on fork (test command writes a marker file).

## Checklist

- [x] `audit.js` shared module with canonical payload and node-encoding test
      vectors.
- [x] termd write buffer: bounded unconfirmed queue, retry on failed append,
      explicit gap record on overflow.
- [x] Sig/prev/sigver validation, multi-pubkey per host (rotation), alert hook,
      endpoint pagination.
- [x] Uploader signs announces; key file mode checked at startup.
- [x] Receiver verifies signatures and writes the append-only ledger.
- [x] Non-append transitions recorded: fork/shrink/corrupt/deleted.
- [x] Chain head tracking survives reconnect (server chain wins).
- [x] Accounting endpoints + CSV/JSONL export.
- [x] Replay columns + banner; reconnect links for active sessions.
- [x] `install-audit.sh`, config docs, RECEIVER.md protocol update.
- [x] All audit features default off; nothing changes for existing deployments.

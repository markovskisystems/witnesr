# Changelog

## Suite v4.8 — 2027-01-02

Adversarial round 9: 44 new attacks, 23 vulnerabilities fixed
(Tripwr burst-and-silence, encoded claim bypass, contract budget).
Replay extended to 17,241 sessions. 483->564 tests.

## Suite v4.7 — 2027-01-02

Witnesr key rotation + external tip anchoring (rollback detection),
Tripwr Witnesr chain-break signals, framing-safe. 431->483 tests.

## Unreleased — seq-overflow hardening (local, not published)

Seq bounded to SQLite int64 (`MAX_SEQ = 2**63-1`) on append and
verify: appending past a tip at `2**63-1` now raises a clean
"ledger exhausted" `ValueError` instead of raw `OverflowError` from
the SQLite binding, and entries with seq outside int64 / non-int /
bool are rejected as invalid (a validly signed partial entry at
seq `2**70` previously verified). Same class bounded consistently:
pack `first_seq`/`last_seq`/`entry_count`, anchor
`entry_count`/`last_seq`, rotation `effective_from_seq`, caller
`min_last_seq`/`expected_count`, and huge-int
`ts`/`exported_at`/`anchored_at`/`rotated_at` (which crashed
`math.isfinite()` with `OverflowError`) now fail cleanly everywhere.
121 -> 131 tests.

## Unreleased — key rotation + signed tip anchoring (local, not published)

Ed25519 key rotation: `Ledger.rotate_key()` / CLI `rotate-key` seals
a dual-signed (old + new key) `key_rotation` entry in-chain — no
schema change, existing ledgers untouched; historical entries verify
under the key effective at their seq, stale old keys cannot append /
export / anchor, forged/unsigned/skipped/out-of-order/key-reusing
rotations rejected, reserved kind cannot be hand-appended. Verifiers
pin the root/original public key and validate the rotation chain.
Evidence packs exported after rotation are pack v4 carrying the key
history inside the signed core (unrotated ledgers still export v3;
v2/v3 packs verify as before). HMAC ledgers cannot rotate (no public
key to pin) but can anchor. Signed tip anchors:
`Ledger.export_anchor()` / CLI `anchor` + `verify-anchor`, checked
via `verify(anchor=...)` / `verify_pack(..., anchor=...)` / CLI
`--anchor` — rollback/truncation/fork below the anchored tip and
diverging key histories detected, pre-rotation anchors stay valid
after rotation, `previous_anchor` / `--previous-anchor` rejects
replayed stale anchors, requires the previous tip to still be
present in the chain/pack (fork + fresh anchor from a compromised
current key fails), and rejects backdated `anchored_at`. Anchors must be stored externally. 95 -> 121
tests.

## Suite v4.6 — 2027-01-02

FP calibration 0.63%->0.045%, low-and-slow colluding detection,
claim expiry index (latency tail), critical PoP small-order forgery
closed, auto-seal idempotency. 399->431 tests.

## Suite v4.5 — 2027-01-02

Scopr->Witnesr auto-sealing: verdicts, receipts and conflict stops
seal automatically when configured, durable retry queue, idempotent,
failure never breaks verdicts. Quickstart proves the loop.

## Unreleased — Scopr auto-sealing, 2027-01-02

Local, awaiting approval, not published. Scopr can now seal every
verdict, issued receipt, and claim conflict stop into Witnesr
automatically (SCOPR_WITNESR_DB + signing key on the Scopr server;
durable queue + retry + idempotency keys on the Scopr side). No
Witnesr code change; README honest-limits updated (auto-ingestion
no longer listed as missing).

## Suite v4.4 — 2027-01-01

1-hour adversarial marathon: gerund intent, claim/revoke race,
probe-spec disclosure, framing variants, syslog formats, Witnesr
duplicate-key VALID, missing-DB VALID, quickstart env/port race.
221->389 tests.

## Unreleased — Witnesr-only adversarial marathon 2027-01-01 (local, not published)

Duplicate-key/BLOB DB payload parser differentials closed; CLI
verify/replay/export/tip open read-only and refuse missing ledgers
(missing DB no longer "verifies"); verify-pack requires a pinned key
and reads only capped regular files (FIFO/device no longer hang);
export refuses to overwrite the DB/hardlinks and exits nonzero on an
invalid chain; exact DB schema validation (triggers/views/foreign
DBs/index-SQL smuggling refused, checked on open and append);
wrong-key append refusal; cumulative timestamp walk-back closed;
idempotency compared canonically and replay verifies the full chain;
replay(None) all-contracts leak closed; NFC identifiers; payload
bidi/__proto__ rejection; empty/wrong-type/both-env credentials fail
closed; small-order check ~3x faster and verification problem cap
(verify DoS); `tip` anchoring command + CLI pins. 41 -> 76 tests.

## Suite v4.3 — 2027-01-01

20-minute adversarial marathon: Witnesr total-forgery (zero key)
closed, pack v3 signed digest; Scopr intent/path canonicalisation,
body cap, rate-limiter fail-open, SDK redirect secret leak, weak-key
startup refusal; Tripwr out-of-order evasion, identity normalisation,
stale-event revoke. 141->221 tests.

## Unreleased — adversarial marathon 2027-01-01 (local, not published)

Pack format v3: signed entries digest (partial-pack splicing closed),
domain-separated pack signature, strict pack/entry field and type
checks, small-order Ed25519 public keys and non-canonical base64
rejected, int-ts chain poisoning fixed, replay/idempotent-replay
verify before returning, concurrent reader/writer and multi-process
init races fixed, CLI pins its own public key for verify-pack,
strict JSON (duplicate keys/NaN rejected), atomic symlink-safe
export, pinned-tip anti-rollback checks. 41 tests.

## Suite v4.2 — 2027-01-01

Full-suite adversarial test (round 8): framing variants closed
(stolen/obsolete token, historic-log replay), Witnesr pack metadata
signed, idempotency collision, conflict-response redaction, claim
squat cap. 24 attacks, 19 vulnerabilities, 24/24 repelled.
Replay extended: 15,406 edit sessions, 98.39% granted, 62 stops.
141 tests across suite.

## Suite v4.0 — 2027-01-01

Witnesr joins the Agent Referee as the evidence layer.
*Scopr authorizes. Tripwr detects. Witnesr proves.*

- Hash-chained verdict ledger (SQLite): each entry's hash covers the
  previous hash plus the canonical JSON record; atomic append.
- Ed25519 signatures; evidence packs verify offline with the public
  key only (cross-owner neutral records). HMAC-SHA256 fallback.
- Replay: reconstruct any job's timeline from the ledger alone.
- Evidence pack export (format v2) + offline verify; tampered,
  truncated, reordered or deleted entries fail verification.
- CLI: keygen / init / append / verify / replay / export / verify-pack.
- Safety guards: payload caps, idempotency keys, DB chmod 600,
  fsync durability, malformed input fails cleanly.
- Adversarial round: truncation, reordering, duplicate injection,
  seq gaps, timestamp tampering, forged packs, key confusion,
  200 concurrent appends — all repelled. 19 tests.

Honest limits: pin the issuer public key out-of-band; private-key
compromise = forgery until rotation (not built); no external
anchoring/timestamping, PDF packs, or Scopr auto-ingestion yet.

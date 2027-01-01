# Changelog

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

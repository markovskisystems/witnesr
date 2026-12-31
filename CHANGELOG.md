# Changelog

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

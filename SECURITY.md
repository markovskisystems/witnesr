# Security — Witnesr

- Signing: Ed25519 preferred (`WITNESR_PRIVATE_KEY`, base64 raw key).
  Evidence packs verify with the public key only — no secret needed to
  check a record, so neither owner can forge the other's copy. HMAC
  fallback (`WITNESR_KEY`) is symmetric and weaker; use only where
  `cryptography` is unavailable. Keys from env only; never commit or
  log them. Key rotation tooling not built yet.
- Pin the issuer's public key out-of-band. A pack's embedded public key
  proves internal consistency only; an attacker can re-sign a fake pack
  with their own keypair, and only a pinned key catches that.
- Threat model: an attacker with DB write access but not the private
  key cannot alter, delete (mid-chain), reorder, or forge entries
  without verification failing (adversarial tests cover each).
  Tail truncation / rollback and replay of a stale pack are NOT
  detectable from the ledger alone: pin the tip hash / entry count
  (`expected_tip_hash`, `min_last_seq`, CLI `--expected-tip`) from an
  earlier export or external anchor. An attacker with the private key
  can forge until rotation. External anchoring / trusted
  timestamping not built yet. Small-order Ed25519 public keys and
  non-canonical base64 signatures are rejected.
- Guards: 64 KiB payload cap, kind/contract length caps, sane-timestamp
  check, idempotency keys against duplicate appends, atomic appends
  under concurrency, DB file chmod 600, fsync on commit
  (`synchronous=FULL`), constant-time hash/signature compares.
- Verification is offline and read-only: `verify` / `verify-pack` never
  modify the ledger.
- Report issues privately to the maintainer; do not test against
  systems you don't own.

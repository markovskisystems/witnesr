# Security — Witnesr

- Signing: Ed25519 preferred (`WITNESR_PRIVATE_KEY`, base64 raw key).
  Evidence packs verify with the public key only — no secret needed to
  check a record, so neither owner can forge the other's copy. HMAC
  fallback (`WITNESR_KEY`) is symmetric and weaker; use only where
  `cryptography` is unavailable. Keys from env only; never commit or
  log them. Exactly one credential may be supplied: setting both env
  keys, an empty key, or a wrong-typed key is an error, never a
  silent fall-through to another credential. Key rotation tooling
  not built yet. Do not reuse the Witnesr key in other protocols:
  entry signatures are over the entry hash hex (pack signatures are
  domain-separated, entry signatures are not yet).
- Pin the issuer's public key out-of-band. A pack's embedded public key
  proves internal consistency only; an attacker can re-sign a fake pack
  with their own keypair, and only a pinned key catches that. The CLI
  therefore refuses `verify-pack` with no pinned key unless
  `--allow-embedded-key` is passed explicitly.
- Threat model: an attacker with DB write access but not the private
  key cannot alter, delete (mid-chain), reorder, or forge entries
  without verification failing (adversarial tests cover each). The DB
  schema is validated exactly on open and on append (unexpected
  tables/views/triggers/indexes or altered table/index SQL are
  refused, so a planted trigger cannot rewrite future appends, and a
  foreign database is never adopted). Stored payloads must be strict
  JSON text (duplicate keys / NaN / BLOB copies are rejected, so no
  parser differential). Append refuses to extend a chain whose tip
  this key did not sign (wrong-key pollution), and reads the stored
  row back inside the transaction.
  Tail truncation / rollback, DB-copy forks, and replay of a stale
  pack are NOT detectable from the ledger alone: pin the tip hash /
  entry count (`Ledger.tip()`, CLI `tip`, `expected_tip_hash`,
  `expected_count`, `min_last_seq`, CLI `--expected-tip` /
  `--expected-count` / `--min-last-seq`) from an earlier export or
  external anchor. An attacker with the private key can forge until
  rotation. External anchoring / trusted timestamping not built yet:
  entry timestamps are caller-asserted (the CLI always uses now;
  the API `ts=` parameter exists for historic import, bounded by
  the max-timestamp walk-back rule). Small-order / off-curve
  Ed25519 public keys and R components, S=0 / S>=L, and
  non-canonical base64 signatures are rejected.
- Guards: 64 KiB payload cap, kind/contract length caps, NFC
  normalisation of kind/contract/idempotency identifiers,
  control/bidi/format characters rejected in identifiers and payload
  strings, `__proto__` payload keys rejected, sane-timestamp check,
  idempotency keys against duplicate appends (compared canonically,
  so `{"x":1}` and `{"x":true}` collide loudly, not silently),
  atomic appends under concurrency, DB pre-created and kept chmod
  600 (WAL sidecars included, symlinked sidecars refused),
  `secure_delete=ON`, fsync on commit (`synchronous=FULL`),
  constant-time hash/signature compares, verification problem lists
  capped so a forged pack cannot buy unbounded signature checks.
- Verification is offline and read-only: CLI `verify` / `replay` /
  `export` / `tip` open the ledger read-only and refuse a missing
  ledger instead of creating an empty one that "verifies";
  `verify-pack` reads only regular files with a size cap.
  `Ledger(path)` (library) still creates a ledger if absent — use
  `Ledger(path, read_only=True)` for verification-only opens.
- Evidence packs are plaintext and leak metadata by design:
  exported entries' timestamps, seq gaps (how many other entries
  exist between them), and the previous entry's hash. A per-contract
  pack proves that contract's entries, not that no other entries
  exist. Anyone who can append can squat an idempotency key;
  idempotency keys are global, not per-contract.
- Canonical JSON is Python's: payload integers beyond 2^53 or
  exotic floats may not round-trip through non-Python verifiers.
  Verifying a maximum-size pack (100k entries) is CPU-heavy
  (~0.5 ms/entry on a throttled core); that is the cost of strict
  point validation on every signature.
- Report issues privately to the maintainer; do not test against
  systems you don't own.

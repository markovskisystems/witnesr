# Security — Witnesr

- Signing: Ed25519 preferred (`WITNESR_PRIVATE_KEY`, base64 raw key).
  Evidence packs verify with the public key only — no secret needed to
  check a record, so neither owner can forge the other's copy. HMAC
  fallback (`WITNESR_KEY`) is symmetric and weaker; use only where
  `cryptography` is unavailable. Keys from env only; never commit or
  log them. Exactly one credential may be supplied: setting both env
  keys, an empty key, or a wrong-typed key is an error, never a
  silent fall-through to another credential. Do not reuse the Witnesr
  key in other protocols: entry signatures are over the entry hash
  hex (pack/anchor/rotation signatures are domain-separated, entry
  signatures are not yet).
- Key rotation (Ed25519 only; HMAC has no public key to pin a
  rotation chain to): `Ledger.rotate_key(new_private_key)` / CLI
  `rotate-key` seals a `key_rotation` entry signed by BOTH the old
  and new keys (domain-separated, hash-linked to the previous
  rotation, sequential index, effective-from seq). Entries before it
  verify under the old key, from it onward under the new key; the
  reserved kind cannot be hand-appended. Forged (attacker-signed),
  unsigned/half-signed, skipped, out-of-order, key-reusing, or
  deleted rotation records fail verification. Rotating refuses a
  chain that does not currently verify, the same/retired key, and a
  stale (already-rotated) key; afterwards the old key cannot append,
  export packs, or anchor. Pack v4 (exported only once rotated;
  unrotated ledgers still export v3) carries the full key history
  inside the signed pack core, and full packs must contain every
  rotation entry the history claims. After rotating, update
  `WITNESR_PRIVATE_KEY` everywhere the old key sealed (e.g. Scopr's
  `SCOPR_WITNESR_PRIVATE_KEY`) and export a fresh anchor.
- Pin the issuer's public key out-of-band — the ROOT (original) key
  after rotation; the dual-signed rotation chain is validated from
  it. A pack's/anchor's embedded key history proves internal
  consistency only; an attacker can re-sign a fake pack with their
  own keypair, and only a pinned key catches that. The CLI therefore
  refuses `verify-pack` / `verify-anchor` with no pinned key unless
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
  pack are NOT detectable from the ledger alone. Signed tip anchors
  (`Ledger.export_anchor()`, CLI `anchor`): a domain-separated
  statement of entry_count/last_seq/tip_hash/time plus the key
  history and its digest, signed by the current key, refusing to
  anchor an invalid chain or with a stale key. The anchor MUST be
  stored externally (another system/counterparty/timestamping
  service — anywhere the ledger writer cannot rewrite); kept beside
  the DB it proves nothing. Checked via `verify(anchor=...)`,
  `verify_pack(..., anchor=...)`, CLI `--anchor`, the anchored tip
  must still be present in the chain: rollback/truncation below it,
  a different hash at the anchored seq (fork/rewrite), and a key
  history diverging from the anchor's all fail; appending past the
  anchor is fine, and pre-rotation anchors remain valid after
  rotation (history-prefix rule). Anchors are monotonic: keep the
  LATEST and pass it as `previous_anchor` / `--previous-anchor` —
  a replayed stale anchor is rejected, the previous anchor's tip
  must still be present in the chain/pack (a fork carrying a fresh
  anchor minted by a compromised current key fails against it), and
  `anchored_at` must not run backwards past the previous anchor or
  predate the anchored entry; but an old anchor alone cannot detect
  rollback to its own point. The older tip-hash/count
  pins (`Ledger.tip()`, CLI `tip`, `expected_tip_hash`,
  `expected_count`, `min_last_seq`) still work. An attacker with the
  private key can forge until rotation; if the old key was already
  compromised before rotating, they can fork a rival rotation from
  it, distinguishable only by the genuine history/anchor reaching
  the verifier — anchor externally immediately after rotating.
  Trusted third-party timestamping is not built: entry/anchor
  timestamps are caller-asserted (the CLI always uses now; the API
  `ts=` parameter exists for historic import, bounded by the
  max-timestamp walk-back rule). Small-order / off-curve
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
  `export` / `tip` / `anchor` open the ledger read-only and refuse a
  missing ledger instead of creating an empty one that "verifies";
  `verify-pack` / `verify-anchor` read only regular files with a
  size cap. `rotate-key` requires an existing ledger.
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

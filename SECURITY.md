# Security — Witnesr

- Signing key comes from `WITNESR_KEY` env var only; never commit it,
  never log it. Rotate by re-sealing under a new ledger (key rotation
  tooling not built yet).
- Threat model: an attacker with DB write access but not the key cannot
  alter, delete, or forge entries without verification failing. An
  attacker with the key can forge — HMAC is symmetric; asymmetric
  signatures / external anchoring are the planned fix for true
  cross-owner neutrality.
- Verification is offline and read-only: `verify` / `verify-pack` never
  modify the ledger.
- Report issues privately to the maintainer; do not test against systems
  you don't own.

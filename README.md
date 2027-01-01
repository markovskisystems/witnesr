# Witnesr — the evidence layer of the Agent Referee

**Markovski Systems · Suite v4.0**

[![tests](https://github.com/markovskisystems/witnesr/actions/workflows/tests.yml/badge.svg)](https://github.com/markovskisystems/witnesr/actions/workflows/tests.yml)

*Scopr authorizes. Tripwr detects. Witnesr proves.*

AI agents fight over shared systems and claim work is "done" when it
silently failed. [Scopr](https://github.com/markovskisystems/scopr)
registers what each agent may do and verifies done-claims against
reality. Witnesr is the neutral witness: every verdict is sealed into a
hash-chained, Ed25519-signed ledger that neither side can rewrite afterwards.

## What it does

- **Hash-chained verdict ledger** — each entry's hash covers the previous
  hash plus the canonical JSON record; entries are Ed25519-signed.
  Tamper with any record and the chain breaks visibly.
- **Replay** — reconstruct any job's timeline (contract → claims →
  verdict) from the ledger alone, in order.
- **Evidence packs** — export a signed JSON pack (entries + chain proof)
  for insurance, audit, or dispute. Anyone can verify it offline with
  the **public key only**; a tampered pack fails.
- **Cross-owner records** — both owners get the same sealed record, and
  neither can forge the other's copy: verification needs no secret.
- **Scopr auto-sealing** — run Scopr with `SCOPR_WITNESR_DB` +
  `SCOPR_WITNESR_PRIVATE_KEY` and every verdict, issued receipt, and
  claim conflict stop seals itself here, queued durably in Scopr's
  database and retried if this ledger is briefly unavailable. No
  manual append step; see the
  [Scopr quickstart](https://github.com/markovskisystems/scopr/blob/main/QUICKSTART.md).

## Quickstart

Install from GitHub (not on PyPI yet — that needs a PyPI account and a
release step, planned as a future step):

```bash
pip install git+https://github.com/markovskisystems/witnesr.git
witnesr keygen   # prints WITNESR_PRIVATE_KEY + the public key to pin
export WITNESR_PRIVATE_KEY='...'  # base64 raw Ed25519 private key
witnesr --db witnesr.db init
witnesr --db witnesr.db append --contract-id job-1 '{"result":"VERIFIED"}'
witnesr --db witnesr.db verify
witnesr --db witnesr.db replay job-1
witnesr --db witnesr.db export --contract-id job-1
witnesr verify-pack evidence-pack.json --public-key '<public key>'
witnesr --db witnesr.db tip   # anchor material: pin tip_hash + entry_count
```

Full Agent Referee tour (Scopr claims → 409 `stop_and_ask` →
probe-verified done-claim → sealed here → pack verified):
`pip install git+https://github.com/markovskisystems/scopr.git` then
`scopr quickstart` — see the
[Scopr quickstart](https://github.com/markovskisystems/scopr/blob/main/QUICKSTART.md).
From a clone, `python3 examples/demo.py` appends, verifies, tampers,
and watches verification fail.

SQLite storage. Ed25519 via `cryptography`; HMAC-SHA256 fallback
(stdlib only, `WITNESR_KEY`) for environments without it — symmetric,
so weaker for cross-owner use. Pack format v3 (entry list bound by a
signed digest; legacy v2 full packs still verify, v2 per-contract
packs must be re-exported).

## Honest limits

- Ed25519 packs verify with the public key, but an embedded public key
  only proves internal consistency — pin the issuer's real public key
  out-of-band, or an attacker can re-sign a fake pack with their own key.
  Third-party anchoring / timestamping not built yet.
- Private key compromise = forgery until rotation (rotation not built).
- The ledger proves records weren't altered after sealing; it cannot prove
  an event that was never appended happened.
- Tail truncation / rollback (deleting the newest entries, or replaying
  an old pack) is undetectable from the ledger alone — pin the tip hash
  and count (`witnesr tip`, `verify(expected_tip_hash=…)`,
  `verify-pack --expected-tip/--min-last-seq`) from an earlier export
  or external anchor to catch it. `verify-pack` refuses to run
  unpinned unless `--allow-embedded-key` is passed.
- No PDF packs, no anchoring yet. (Scopr auto-sealing into Witnesr
  is built — see above; claim-conflict entries carry no contract_id,
  so per-contract packs hold verdicts + receipts, full packs also
  hold conflict stops.)

## Licence

Business Source License 1.1 (see LICENSE): evaluation, testing, research
and personal use free; production/commercial/competing use requires a
commercial licence from Aleksandar Markovski. Converts to Apache 2.0
four years after first public distribution.

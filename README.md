# Witnesr — the evidence layer of the Agent Referee

**Markovski Systems · Suite v4 (coming soon — local core, not yet released)**

*Scopr authorizes. Tripwr detects. Witnesr proves.*

AI agents fight over shared systems and claim work is "done" when it
silently failed. [Scopr](https://github.com/markovskisystems/scopr)
registers what each agent may do and verifies done-claims against
reality. Witnesr is the neutral witness: every verdict is sealed into a
hash-chained, signed ledger that neither side can rewrite afterwards.

## What it does

- **Hash-chained verdict ledger** — each entry's hash covers the previous
  hash plus the canonical JSON record; entries are HMAC-signed. Tamper
  with any record and the chain breaks visibly.
- **Replay** — reconstruct any job's timeline (contract → claims →
  verdict) from the ledger alone, in order.
- **Evidence packs** — export a signed JSON pack (entries + chain proof)
  for insurance, audit, or dispute. Anyone with the key can verify it
  offline; a tampered pack fails.
- **Cross-owner records** — both owners get the same sealed record.

## Quickstart

```bash
export WITNESR_KEY='change-me'
python3 examples/demo.py        # append, verify, tamper, watch it fail
python3 -m witnesr.cli --db witnesr.db init
python3 -m witnesr.cli --db witnesr.db append --contract-id job-1 '{"result":"VERIFIED"}'
python3 -m witnesr.cli --db witnesr.db verify
python3 -m witnesr.cli --db witnesr.db replay job-1
python3 -m witnesr.cli --db witnesr.db export --contract-id job-1
python3 -m witnesr.cli verify-pack evidence-pack.json
```

Python stdlib only. SQLite storage.

## Honest limits

- HMAC signing: whoever holds the key can forge. Cross-owner neutrality
  needs asymmetric signatures / third-party anchoring (planned, not built).
- The ledger proves records weren't altered after sealing; it cannot prove
  an event that was never appended happened.
- No PDF packs, no Scopr auto-ingestion, no anchoring yet — Suite v4 core.

## Licence

Business Source License 1.1 (see LICENSE): evaluation, testing, research
and personal use free; production/commercial/competing use requires a
commercial licence from Aleksandar Markovski. Converts to Apache 2.0
four years after first public distribution.

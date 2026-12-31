"""Witnesr — hash-chained, signed verdict ledger.

Stdlib only. Each entry: hash = SHA256(prev_hash + canonical JSON of
{seq, ts, kind, contract_id, payload}); signature = HMAC-SHA256(key, hash).
Tampering with any entry breaks its hash, its signature, and every
subsequent prev_hash link.
"""
import hashlib, hmac, json, os, sqlite3, time

GENESIS = "0" * 64

def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def entry_hash(prev_hash, seq, ts, kind, contract_id, payload) -> str:
    body = canonical({"seq": seq, "ts": ts, "kind": kind,
                      "contract_id": contract_id, "payload": payload})
    return hashlib.sha256((prev_hash + body).encode()).hexdigest()

def sign(key: bytes, h: str) -> str:
    return hmac.new(key, h.encode(), hashlib.sha256).hexdigest()

class Ledger:
    def __init__(self, db_path, key=None):
        self.db_path = str(db_path)
        if key is None:
            env = os.environ.get("WITNESR_KEY", "")
            if not env:
                raise ValueError("WITNESR_KEY env var (or key=) required")
            key = env.encode()
        self.key = key if isinstance(key, bytes) else str(key).encode()
        self.db = sqlite3.connect(self.db_path)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("""CREATE TABLE IF NOT EXISTS entries(
            seq INTEGER PRIMARY KEY, ts REAL, kind TEXT, contract_id TEXT,
            payload TEXT, prev_hash TEXT, hash TEXT, signature TEXT)""")
        self.db.commit()

    def append(self, kind, payload, contract_id=None, ts=None):
        if not isinstance(payload, dict):
            raise TypeError("payload must be a JSON object (dict)")
        ts = time.time() if ts is None else ts
        with self.db:  # atomic: read tip + insert
            self.db.execute("BEGIN IMMEDIATE")
            row = self.db.execute(
                "SELECT seq, hash FROM entries ORDER BY seq DESC LIMIT 1").fetchone()
            seq = (row["seq"] + 1) if row else 1
            prev = row["hash"] if row else GENESIS
            h = entry_hash(prev, seq, ts, kind, contract_id, payload)
            sig = sign(self.key, h)
            self.db.execute("INSERT INTO entries VALUES (?,?,?,?,?,?,?,?)",
                (seq, ts, kind, contract_id, canonical(payload), prev, h, sig))
        return {"seq": seq, "ts": ts, "kind": kind, "contract_id": contract_id,
                "payload": payload, "prev_hash": prev, "hash": h, "signature": sig}

    def entries(self, contract_id=None):
        q = "SELECT * FROM entries"
        args = ()
        if contract_id is not None:
            q += " WHERE contract_id=?"; args = (contract_id,)
        q += " ORDER BY seq"
        out = []
        for r in self.db.execute(q, args):
            d = dict(r); d["payload"] = json.loads(d["payload"]); out.append(d)
        return out

    def verify(self, entries=None):
        """Return (ok, problems list). Empty ledger verifies OK."""
        entries = self.entries() if entries is None else entries
        return verify_entries(entries, self.key)

    def replay(self, contract_id):
        """Timeline for one job, in ledger order."""
        return [{"seq": e["seq"], "ts": e["ts"], "kind": e["kind"],
                 "payload": e["payload"], "hash": e["hash"]}
                for e in self.entries(contract_id)]

    def export_pack(self, contract_id=None):
        entries = self.entries(contract_id)
        ok, problems = verify_entries(entries, self.key, partial=contract_id is not None)
        pack = {"pack_version": 1, "issuer": "Markovski Systems — Witnesr",
                "exported_at": time.time(), "contract_id": contract_id,
                "entries": entries,
                "tip_hash": entries[-1]["hash"] if entries else GENESIS,
                "chain_valid_at_export": ok}
        pack["pack_signature"] = sign(self.key, canonical(
            {k: pack[k] for k in ("pack_version", "contract_id", "tip_hash")}))
        return pack

def verify_entries(entries, key, partial=False):
    """Check seq order, prev_hash links, hashes, signatures.
    partial=True: entries are a filtered subset — links between consecutive
    included entries may skip seqs, so only hashes/signatures are checked
    plus links where seqs are consecutive."""
    problems, prev_hash, prev_seq = [], GENESIS, 0
    for e in entries:
        if not partial:
            if e["seq"] != prev_seq + 1:
                problems.append(f"seq gap at {e['seq']}")
            if e["prev_hash"] != prev_hash:
                problems.append(f"chain break at seq {e['seq']}")
        elif prev_seq and e["seq"] == prev_seq + 1 and e["prev_hash"] != prev_hash:
            problems.append(f"chain break at seq {e['seq']}")
        h = entry_hash(e["prev_hash"], e["seq"], e["ts"], e["kind"],
                       e["contract_id"], e["payload"])
        if not hmac.compare_digest(h, e["hash"]):
            problems.append(f"hash mismatch at seq {e['seq']} (tampered?)")
        if not hmac.compare_digest(sign(key, e["hash"]), e["signature"]):
            problems.append(f"bad signature at seq {e['seq']} (wrong key or forged)")
        prev_hash, prev_seq = e["hash"], e["seq"]
    return (not problems), problems

def verify_pack(pack, key):
    if isinstance(key, str): key = key.encode()
    entries = pack.get("entries", [])
    ok, problems = verify_entries(entries, key, partial=pack.get("contract_id") is not None)
    tip = entries[-1]["hash"] if entries else GENESIS
    if tip != pack.get("tip_hash"):
        ok = False; problems.append("tip_hash mismatch (entries added/removed)")
    expect = sign(key, canonical({k: pack.get(k) for k in
                    ("pack_version", "contract_id", "tip_hash")}))
    if not hmac.compare_digest(expect, pack.get("pack_signature", "")):
        ok = False; problems.append("pack signature invalid")
    return ok, problems

"""Witnesr — hash-chained, signed verdict ledger.

Each entry: hash = SHA256(prev_hash + canonical JSON of
{seq, ts, kind, contract_id, payload}).

Signing modes:
- Ed25519 (preferred): private key signs, anyone verifies with the PUBLIC
  key only — true cross-owner neutrality. Needs `cryptography`.
  Keys are base64 raw 32-byte. Env: WITNESR_PRIVATE_KEY.
- HMAC-SHA256 (legacy/fallback, stdlib only): symmetric; whoever holds
  the key can forge. Env: WITNESR_KEY.

Tampering with any entry breaks its hash, its signature, and every
subsequent prev_hash link.
"""
import base64, hashlib, hmac, json, math, os, sqlite3, threading, time

GENESIS = "0" * 64
MAX_PAYLOAD_BYTES = 64 * 1024
MAX_KIND_LEN = 64
MAX_CONTRACT_LEN = 128
MAX_FUTURE_TS = 300  # seconds of clock skew tolerated
MAX_IDEM_LEN = 128
MAX_PAYLOAD_DEPTH = 32

def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)

def entry_hash(prev_hash, seq, ts, kind, contract_id, payload) -> str:
    body = canonical({"seq": seq, "ts": ts, "kind": kind,
                      "contract_id": contract_id, "payload": payload})
    return hashlib.sha256((prev_hash + body).encode()).hexdigest()

# --- Ed25519 helpers (optional dependency) ---
def _ed():
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey, Ed25519PublicKey)
        from cryptography.hazmat.primitives import serialization
        return Ed25519PrivateKey, Ed25519PublicKey, serialization
    except ImportError:
        return None

def generate_keypair():
    """Return (private_key_b64, public_key_b64) raw Ed25519 keys."""
    ed = _ed()
    if not ed:
        raise RuntimeError("Ed25519 needs the `cryptography` package")
    Priv, _, ser = ed
    priv = Priv.generate()
    raw_priv = priv.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw,
                                  ser.NoEncryption())
    raw_pub = priv.public_key().public_bytes(ser.Encoding.Raw,
                                             ser.PublicFormat.Raw)
    return (base64.b64encode(raw_priv).decode(),
            base64.b64encode(raw_pub).decode())

def _b64d(s):
    return base64.b64decode(s, validate=True)

class Signer:
    """Ed25519 if private_key given, else HMAC with key."""
    def __init__(self, key=None, private_key=None, public_key=None):
        self.alg = None; self.key = None; self.priv = None; self.pub_b64 = None
        if private_key:
            ed = _ed()
            if not ed:
                raise RuntimeError("Ed25519 needs the `cryptography` package")
            Priv, _, ser = ed
            raw = _b64d(private_key) if isinstance(private_key, str) else private_key
            if len(raw) != 32:
                raise ValueError("Ed25519 private key must be 32 raw bytes (base64)")
            self.priv = Priv.from_private_bytes(raw)
            self.pub_b64 = base64.b64encode(self.priv.public_key().public_bytes(
                ser.Encoding.Raw, ser.PublicFormat.Raw)).decode()
            self.alg = "ed25519"
        elif public_key:
            raw = _b64d(public_key) if isinstance(public_key, str) else public_key
            if len(raw) != 32:
                raise ValueError("Ed25519 public key must be 32 raw bytes (base64)")
            self.pub_b64 = base64.b64encode(raw).decode()
            self.alg = "ed25519"
        elif key is not None:
            self.key = key if isinstance(key, bytes) else str(key).encode()
            if len(self.key) < 8:
                raise ValueError("HMAC key too short (min 8 chars)")
            self.alg = "hmac-sha256"

    def sign(self, msg: str) -> str:
        if self.alg == "ed25519":
            if self.priv is None:
                raise ValueError("public-key-only signer cannot sign")
            return "ed25519:" + base64.b64encode(
                self.priv.sign(msg.encode())).decode()
        return hmac.new(self.key, msg.encode(), hashlib.sha256).hexdigest()

    def verify_sig(self, msg: str, sig) -> bool:
        if not isinstance(sig, str):
            return False
        try:
            if sig.startswith("ed25519:"):
                if self.alg != "ed25519" or not self.pub_b64:
                    return False
                ed = _ed()
                if not ed:
                    return False
                _, Pub, _ = ed
                Pub.from_public_bytes(_b64d(self.pub_b64)).verify(
                    _b64d(sig[8:]), msg.encode())
                return True
            if self.alg != "hmac-sha256":
                return False
            expect = hmac.new(self.key, msg.encode(), hashlib.sha256).hexdigest()
            return hmac.compare_digest(expect, sig)
        except Exception:
            return False

def sign(key: bytes, h: str) -> str:  # legacy helper
    return hmac.new(key, h.encode(), hashlib.sha256).hexdigest()

class Ledger:
    def __init__(self, db_path, key=None, private_key=None, public_key=None):
        self.db_path = str(db_path)
        if private_key is None and key is None and public_key is None:
            private_key = os.environ.get("WITNESR_PRIVATE_KEY") or None
            if not private_key:
                env = os.environ.get("WITNESR_KEY", "")
                if not env:
                    raise ValueError(
                        "WITNESR_PRIVATE_KEY or WITNESR_KEY env var (or key=) required")
                key = env
        self.signer = Signer(key=key, private_key=private_key,
                             public_key=public_key)
        self.key = self.signer.key  # legacy attr, never logged
        self._lock = threading.Lock()
        self.db = sqlite3.connect(self.db_path, check_same_thread=False,
                                  timeout=10)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")  # fsync on commit
        self.db.execute("PRAGMA busy_timeout=10000")
        self.db.execute("""CREATE TABLE IF NOT EXISTS entries(
            seq INTEGER PRIMARY KEY, ts REAL, kind TEXT, contract_id TEXT,
            payload TEXT, prev_hash TEXT, hash TEXT, signature TEXT)""")
        cols = [r[1] for r in self.db.execute("PRAGMA table_info(entries)")]
        if "idem_key" not in cols:
            self.db.execute("ALTER TABLE entries ADD COLUMN idem_key TEXT")
        self.db.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_idem "
                        "ON entries(idem_key) WHERE idem_key IS NOT NULL")
        self.db.commit()
        self._chmod_db()
    def _chmod_db(self):
        # DB + WAL/SHM sidecars: WAL holds the same sealed payloads and
        # was created 0640 while the DB itself was 0600 (full test 1 Jan).
        for suffix in ("", "-wal", "-shm"):
            try:
                os.chmod(self.db_path + suffix, 0o600)
            except OSError:
                pass

    @property
    def public_key(self):
        return self.signer.pub_b64

    def append(self, kind, payload, contract_id=None, ts=None,
               idempotency_key=None):
        if not isinstance(payload, dict):
            raise TypeError("payload must be a JSON object (dict)")
        if not isinstance(kind, str) or not kind or len(kind) > MAX_KIND_LEN:
            raise ValueError("kind must be a short non-empty string")
        if contract_id is not None and (
                not isinstance(contract_id, str)
                or len(contract_id) > MAX_CONTRACT_LEN):
            raise ValueError("contract_id must be a short string")
        def _check_payload(obj, depth=0):
            if depth > MAX_PAYLOAD_DEPTH:
                raise ValueError("payload nested too deeply")
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if not isinstance(k, str):
                        # {1:.., True:..} silently collapsed to one key
                        # and non-string keys coerce on JSON round-trip.
                        raise ValueError("payload keys must be strings")
                    _check_payload(v, depth + 1)
            elif isinstance(obj, (list, tuple)):
                for v in obj:
                    _check_payload(v, depth + 1)
        _check_payload(payload)
        if idempotency_key is not None and (
                not isinstance(idempotency_key, str)
                or not idempotency_key
                or len(idempotency_key) > MAX_IDEM_LEN):
            raise ValueError("idempotency_key must be a short string")
        body = canonical(payload)  # raises on NaN / non-JSON types
        if len(body.encode()) > MAX_PAYLOAD_BYTES:
            raise ValueError(f"payload too large (max {MAX_PAYLOAD_BYTES} bytes)")
        ts = time.time() if ts is None else ts
        if not isinstance(ts, (int, float)) or isinstance(ts, bool) \
                or not math.isfinite(ts) or ts <= 0 \
                or ts > time.time() + MAX_FUTURE_TS:
            raise ValueError("ts must be a sane Unix timestamp")
        with self._lock, self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if idempotency_key is not None:
                row = self.db.execute(
                    "SELECT * FROM entries WHERE idem_key=?",
                    (str(idempotency_key),)).fetchone()
                if row:  # replay of same append: return original, no dup
                    d = dict(row); d["payload"] = json.loads(d["payload"])
                    d.pop("idem_key", None)
                    if (d["kind"] != kind or d["payload"] != payload
                            or d["contract_id"] != contract_id):
                        # Same key, different verdict: silently returning
                        # the original would lose the new seal entirely.
                        raise ValueError(
                            "idempotency_key already used for a different entry")
                    return d
            row = self.db.execute(
                "SELECT seq, hash, ts FROM entries ORDER BY seq DESC LIMIT 1").fetchone()
            if row and ts < row["ts"] - MAX_FUTURE_TS:
                # Backdating appends a self-invalidating chain (verify
                # flags backwards ts): one bad append poisons the ledger.
                raise ValueError("ts goes backwards beyond clock-skew tolerance")
            seq = (row["seq"] + 1) if row else 1
            prev = row["hash"] if row else GENESIS
            h = entry_hash(prev, seq, ts, kind, contract_id, payload)
            sig = self.signer.sign(h)
            self.db.execute(
                "INSERT INTO entries(seq,ts,kind,contract_id,payload,prev_hash,"
                "hash,signature,idem_key) VALUES (?,?,?,?,?,?,?,?,?)",
                (seq, ts, kind, contract_id, body, prev, h, sig,
                 idempotency_key))
        self._chmod_db()
        return {"seq": seq, "ts": ts, "kind": kind, "contract_id": contract_id,
                "payload": payload, "prev_hash": prev, "hash": h, "signature": sig}

    def entries(self, contract_id=None):
        q, args = "SELECT * FROM entries", ()
        if contract_id is not None:
            q += " WHERE contract_id=?"; args = (contract_id,)
        q += " ORDER BY seq"
        out = []
        for r in self.db.execute(q, args):
            d = dict(r); d.pop("idem_key", None)
            try:
                d["payload"] = json.loads(d["payload"])
            except (ValueError, TypeError):
                d["payload"] = {"__unparseable__": True}
            out.append(d)
        return out

    def verify(self, entries=None):
        entries = self.entries() if entries is None else entries
        return verify_entries(entries, signer=self.signer)

    def replay(self, contract_id):
        return [{"seq": e["seq"], "ts": e["ts"], "kind": e["kind"],
                 "payload": e["payload"], "hash": e["hash"]}
                for e in self.entries(contract_id)]

    def export_pack(self, contract_id=None):
        entries = self.entries(contract_id)
        ok, _ = verify_entries(entries, signer=self.signer,
                               partial=contract_id is not None)
        pack = {"pack_version": 2, "issuer": "Markovski Systems — Witnesr",
                "exported_at": time.time(), "contract_id": contract_id,
                "sig_alg": self.signer.alg,
                "public_key": self.signer.pub_b64,
                "entry_count": len(entries),
                "first_seq": entries[0]["seq"] if entries else None,
                "last_seq": entries[-1]["seq"] if entries else None,
                "entries": entries,
                "tip_hash": entries[-1]["hash"] if entries else GENESIS,
                "chain_valid_at_export": ok}
        pack["pack_signature"] = self.signer.sign(canonical(_pack_core(pack)))
        return pack

def _pack_core(pack):
    # issuer/exported_at/chain_valid_at_export were unsigned: anyone
    # could relabel a pack's issuer or claim it was valid at export.
    return {k: pack.get(k) for k in
            ("pack_version", "issuer", "exported_at",
             "chain_valid_at_export", "contract_id", "tip_hash",
             "entry_count", "first_seq", "last_seq", "sig_alg",
             "public_key")}

def _as_signer(key, signer, public_key):
    if signer is not None:
        return signer
    if public_key:
        return Signer(public_key=public_key)
    return Signer(key=key)

_HEX = set("0123456789abcdef")

def verify_entries(entries, key=None, partial=False, signer=None,
                   public_key=None):
    signer = _as_signer(key, signer, public_key)
    problems, prev_hash, prev_seq, prev_ts = [], GENESIS, 0, None
    if not isinstance(entries, list):
        return False, ["entries must be a list"]
    for e in entries:
        try:
            seq, ts = e["seq"], e["ts"]
            if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
                problems.append(f"bad seq {seq!r}"); continue
            if not isinstance(e["payload"], dict):
                problems.append(f"payload not an object at seq {seq}")
            for f in ("hash", "prev_hash"):
                v = e[f]
                if not isinstance(v, str) or len(v) != 64 \
                        or any(c not in _HEX for c in v):
                    problems.append(f"bad {f} format at seq {seq}")
            if prev_ts is not None and isinstance(ts, (int, float)) \
                    and ts < prev_ts - MAX_FUTURE_TS:
                problems.append(f"timestamp goes backwards at seq {seq}")
            if not partial:
                if seq != prev_seq + 1:
                    problems.append(f"seq gap at {seq}")
                if e["prev_hash"] != prev_hash:
                    problems.append(f"chain break at seq {seq}")
            elif prev_seq and seq == prev_seq + 1 \
                    and e["prev_hash"] != prev_hash:
                problems.append(f"chain break at seq {seq}")
            if seq <= prev_seq:
                problems.append(f"seq out of order/duplicate at {seq}")
            h = entry_hash(e["prev_hash"], seq, ts, e["kind"],
                           e["contract_id"], e["payload"])
            if not hmac.compare_digest(h, e["hash"]):
                problems.append(f"hash mismatch at seq {seq} (tampered?)")
            if not signer.verify_sig(e["hash"], e["signature"]):
                problems.append(
                    f"bad signature at seq {seq} (wrong key or forged)")
            prev_hash, prev_seq = e["hash"], seq
            if isinstance(ts, (int, float)):
                prev_ts = ts
        except Exception:
            problems.append("malformed entry (missing/wrong-typed fields)")
    return (not problems), problems

def verify_pack(pack, key=None, public_key=None):
    """Verify with public_key (Ed25519, preferred), pack's embedded public
    key if none given, or legacy HMAC key. NOTE: an embedded public key
    proves internal consistency, not identity — pin the issuer's real
    public key out-of-band for cross-owner trust."""
    if not isinstance(pack, dict):
        return False, ["pack must be an object"]
    entries = pack.get("entries", [])
    if not isinstance(entries, list):
        return False, ["entries must be a list"]
    signer = None
    if public_key:
        signer = Signer(public_key=public_key)
    elif key is not None:
        signer = Signer(key=key)
    elif pack.get("public_key"):
        signer = Signer(public_key=pack["public_key"])
    else:
        return False, ["no key or public_key supplied"]
    if public_key and pack.get("public_key") \
            and not hmac.compare_digest(str(public_key), str(pack["public_key"])):
        return False, ["pack public_key does not match pinned public key"]
    ok, problems = verify_entries(
        entries, signer=signer, partial=pack.get("contract_id") is not None)
    tip = entries[-1].get("hash", "") if entries and isinstance(entries[-1], dict) else (GENESIS if not entries else "")
    if not hmac.compare_digest(str(tip), str(pack.get("tip_hash", ""))):
        ok = False; problems.append("tip_hash mismatch (entries added/removed)")
    if pack.get("entry_count") is not None \
            and pack["entry_count"] != len(entries):
        ok = False; problems.append("entry_count mismatch (truncated/extended)")
    if pack.get("contract_id") is not None and any(
            isinstance(e, dict) and e.get("contract_id") != pack["contract_id"]
            for e in entries):
        ok = False; problems.append("entry from another contract in pack")
    if entries and pack.get("first_seq") is not None \
            and pack["first_seq"] != (entries[0].get("seq") if isinstance(entries[0], dict) else None):
        ok = False; problems.append("first_seq mismatch")
    if pack.get("sig_alg") is not None and signer is not None \
            and pack["sig_alg"] != signer.alg:
        ok = False; problems.append("sig_alg does not match verification key")
    if isinstance(pack.get("entry_count"), bool):
        ok = False; problems.append("entry_count must be an integer")
    if entries and pack.get("last_seq") is not None \
            and pack["last_seq"] != (entries[-1].get("seq") if isinstance(entries[-1], dict) else None):
        ok = False; problems.append("last_seq mismatch")
    if not signer.verify_sig(canonical(_pack_core(pack)),
                             pack.get("pack_signature", "")):
        ok = False; problems.append("pack signature invalid")
    return ok, problems

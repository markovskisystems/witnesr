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
subsequent prev_hash link. Tail truncation / rollback of the DB alone
is NOT detectable without an external anchor (pinned tip hash / count);
see Ledger.verify(expected_tip_hash=...) and verify_pack(...).
"""
import base64, hashlib, hmac, json, math, os, sqlite3, threading, time

GENESIS = "0" * 64
MAX_PAYLOAD_BYTES = 64 * 1024
MAX_KIND_LEN = 64
MAX_CONTRACT_LEN = 128
MAX_FUTURE_TS = 300  # seconds of clock skew tolerated
MAX_IDEM_LEN = 128
MAX_PAYLOAD_DEPTH = 32
MAX_ENTRIES = 100_000  # verify-side cap: unbounded packs are a CPU DoS
ENTRY_FIELDS = {"seq", "ts", "kind", "contract_id", "payload",
                "prev_hash", "hash", "signature"}
PACK_FIELDS = {"pack_version", "issuer", "exported_at", "contract_id",
               "sig_alg", "public_key", "entry_count", "first_seq",
               "last_seq", "entries", "tip_hash",
               "chain_valid_at_export", "pack_signature"}
PACK_FIELDS_V3 = PACK_FIELDS | {"entries_digest"}

def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)

def entry_hash(prev_hash, seq, ts, kind, contract_id, payload) -> str:
    # ts is stored in a REAL column: int ts hashed as "123" but read
    # back as 123.0, so an int-ts append used to poison its own chain.
    # Normalise to float here so append/verify/DB round-trip agree.
    if isinstance(ts, (int, float)) and not isinstance(ts, bool):
        ts = float(ts)
    body = canonical({"seq": seq, "ts": ts, "kind": kind,
                      "contract_id": contract_id, "payload": payload})
    return hashlib.sha256((prev_hash + body).encode()).hexdigest()

# --- text validation: controls / bidi / zero-width / surrogates ---
def _bad_text(s):
    for ch in s:
        o = ord(ch)
        if o < 0x20 or 0x7f <= o <= 0x9f or 0xd800 <= o <= 0xdfff \
                or o in (0x200b, 0x200c, 0x200d, 0x200e, 0x200f,
                         0x202a, 0x202b, 0x202c, 0x202d, 0x202e,
                         0x2060, 0xfeff):
            return True
    return False

def _check_text(name, value, max_len, allow_none=False):
    if value is None and allow_none:
        return
    if not isinstance(value, str) or not value.strip() \
            or len(value) > max_len or _bad_text(value):
        raise ValueError(
            f"{name} must be a short non-empty string without "
            "control/format characters")

def _check_payload(obj, depth=0):
    if depth > MAX_PAYLOAD_DEPTH:
        raise ValueError("payload nested too deeply")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise ValueError("payload keys must be strings")
            _check_payload(v, depth + 1)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _check_payload(v, depth + 1)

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

def _b64d_canonical(s):
    """Strict base64: pad-bit variants of the same bytes are rejected
    (signature/key malleability — two encodings, one credential)."""
    if not isinstance(s, str):
        raise ValueError("expected base64 string")
    raw = _b64d(s)
    if base64.b64encode(raw).decode() != s:
        raise ValueError("non-canonical base64")
    return raw

# Small-order Ed25519 points: with A of small order (e.g. the all-zero
# encoding) the verification equation can be satisfied by a forged
# signature (zero signature + grinding the message) without any key.
# Reject any public key / R component whose order divides the cofactor.
_P = 2 ** 255 - 19
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_L = 2 ** 252 + 27742317777372353535851937790883648493

def _is_small_order(raw: bytes) -> bool:
    if len(raw) != 32:
        return True
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    sign = raw[31] >> 7
    if y >= _P:
        return True
    y2 = y * y % _P
    denom = (_D * y2 + 1) % _P
    if denom == 0:
        return True
    x2 = (y2 - 1) * pow(denom, _P - 2, _P) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if x * x % _P != x2:
        x = x * pow(2, (_P - 1) // 4, _P) % _P
    if x * x % _P != x2:
        return True  # not on the curve at all
    if x == 0 and sign:
        return True  # invalid encoding ("negative zero")
    if (x & 1) != sign:
        x = _P - x
    # [8]P == identity  <=>  order divides cofactor 8
    def add(p1, p2):
        x1, y1 = p1; x2_, y2_ = p2
        t = _D * x1 * x2_ % _P * y1 % _P * y2_ % _P
        return ((x1 * y2_ + x2_ * y1) * pow(1 + t, _P - 2, _P) % _P,
                (y1 * y2_ + x1 * x2_) * pow(1 - t, _P - 2, _P) % _P)
    p2 = add((x, y), (x, y)); p4 = add(p2, p2); p8 = add(p4, p4)
    return p8 == (0, 1)

class Signer:
    """Ed25519 if private_key given, else HMAC with key.
    Exactly one credential: silently ignoring a second one (e.g.
    private_key=A, public_key=B) is key confusion, not convenience."""
    def __init__(self, key=None, private_key=None, public_key=None):
        given = [n for n, v in (("key", key), ("private_key", private_key),
                                ("public_key", public_key)) if v is not None]
        if len(given) > 1:
            raise ValueError(
                f"supply only one of key/private_key/public_key, got {given}")
        self.alg = None; self.key = None; self.priv = None; self.pub_b64 = None
        if private_key:
            ed = _ed()
            if not ed:
                raise RuntimeError("Ed25519 needs the `cryptography` package")
            Priv, _, ser = ed
            raw = _b64d_canonical(private_key) \
                if isinstance(private_key, str) else private_key
            if not isinstance(raw, (bytes, bytearray)) or len(raw) != 32:
                raise ValueError("Ed25519 private key must be 32 raw bytes (base64)")
            self.priv = Priv.from_private_bytes(bytes(raw))
            self.pub_b64 = base64.b64encode(self.priv.public_key().public_bytes(
                ser.Encoding.Raw, ser.PublicFormat.Raw)).decode()
            self.alg = "ed25519"
        elif public_key:
            raw = _b64d_canonical(public_key) \
                if isinstance(public_key, str) else public_key
            if not isinstance(raw, (bytes, bytearray)) or len(raw) != 32:
                raise ValueError("Ed25519 public key must be 32 raw bytes (base64)")
            if _is_small_order(bytes(raw)):
                raise ValueError("Ed25519 public key is a small-order point")
            self.pub_b64 = base64.b64encode(bytes(raw)).decode()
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
        if self.alg != "hmac-sha256":
            raise ValueError("no signing key configured")
        return hmac.new(self.key, msg.encode(), hashlib.sha256).hexdigest()

    def verify_sig(self, msg: str, sig) -> bool:
        if not isinstance(sig, str) or len(sig) > 128:
            return False
        try:
            if sig.startswith("ed25519:"):
                if self.alg != "ed25519" or not self.pub_b64:
                    return False
                raw_sig = _b64d_canonical(sig[8:])
                if len(raw_sig) != 64 or _is_small_order(raw_sig[:32]):
                    return False
                s_val = int.from_bytes(raw_sig[32:], "little")
                if s_val == 0 or s_val >= _L:
                    return False
                ed = _ed()
                if not ed:
                    return False
                _, Pub, _ = ed
                Pub.from_public_bytes(_b64d(self.pub_b64)).verify(
                    raw_sig, msg.encode())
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
        # One shared sqlite connection: every access (reads too) must
        # hold this lock or concurrent readers hit InterfaceError /
        # IndexError from interleaved cursors on the same connection.
        self._lock = threading.RLock()
        self.db = sqlite3.connect(self.db_path, check_same_thread=False,
                                  timeout=10)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA busy_timeout=10000")
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")  # fsync on commit
        # Schema setup races when several processes open a fresh DB at
        # once (duplicate-column / database-locked): serialise the DDL
        # under BEGIN IMMEDIATE and retry transient lock errors.
        for attempt in range(50):
            try:
                self.db.execute("BEGIN IMMEDIATE")
                self.db.execute("""CREATE TABLE IF NOT EXISTS entries(
                    seq INTEGER PRIMARY KEY, ts REAL, kind TEXT,
                    contract_id TEXT, payload TEXT, prev_hash TEXT,
                    hash TEXT, signature TEXT, idem_key TEXT)""")
                cols = [r[1] for r in
                        self.db.execute("PRAGMA table_info(entries)")]
                if "idem_key" not in cols:
                    self.db.execute(
                        "ALTER TABLE entries ADD COLUMN idem_key TEXT")
                self.db.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_idem "
                    "ON entries(idem_key) WHERE idem_key IS NOT NULL")
                self.db.commit()
                break
            except sqlite3.OperationalError as e:
                try:
                    self.db.rollback()
                except sqlite3.Error:
                    pass
                msg = str(e).lower()
                if attempt == 49 or not any(
                        s in msg for s in ("locked", "duplicate column",
                                           "already exists")):
                    raise
                time.sleep(0.05)
        self._chmod_db()
    def _chmod_db(self):
        for suffix in ("", "-wal", "-shm"):
            try:
                os.chmod(self.db_path + suffix, 0o600)
            except OSError:
                pass

    def close(self):
        with self._lock:
            self.db.close()

    @property
    def public_key(self):
        return self.signer.pub_b64

    def append(self, kind, payload, contract_id=None, ts=None,
               idempotency_key=None):
        if not isinstance(payload, dict):
            raise TypeError("payload must be a JSON object (dict)")
        _check_text("kind", kind, MAX_KIND_LEN)
        _check_text("contract_id", contract_id, MAX_CONTRACT_LEN,
                    allow_none=True)
        _check_payload(payload)
        if idempotency_key is not None:
            _check_text("idempotency_key", idempotency_key, MAX_IDEM_LEN)
        try:
            body = canonical(payload)  # raises on NaN / non-JSON types
            body_bytes = body.encode()  # lone surrogates raise here
        except (ValueError, TypeError, UnicodeEncodeError) as e:
            raise ValueError(f"payload is not valid JSON data: {e}") from e
        if len(body_bytes) > MAX_PAYLOAD_BYTES:
            raise ValueError(f"payload too large (max {MAX_PAYLOAD_BYTES} bytes)")
        # Normalise through JSON: tuples become lists etc., so the
        # hashed/stored/returned/idempotency-compared forms all agree
        # (a tuple payload used to fail its own idempotent replay).
        payload = json.loads(body)
        ts = time.time() if ts is None else ts
        if not isinstance(ts, (int, float)) or isinstance(ts, bool) \
                or not math.isfinite(ts) or ts <= 0 \
                or ts > time.time() + MAX_FUTURE_TS:
            raise ValueError("ts must be a sane Unix timestamp")
        ts = float(ts)
        with self._lock, self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if idempotency_key is not None:
                row = self.db.execute(
                    "SELECT * FROM entries WHERE idem_key=?",
                    (idempotency_key,)).fetchone()
                if row:  # replay of same append: return original, no dup
                    d = dict(row); d["payload"] = json.loads(d["payload"])
                    d.pop("idem_key", None)
                    if (d["kind"] != kind or d["payload"] != payload
                            or d["contract_id"] != contract_id):
                        raise ValueError(
                            "idempotency_key already used for a different entry")
                    # Never hand back a tampered original as if sealed.
                    h = entry_hash(d["prev_hash"], d["seq"], d["ts"],
                                   d["kind"], d["contract_id"], d["payload"])
                    if not hmac.compare_digest(h, str(d["hash"])) or \
                            not self.signer.verify_sig(d["hash"],
                                                       d["signature"]):
                        raise ValueError(
                            "existing entry for idempotency_key fails "
                            "verification (ledger tampered?)")
                    return d
            row = self.db.execute(
                "SELECT seq, hash, ts FROM entries ORDER BY seq DESC LIMIT 1").fetchone()
            if row and ts < row["ts"] - MAX_FUTURE_TS:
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
        with self._lock:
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

    def verify(self, entries=None, expected_tip_hash=None,
               expected_count=None):
        """Verify the chain. Tail truncation/rollback is undetectable
        from the DB alone — pin expected_tip_hash/expected_count from
        an earlier export or anchor to catch it."""
        entries = self.entries() if entries is None else entries
        ok, problems = verify_entries(entries, signer=self.signer,
                                      max_entries=None)  # own DB
        if expected_tip_hash is not None:
            tip = entries[-1].get("hash") if entries and \
                isinstance(entries[-1], dict) else GENESIS
            if not hmac.compare_digest(str(tip), str(expected_tip_hash)):
                ok = False
                problems.append("tip_hash does not match pinned tip "
                                "(truncated/rolled back/forked?)")
        if expected_count is not None and len(entries) != expected_count:
            ok = False
            problems.append("entry count does not match pinned count")
        return ok, problems

    def replay(self, contract_id, verify=True):
        """Timeline for a contract. Verifies the full chain first by
        default: replaying a tampered DB must not present a forged
        timeline as fact."""
        with self._lock:
            if verify:
                ok, problems = self.verify()
                if not ok:
                    raise ValueError("chain invalid, refusing to replay: "
                                     + "; ".join(problems))
            return [{"seq": e["seq"], "ts": e["ts"], "kind": e["kind"],
                     "payload": e["payload"], "hash": e["hash"]}
                    for e in self.entries(contract_id)]

    def export_pack(self, contract_id=None):
        with self._lock:  # consistent snapshot vs concurrent appends
            all_entries = self.entries()
            entries = [e for e in all_entries
                       if contract_id is None
                       or e["contract_id"] == contract_id]
            # Flag reflects the FULL chain, not just the exported slice:
            # a slice can look clean while the ledger around it is cut.
            ok, _ = verify_entries(all_entries, signer=self.signer,
                               max_entries=None)
            pack = {"pack_version": 3,
                    "issuer": "Markovski Systems — Witnesr",
                    "exported_at": time.time(), "contract_id": contract_id,
                    "sig_alg": self.signer.alg,
                    "public_key": self.signer.pub_b64,
                    "entry_count": len(entries),
                    "first_seq": entries[0]["seq"] if entries else None,
                    "last_seq": entries[-1]["seq"] if entries else None,
                    "entries": entries,
                    "tip_hash": entries[-1]["hash"] if entries else GENESIS,
                    "entries_digest": _entries_digest(entries),
                    "chain_valid_at_export": ok}
            pack["pack_signature"] = self.signer.sign(
                "witnesr-pack-v3:" + canonical(_pack_core(pack)))
            return pack

def _entries_digest(entries):
    # Pack core previously bound only tip/count/first/last, so a middle
    # entry of a partial (per-contract) pack could be spliced in from
    # another ledger sharing the key. Bind every entry hash, in order.
    return hashlib.sha256(canonical(
        [e.get("hash") if isinstance(e, dict) else None
         for e in entries]).encode()).hexdigest()

def _pack_core(pack):
    keys = ["pack_version", "issuer", "exported_at",
            "chain_valid_at_export", "contract_id", "tip_hash",
            "entry_count", "first_seq", "last_seq", "sig_alg",
            "public_key"]
    if pack.get("pack_version") == 3:
        keys.append("entries_digest")
    return {k: pack.get(k) for k in keys}

def _as_signer(key, signer, public_key):
    given = [v for v in (key, signer, public_key) if v is not None]
    if len(given) > 1:
        raise ValueError("supply only one of key/signer/public_key")
    if signer is not None:
        return signer
    if public_key:
        return Signer(public_key=public_key)
    return Signer(key=key)

_HEX = set("0123456789abcdef")

def verify_entries(entries, key=None, partial=False, signer=None,
                   public_key=None, max_entries=MAX_ENTRIES):
    try:
        signer = _as_signer(key, signer, public_key)
    except Exception as e:
        return False, [f"bad verification key: {e}"]
    if signer.alg is None:
        return False, ["no key or public_key supplied"]
    problems, prev_hash, prev_seq, prev_ts = [], GENESIS, 0, None
    if not isinstance(entries, list):
        return False, ["entries must be a list"]
    if max_entries is not None and len(entries) > max_entries:
        return False, [f"too many entries (max {max_entries})"]
    now = time.time()
    for e in entries:
        try:
            if not isinstance(e, dict) or set(e) != ENTRY_FIELDS:
                problems.append("entry has missing/extra fields")
                continue
            seq, ts = e["seq"], e["ts"]
            if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
                problems.append(f"bad seq {seq!r}"); continue
            if not isinstance(ts, (int, float)) or isinstance(ts, bool) \
                    or not math.isfinite(ts) or ts <= 0 \
                    or ts > now + MAX_FUTURE_TS:
                problems.append(f"bad/future ts at seq {seq}")
            _check_text("kind", e["kind"], MAX_KIND_LEN)
            _check_text("contract_id", e["contract_id"],
                        MAX_CONTRACT_LEN, allow_none=True)
            if not isinstance(e["payload"], dict):
                problems.append(f"payload not an object at seq {seq}")
            else:
                _check_payload(e["payload"])
                if len(canonical(e["payload"]).encode()) \
                        > MAX_PAYLOAD_BYTES:
                    problems.append(f"payload too large at seq {seq}")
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
            if not isinstance(e["hash"], str) or \
                    not hmac.compare_digest(h, e["hash"]):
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

def verify_pack(pack, key=None, public_key=None, expected_tip_hash=None,
                min_last_seq=None):
    """Verify with public_key (Ed25519, preferred), pack's embedded public
    key if none given, or legacy HMAC key. NOTE: an embedded public key
    proves internal consistency, not identity — pin the issuer's real
    public key out-of-band for cross-owner trust. A stale/rolled-back
    pack still verifies on its own; pin expected_tip_hash or
    min_last_seq from a fresher anchor to reject replays of old packs.
    Never raises on malformed input: returns (False, problems)."""
    if not isinstance(pack, dict):
        return False, ["pack must be an object"]
    version = pack.get("pack_version")
    if not isinstance(version, int) or isinstance(version, bool) \
            or version not in (2, 3):
        return False, [f"unsupported pack_version {version!r}"]
    expected_fields = PACK_FIELDS_V3 if version == 3 else PACK_FIELDS
    if set(pack) != expected_fields:
        return False, ["pack has missing/extra fields"]
    entries = pack["entries"]
    if not isinstance(entries, list):
        return False, ["entries must be a list"]
    if len(entries) > MAX_ENTRIES:
        return False, [f"too many entries (max {MAX_ENTRIES})"]
    if key is not None and public_key:
        return False, ["supply only one of key/public_key"]
    # Cheap structural checks before any signature work (CPU DoS).
    problems = []
    if not isinstance(pack["entry_count"], int) \
            or isinstance(pack["entry_count"], bool) \
            or pack["entry_count"] != len(entries):
        problems.append("entry_count mismatch (truncated/extended)")
    if not isinstance(pack["exported_at"], (int, float)) \
            or isinstance(pack["exported_at"], bool) \
            or not math.isfinite(pack["exported_at"]) \
            or pack["exported_at"] <= 0 \
            or pack["exported_at"] > time.time() + MAX_FUTURE_TS:
        problems.append("bad/future exported_at")
    if not isinstance(pack["issuer"], str) or not pack["issuer"]:
        problems.append("bad issuer")
    if pack["contract_id"] is not None:
        try:
            _check_text("contract_id", pack["contract_id"],
                        MAX_CONTRACT_LEN)
        except ValueError:
            problems.append("bad contract_id")
    if pack["chain_valid_at_export"] is not True:
        problems.append("chain was not valid at export")
    if version == 2 and pack["contract_id"] is not None:
        # v2 core did not bind the entry list: partial packs could be
        # spliced. Full v2 packs are chain-bound and still accepted.
        problems.append("legacy v2 partial pack cannot be verified "
                        "against splicing; re-export as v3")
    if problems:
        return False, problems
    try:
        if public_key:
            signer = Signer(public_key=public_key)
        elif key is not None:
            signer = Signer(key=key)
        elif pack.get("public_key"):
            signer = Signer(public_key=pack["public_key"])
        else:
            return False, ["no key or public_key supplied"]
    except Exception as e:
        return False, [f"bad verification key: {e}"]
    if signer.alg is None:
        return False, ["no key or public_key supplied"]
    if public_key and pack.get("public_key") \
            and not hmac.compare_digest(signer.pub_b64,
                                        str(pack["public_key"])):
        return False, ["pack public_key does not match pinned public key"]
    ok, problems = verify_entries(
        entries, signer=signer, partial=pack.get("contract_id") is not None)
    tip = entries[-1].get("hash", "") if entries and isinstance(entries[-1], dict) else (GENESIS if not entries else "")
    if not hmac.compare_digest(str(tip), str(pack.get("tip_hash", ""))):
        ok = False; problems.append("tip_hash mismatch (entries added/removed)")
    if expected_tip_hash is not None and not hmac.compare_digest(
            str(pack.get("tip_hash", "")), str(expected_tip_hash)):
        ok = False; problems.append(
            "tip_hash does not match pinned tip (stale/rolled-back pack?)")
    if min_last_seq is not None and (
            not isinstance(pack.get("last_seq"), int)
            or pack["last_seq"] < min_last_seq):
        ok = False; problems.append("pack is older than pinned min_last_seq")
    if version == 3 and not hmac.compare_digest(
            _entries_digest(entries), str(pack.get("entries_digest", ""))):
        ok = False; problems.append("entries_digest mismatch (spliced entries)")
    if pack.get("contract_id") is not None and any(
            isinstance(e, dict) and e.get("contract_id") != pack["contract_id"]
            for e in entries):
        ok = False; problems.append("entry from another contract in pack")
    if entries and pack.get("first_seq") != (
            entries[0].get("seq") if isinstance(entries[0], dict) else None):
        ok = False; problems.append("first_seq mismatch")
    if not entries and (pack.get("first_seq") is not None
                        or pack.get("last_seq") is not None):
        ok = False; problems.append("empty pack with first/last seq set")
    if pack.get("sig_alg") != signer.alg:
        ok = False; problems.append("sig_alg does not match verification key")
    if entries and pack.get("last_seq") != (
            entries[-1].get("seq") if isinstance(entries[-1], dict) else None):
        ok = False; problems.append("last_seq mismatch")
    try:
        core_msg = canonical(_pack_core(pack))
    except Exception:
        return False, problems + ["malformed pack metadata"]
    if version == 3:
        core_msg = "witnesr-pack-v3:" + core_msg
    if not signer.verify_sig(core_msg, pack.get("pack_signature", "")):
        ok = False; problems.append("pack signature invalid")
    return ok, problems

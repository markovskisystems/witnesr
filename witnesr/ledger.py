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

Key rotation (Ed25519 only): Ledger.rotate_key(new_private_key) seals
a dual-signed "key_rotation" entry into the chain itself — signed by
BOTH the old and the new key — so entries before it verify under the
old key and entries from it onward under the new key, with no schema
change and old ledgers untouched. A verifier pins the ROOT (original)
public key and validates the whole rotation chain (key history);
evidence packs exported after a rotation (pack v4) and tip anchors
carry that history. Unrotated ledgers still export pack v3.

Tip anchoring: Ledger.export_anchor() mints a signed statement of
{entry_count, last_seq, tip_hash, time, key history}. Stored
EXTERNALLY (somewhere the ledger writer cannot rewrite) and checked
via Ledger.verify(anchor=...) / verify_pack(..., anchor=...), it
detects rollback/truncation/forking below the anchored tip. Anchors
are monotonic: keep the LATEST anchor and pass it as previous_anchor
so a replayed stale anchor is rejected.
"""
import base64, hashlib, hmac, json, math, os, sqlite3, stat, threading
from contextlib import contextmanager
import time, unicodedata
from urllib.parse import quote as _urlquote

GENESIS = "0" * 64
_NO_COLLECT = object()

class _Counted:
    """Count + tip of a verified snapshot without holding entries."""
    def __init__(self, count, tip_hash):
        self.count = count
        self.tip_hash = tip_hash
MAX_PAYLOAD_BYTES = 64 * 1024
MAX_KIND_LEN = 64
MAX_CONTRACT_LEN = 128
MAX_FUTURE_TS = 300  # seconds of clock skew tolerated
MAX_IDEM_LEN = 128
MAX_PAYLOAD_DEPTH = 32
MAX_ENTRIES = 100_000  # verify-side cap: unbounded packs are a CPU DoS
MAX_SEQ = 2 ** 63 - 1  # seq is a SQLite INTEGER PRIMARY KEY (int64)

def _valid_seq(v):
    """A seq a real ledger can hold: int (never bool) in int64 range.
    Anything larger cannot have come from SQLite — binding it back
    into a query or inserting seq+1 raises raw OverflowError, and a
    partial entry claiming it is not a slice of any real chain."""
    return isinstance(v, int) and not isinstance(v, bool) \
        and 1 <= v <= MAX_SEQ

def _finite_number(v):
    # math.isfinite() on a huge int raises OverflowError (int too
    # large to convert to float) instead of returning False, so
    # never call it on an unbounded int from untrusted input.
    return isinstance(v, (int, float)) and not isinstance(v, bool) \
        and (isinstance(v, int) or math.isfinite(v))

def _valid_ts(v, now=None):
    """Sane Unix timestamp: positive, not beyond clock-skew future.
    The range comparison alone rejects NaN/inf/huge ints (int/float
    comparison is exact) without isfinite()'s OverflowError."""
    return _finite_number(v) and 0 < v <= \
        (time.time() if now is None else now) + MAX_FUTURE_TS
ENTRY_FIELDS = {"seq", "ts", "kind", "contract_id", "payload",
                "prev_hash", "hash", "signature"}
PACK_FIELDS = {"pack_version", "issuer", "exported_at", "contract_id",
               "sig_alg", "public_key", "entry_count", "first_seq",
               "last_seq", "entries", "tip_hash",
               "chain_valid_at_export", "pack_signature"}
PACK_FIELDS_V3 = PACK_FIELDS | {"entries_digest"}
# Pack v4 = v3 + the full key history, exported only once a ledger
# has rotated; unrotated ledgers keep exporting v3 so existing
# verifiers/consumers are unaffected until rotation is actually used.
PACK_FIELDS_V4 = PACK_FIELDS_V3 | {"key_history"}
ROTATION_KIND = "key_rotation"  # reserved: only rotate_key() may seal it
MAX_ROTATIONS = 128  # history cap: unbounded histories are a CPU DoS
ROTATION_FIELDS = {"type", "version", "rotation_index",
                   "old_public_key", "new_public_key",
                   "effective_from_seq", "rotated_at",
                   "prev_rotation_hash", "rotation_hash",
                   "old_signature", "new_signature"}
HISTORY_FIELDS = {"version", "root_public_key", "current_public_key",
                  "rotations"}
ANCHOR_FIELDS = {"anchor_version", "issuer", "anchored_at",
                 "entry_count", "last_seq", "tip_hash", "sig_alg",
                 "public_key", "key_history", "key_history_digest",
                 "anchor_signature"}

def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)

def entry_hash(prev_hash, seq, ts, kind, contract_id, payload) -> str:
    # Pure hash of the given fields: seq/ts range validation is the
    # append/verify paths' job (_valid_seq/_valid_ts), so a verifier
    # can still hash a forged out-of-range entry to check it.
    # ts is stored in a REAL column: int ts hashed as "123" but read
    # back as 123.0, so an int-ts append used to poison its own chain.
    # Normalise to float here so append/verify/DB round-trip agree.
    if isinstance(ts, (int, float)) and not isinstance(ts, bool):
        try:
            ts = float(ts)
        except OverflowError:
            raise ValueError("ts out of range") from None
    body = canonical({"seq": seq, "ts": ts, "kind": kind,
                      "contract_id": contract_id, "payload": payload})
    return hashlib.sha256((prev_hash + body).encode()).hexdigest()

# --- text validation: controls / bidi / zero-width / surrogates ---
_FORMAT_CHARS = frozenset(
    (0x00ad, 0x061c, 0x180e, 0x200b, 0x200c, 0x200d, 0x200e, 0x200f,
     0x2028, 0x2029, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2060,
     0xfeff) + tuple(range(0x2066, 0x2070)) + tuple(range(0xfff0, 0xfff9)))

def _bad_text(s):
    for ch in s:
        o = ord(ch)
        if o < 0x20 or 0x7f <= o <= 0x9f or 0xd800 <= o <= 0xdfff \
                or o in _FORMAT_CHARS:
            return True
    return False

def _bad_payload_text(s):
    # Payload string values may contain ordinary whitespace (\t\n\r)
    # but never terminal escapes, bidi/format spoofing, or surrogates.
    for ch in s:
        o = ord(ch)
        if (o < 0x20 and ch not in "\t\n\r") or 0x7f <= o <= 0x9f \
                or 0xd800 <= o <= 0xdfff or o in _FORMAT_CHARS:
            return True
    return False

def _check_text(name, value, max_len, allow_none=False):
    if value is None and allow_none:
        return
    # Leading/trailing whitespace makes " job" a different contract
    # from "job" to the filter but the same to a human reader.
    if not isinstance(value, str) or not value.strip() \
            or value != value.strip() \
            or len(value) > max_len or _bad_text(value):
        raise ValueError(
            f"{name} must be a short non-empty string without "
            "control/format characters or surrounding whitespace")

def _norm_text(name, value, max_len, allow_none=False):
    """Validate + NFC-normalise an identifier. Without this, the NFC
    and NFD spellings of one contract_id are different contracts to
    replay/export filtering but identical to a human."""
    _check_text(name, value, max_len, allow_none=allow_none)
    if value is None:
        return None
    value = unicodedata.normalize("NFC", value)
    _check_text(name, value, max_len)
    return value

def _check_payload(obj, depth=0):
    if depth > MAX_PAYLOAD_DEPTH:
        raise ValueError("payload nested too deeply")
    if isinstance(obj, dict):
        seen_nfc = set()
        for k, v in obj.items():
            if not isinstance(k, str):
                raise ValueError("payload keys must be strings")
            if k in ("__proto__", "constructor", "prototype") \
                    or _bad_text(k):
                # Prototype pollution in JS pack consumers that merge
                # payloads (constructor.prototype is the same attack
                # as __proto__ through a merge).
                raise ValueError("payload key not allowed")
            # NFC/NFD spellings of one key are two keys to JSON but
            # one key to a human/JS-normalising reader: a sealed
            # {"é":1, "e\u0301":2} reads as either value.
            nfc = unicodedata.normalize("NFC", k)
            if nfc in seen_nfc:
                raise ValueError(
                    "payload keys collide after NFC normalisation")
            seen_nfc.add(nfc)
            _check_payload(v, depth + 1)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _check_payload(v, depth + 1)
    elif isinstance(obj, str):
        if _bad_payload_text(obj):
            raise ValueError(
                "payload string contains control/format characters")

def _strict_json_loads(text):
    """Parse stored JSON rejecting duplicate keys / NaN / Infinity:
    a DB payload '{"r":"FALSE","r":"VERIFIED"}' must not verify
    under last-key-wins while a first-key-wins reader sees FALSE."""
    def no_dupes(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError("duplicate JSON key")
            obj[k] = v
        return obj
    def no_const(c):
        raise ValueError("non-JSON constant")
    return json.loads(text, object_pairs_hook=no_dupes,
                      parse_constant=no_const)

# --- Ed25519 helpers (optional dependency) ---
_ED_CACHE = []
def _ed():
    if not _ED_CACHE:
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PrivateKey, Ed25519PublicKey)
            from cryptography.hazmat.primitives import serialization
            _ED_CACHE.append((Ed25519PrivateKey, Ed25519PublicKey,
                              serialization))
        except ImportError:
            _ED_CACHE.append(None)
    return _ED_CACHE[0]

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

# The 8 points whose order divides the cofactor have exactly these
# y-coordinates (identity 1, order-2 -1, order-4 0, order-8 pair).
# Checking y against this set plus one Legendre symbol (on-curve?)
# replaces ~8 modular exponentiations of affine point arithmetic
# (~1.6 ms/signature — a 100k-entry pack took minutes to reject)
# with one. Equivalence with the [8]P == identity definition is
# regression-tested against the slow computation.
_SMALL_ORDER_Y = frozenset((
    0, 1, _P - 1,
    2707385501144840649318225287225658788936804267575313519463743609750303402022,
    55188659117513257062467267217118295137698188065244968500265048394206261417927))

def _is_small_order(raw: bytes) -> bool:
    """True if raw is a small-order point OR not a valid point
    encoding at all (non-canonical y, off-curve, negative zero)."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != 32:
        return True
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    if y >= _P or y in _SMALL_ORDER_Y:
        return True
    y2 = y * y % _P
    denom = (_D * y2 + 1) % _P
    if denom == 0:
        return True
    x2 = (y2 - 1) * pow(denom, _P - 2, _P) % _P
    # On-curve iff x2 is a quadratic residue (x2 == 0 only at y = +-1,
    # already excluded above).
    return pow(x2, (_P - 1) // 2, _P) != 1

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
        self._pub_obj = None
        if private_key is not None:
            if not private_key:
                raise ValueError("empty private_key")  # never silently keyless
            ed = _ed()
            if not ed:
                raise RuntimeError("Ed25519 needs the `cryptography` package")
            Priv, _, ser = ed
            raw = _b64d_canonical(private_key) \
                if isinstance(private_key, str) else private_key
            if not isinstance(raw, (bytes, bytearray)) or len(raw) != 32:
                raise ValueError("Ed25519 private key must be 32 raw bytes (base64)")
            if not any(raw):
                raise ValueError("Ed25519 private key is all zeros (known key)")
            self.priv = Priv.from_private_bytes(bytes(raw))
            self.pub_b64 = base64.b64encode(self.priv.public_key().public_bytes(
                ser.Encoding.Raw, ser.PublicFormat.Raw)).decode()
            self.alg = "ed25519"
        elif public_key is not None:
            if not public_key:
                raise ValueError("empty public_key")
            raw = _b64d_canonical(public_key) \
                if isinstance(public_key, str) else public_key
            if not isinstance(raw, (bytes, bytearray)) or len(raw) != 32:
                raise ValueError("Ed25519 public key must be 32 raw bytes (base64)")
            if _is_small_order(bytes(raw)):
                raise ValueError("Ed25519 public key is a small-order point")
            self.pub_b64 = base64.b64encode(bytes(raw)).decode()
            self.alg = "ed25519"
        elif key is not None:
            # No str() coercion: key=12345678 must not become a key.
            if isinstance(key, str):
                self.key = key.encode()
            elif isinstance(key, (bytes, bytearray)):
                self.key = bytes(key)
            else:
                raise ValueError("HMAC key must be str or bytes")
            if len(self.key) < 8 or not any(self.key):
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
                if self._pub_obj is None:
                    ed = _ed()
                    if not ed:
                        return False
                    _, Pub, _ = ed
                    self._pub_obj = Pub.from_public_bytes(
                        _b64d(self.pub_b64))
                self._pub_obj.verify(raw_sig, msg.encode())
                return True
            if self.alg != "hmac-sha256":
                return False
            expect = hmac.new(self.key, msg.encode(), hashlib.sha256).hexdigest()
            return hmac.compare_digest(expect, sig)
        except Exception:
            return False

# --- key rotation: dual-signed records + validated key history ---
def _rotation_core(rec):
    return {k: rec.get(k) for k in
            ("type", "version", "rotation_index", "old_public_key",
             "new_public_key", "effective_from_seq", "rotated_at",
             "prev_rotation_hash")}

def _rotation_msg(rec):
    return "witnesr-key-rotation-v1:" + canonical(_rotation_core(rec))

def _rotation_hash(rec):
    return hashlib.sha256(_rotation_msg(rec).encode()).hexdigest()

def _make_rotation_record(index, old_signer, new_signer,
                          effective_from_seq, ts, prev_rotation_hash):
    rec = {"type": "witnesr-key-rotation", "version": 1,
           "rotation_index": index,
           "old_public_key": old_signer.pub_b64,
           "new_public_key": new_signer.pub_b64,
           "effective_from_seq": effective_from_seq,
           "rotated_at": float(ts),
           "prev_rotation_hash": prev_rotation_hash}
    msg = _rotation_msg(rec)
    rec["rotation_hash"] = hashlib.sha256(msg.encode()).hexdigest()
    # BOTH keys sign: the old key authorises its successor, the new
    # key proves possession — neither half alone can move trust.
    rec["old_signature"] = old_signer.sign(msg)
    rec["new_signature"] = new_signer.sign(msg)
    return rec

def _valid_pubkey(v):
    """Canonical base64, on-curve, non-small-order Ed25519 public key."""
    if not isinstance(v, str):
        return False
    try:
        return Signer(public_key=v).pub_b64 == v
    except Exception:
        return False

def _validate_key_history(history, pinned_public_key=None):
    """Validate a key history end to end. Returns (problems, info);
    info is None when problems is non-empty. info carries the root /
    current keys, every key in order, and the signing schedule
    [(effective_from_seq, Signer)] — entries before the first
    rotation belong to the root key (effective from seq 1)."""
    problems = []
    if not isinstance(history, dict) or set(history) != HISTORY_FIELDS:
        return ["key history has missing/extra fields"], None
    if history["version"] != 1 or isinstance(history["version"], bool):
        problems.append("unsupported key history version")
    root, current = history["root_public_key"], history["current_public_key"]
    if not _valid_pubkey(root):
        problems.append("key history root_public_key is not a valid "
                        "Ed25519 public key")
    if not _valid_pubkey(current):
        problems.append("key history current_public_key is not a valid "
                        "Ed25519 public key")
    rotations = history["rotations"]
    if not isinstance(rotations, list):
        return problems + ["key history rotations must be a list"], None
    if len(rotations) > MAX_ROTATIONS:
        return problems + [f"too many rotations (max {MAX_ROTATIONS})"], None
    keys = [root]
    schedule = [(1, Signer(public_key=root))] if _valid_pubkey(root) else []
    prev_hash, prev_seq, prev_ts = GENESIS, 0, None
    now = time.time()
    for i, rec in enumerate(rotations, start=1):
        where = f"rotation {i}"
        if not isinstance(rec, dict) or set(rec) != ROTATION_FIELDS:
            problems.append(f"{where}: record has missing/extra fields")
            continue
        if rec["type"] != "witnesr-key-rotation" or rec["version"] != 1 \
                or isinstance(rec["version"], bool):
            problems.append(f"{where}: bad type/version")
        if rec["rotation_index"] != i \
                or isinstance(rec["rotation_index"], bool):
            problems.append(f"{where}: rotation_index out of order "
                            "(skipped/reordered rotation?)")
        if rec["old_public_key"] != keys[-1]:
            problems.append(f"{where}: old_public_key does not continue "
                            "the key history (skipped/forged rotation?)")
        if not _valid_pubkey(rec["new_public_key"]):
            problems.append(f"{where}: new_public_key is not a valid "
                            "Ed25519 public key")
        elif rec["new_public_key"] in keys:
            # Rotating back to a retired (possibly compromised) key
            # re-arms it; a genuine successor is always fresh.
            problems.append(f"{where}: new_public_key reuses an earlier key")
        seq = rec["effective_from_seq"]
        if not _valid_seq(seq):
            problems.append(f"{where}: bad effective_from_seq")
        elif seq <= prev_seq:
            problems.append(f"{where}: effective_from_seq not increasing "
                            "(out-of-order rotation?)")
        else:
            prev_seq = seq
        ts = rec["rotated_at"]
        if not _valid_ts(ts, now):
            problems.append(f"{where}: bad/future rotated_at")
        elif prev_ts is not None and ts < prev_ts - MAX_FUTURE_TS:
            problems.append(f"{where}: rotated_at goes backwards")
        else:
            prev_ts = ts if prev_ts is None else max(prev_ts, ts)
        if rec["prev_rotation_hash"] != prev_hash:
            problems.append(f"{where}: prev_rotation_hash does not link "
                            "to the previous rotation")
        try:
            expect_hash = _rotation_hash(rec)
        except Exception:
            expect_hash = None
        if not isinstance(rec["rotation_hash"], str) or expect_hash is None \
                or not hmac.compare_digest(expect_hash, rec["rotation_hash"]):
            problems.append(f"{where}: rotation_hash mismatch (tampered?)")
        # Dual signatures: unsigned, half-signed, or attacker-signed
        # rotations all fail here.
        try:
            msg = _rotation_msg(rec)
        except Exception:
            msg = None
        if msg is None or not _valid_pubkey(rec["old_public_key"]) \
                or not Signer(public_key=rec["old_public_key"]).verify_sig(
                    msg, rec["old_signature"]):
            problems.append(f"{where}: old-key signature invalid "
                            "(unsigned/forged rotation?)")
        if msg is None or not _valid_pubkey(rec["new_public_key"]) \
                or not Signer(public_key=rec["new_public_key"]).verify_sig(
                    msg, rec["new_signature"]):
            problems.append(f"{where}: new-key signature invalid "
                            "(unsigned/forged rotation?)")
        keys.append(rec["new_public_key"])
        prev_hash = rec["rotation_hash"] \
            if isinstance(rec["rotation_hash"], str) else prev_hash
        if _valid_seq(seq) and _valid_pubkey(rec["new_public_key"]):
            schedule.append((seq, Signer(public_key=rec["new_public_key"])))
    if keys[-1] != current:
        problems.append("key history current_public_key is not the last "
                        "rotation's new key")
    if pinned_public_key is not None:
        if not _valid_pubkey(pinned_public_key):
            problems.append("pinned public key is not a valid Ed25519 "
                            "public key")
        elif pinned_public_key not in keys:
            problems.append("pinned public key is not in the key history "
                            "(pin the root/original key)")
    if problems:
        return problems, None
    return [], {"root": root, "current": current, "keys": keys,
                "rotations": rotations, "schedule": schedule}

def _history_digest(history):
    return hashlib.sha256(canonical(history).encode()).hexdigest()

def _histories_compatible(a, b):
    """True when one history is a prefix of the other (same root, same
    rotation records in order): an anchor/pack from before a rotation
    stays compatible with the ledger after it, a forked history
    (different successor for the same old key) does not."""
    if not isinstance(a, dict) or not isinstance(b, dict):
        return False
    if a.get("root_public_key") != b.get("root_public_key"):
        return False
    ra, rb = a.get("rotations"), b.get("rotations")
    if not isinstance(ra, list) or not isinstance(rb, list):
        return False
    short, long = (ra, rb) if len(ra) <= len(rb) else (rb, ra)
    return long[:len(short)] == short

def _history_from_rotation_entries(rot_entries, fallback_root=None):
    """Build a key-history dict from in-chain key_rotation entries.
    Returns (history_or_None, problems); structural validation of the
    records themselves is _validate_key_history's job."""
    problems, records = [], []
    for e in rot_entries:
        if e.get("contract_id") is not None:
            problems.append("key_rotation entry carries a contract_id")
        if not isinstance(e.get("payload"), dict):
            problems.append("key_rotation entry payload is not an object")
            continue
        rec = e["payload"]
        if rec.get("effective_from_seq") != e.get("seq"):
            problems.append("key_rotation entry seq does not match its "
                            "effective_from_seq")
        records.append(rec)
    if problems and not records:
        return None, problems
    root = records[0].get("old_public_key") if records else fallback_root
    current = records[-1].get("new_public_key") if records else fallback_root
    history = {"version": 1, "root_public_key": root,
               "current_public_key": current, "rotations": records}
    return history, problems

def _signer_for_seq(schedule, seq):
    chosen = schedule[0][1]
    for effective, signer in schedule:
        if seq >= effective:
            chosen = signer
        else:
            break
    return chosen

def sign(key: bytes, h: str) -> str:  # legacy helper
    return hmac.new(key, h.encode(), hashlib.sha256).hexdigest()

class Ledger:
    # Exact schema a witnesr DB must have. Anything else (extra
    # tables/views/triggers, a view named entries, a non-unique
    # idx_idem, wrong column types) means this is not a ledger we
    # may silently adopt: a planted AFTER INSERT trigger otherwise
    # rewrites every entry the issuer appends, and a foreign DB
    # would gain an entries table it never asked for.
    _COLS = [("seq", "INTEGER", 1), ("ts", "REAL", 0), ("kind", "TEXT", 0),
             ("contract_id", "TEXT", 0), ("payload", "TEXT", 0),
             ("prev_hash", "TEXT", 0), ("hash", "TEXT", 0),
             ("signature", "TEXT", 0), ("idem_key", "TEXT", 0)]

    def __init__(self, db_path, key=None, private_key=None, public_key=None,
                 read_only=False):
        if not isinstance(db_path, (str, os.PathLike)) or not str(db_path):
            # "" is sqlite's temporary DB and None became a file
            # literally named "None": both verify as empty/valid.
            raise ValueError("db_path must be a non-empty path")
        self.db_path = os.fspath(db_path)
        if isinstance(self.db_path, bytes):
            raise ValueError("db_path must be a text path")
        self.read_only = bool(read_only)
        if self.read_only and self.db_path == ":memory:":
            raise ValueError("read_only ledger needs a real file")
        if private_key is None and key is None and public_key is None:
            private_key = os.environ.get("WITNESR_PRIVATE_KEY") or None
            env_key = os.environ.get("WITNESR_KEY") or None
            if private_key and env_key:
                # Same exactly-one-credential rule as Signer: silently
                # preferring one env key over the other is confusion.
                raise ValueError(
                    "both WITNESR_PRIVATE_KEY and WITNESR_KEY are set; "
                    "unset one")
            if not private_key:
                if not env_key:
                    raise ValueError(
                        "WITNESR_PRIVATE_KEY or WITNESR_KEY env var (or key=) required")
                key = env_key
        self.signer = Signer(key=key, private_key=private_key,
                             public_key=public_key)
        self.key = self.signer.key  # legacy attr, never logged
        # One shared sqlite connection: every access (reads too) must
        # hold this lock or concurrent readers hit InterfaceError /
        # IndexError from interleaved cursors on the same connection.
        self._lock = threading.RLock()
        self._pid = os.getpid()
        self._closed = False
        if self.read_only:
            # Verification must not create/modify the ledger: a
            # missing or zero-byte DB used to "verify" as an empty
            # valid chain after Ledger() created the schema in it.
            st = os.stat(self.db_path)  # FileNotFoundError propagates
            if not stat.S_ISREG(st.st_mode) or st.st_size == 0:
                raise ValueError("ledger file missing or empty")
            uri = "file:" + _urlquote(os.path.abspath(self.db_path)) \
                + "?mode=ro"
            self.db = sqlite3.connect(uri, uri=True,
                                      check_same_thread=False, timeout=10)
            self.db.row_factory = sqlite3.Row
            self.db.execute("PRAGMA busy_timeout=10000")
            self._validate_schema(allow_legacy=True)
            return
        # Pre-create 0600 so the DB is never briefly world-readable
        # between sqlite creating it (umask) and our chmod.
        if self.db_path != ":memory:":
            for suffix in ("-wal", "-shm", "-journal"):
                if os.path.islink(self.db_path + suffix):
                    raise ValueError(
                        f"refusing symlinked ledger sidecar {suffix}")
            try:
                fd = os.open(self.db_path,
                             os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                os.close(fd)
            except FileExistsError:
                pass
        self.db = sqlite3.connect(self.db_path, check_same_thread=False,
                                  timeout=10)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA busy_timeout=10000")
        # Refuse a foreign DB BEFORE journal_mode=WAL rewrites its
        # header and drops -wal/-shm sidecars into it: opening the
        # wrong file must be a clean refusal, not a mutation of
        # someone else's database. (Full validation still runs in
        # _setup_schema; this is the no-touch pre-check.)
        _objs = self._schema_objects()
        if _objs and not any(t == "table" and n == "entries"
                             for t, n, _ in _objs):
            self.db.close()
            raise ValueError(
                "not a witnesr ledger (no entries table)")
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")  # fsync on commit
        self.db.execute("PRAGMA secure_delete=ON")  # zero deleted pages
        # Schema setup races when several processes open a fresh DB at
        # once (duplicate-column / database-locked): serialise the DDL
        # under BEGIN IMMEDIATE and retry transient lock errors.
        for attempt in range(50):
            try:
                self.db.execute("BEGIN IMMEDIATE")
                self._setup_schema()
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
            except BaseException:
                try:
                    self.db.rollback()
                except sqlite3.Error:
                    pass
                raise
        self._chmod_db()

    def _schema_objects(self):
        return [(r[0], r[1], r[2]) for r in self.db.execute(
            "SELECT type, name, tbl_name FROM sqlite_master "
            "WHERE name NOT LIKE 'sqlite_%'")]

    def _validate_schema(self, allow_legacy=False):
        objs = self._schema_objects()
        unexpected = [f"{t} {n}" for t, n, tbl in objs
                      if not (t == "table" and n == "entries")
                      and not (t == "index" and tbl == "entries"
                               and n in ("idx_idem", "idx_entries_ts"))]
        if unexpected:
            raise ValueError(
                "not a witnesr ledger (unexpected schema objects: "
                + ", ".join(sorted(unexpected)) + ")")
        if not any(t == "table" and n == "entries" for t, n, _ in objs):
            raise ValueError("not a witnesr ledger (no entries table)")
        cols = [(r[1], (r[2] or "").upper(), r[5]) for r in
                self.db.execute("PRAGMA table_info(entries)")]
        want = self._COLS if not allow_legacy else None
        if cols != self._COLS and not (
                allow_legacy and cols == self._COLS[:-1]):
            raise ValueError("not a witnesr ledger (entries columns differ)")
        # Column names/types alone do not pin the schema: a CHECK,
        # UNIQUE(kind), COLLATE NOCASE or generated column smuggled
        # into the CREATE TABLE would pass table_info yet change
        # append/filter semantics. Whitelist the exact SQL (fresh
        # and pre-idempotency-migrated forms).
        def norm(sql):
            return " ".join((sql or "").split()).rstrip(";").lower()
        table_sql = norm(self.db.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' "
            "AND name='entries'").fetchone()[0])
        cols_sql = ("seq integer primary key, ts real, kind text, "
                    "contract_id text, payload text, prev_hash text, "
                    "hash text, signature text")
        if table_sql not in (
                f"create table entries( {cols_sql}, idem_key text)",
                f"create table entries({cols_sql}, idem_key text)",
                f"create table entries( {cols_sql} , idem_key text)",
                f"create table entries({cols_sql} , idem_key text)"):
            raise ValueError("not a witnesr ledger (entries table SQL differs)")
        xcols = [(r[1], (r[2] or "").upper(), r[5]) for r in
                 self.db.execute("PRAGMA table_xinfo(entries)")]
        if xcols != cols:
            raise ValueError("not a witnesr ledger (hidden/generated columns)")
        idx = {r[1]: r for r in self.db.execute("PRAGMA index_list(entries)")}
        if set(idx) - {"idx_idem", "idx_entries_ts"}:
            raise ValueError("not a witnesr ledger (unexpected indexes)")
        if "idx_idem" in idx:
            r = idx["idx_idem"]
            # index_list: seq,name,unique,origin,partial
            cols_idx = [c[2] for c in
                        self.db.execute("PRAGMA index_info(idx_idem)")]
            if not r[2] or cols_idx != ["idem_key"]:
                raise ValueError(
                    "idx_idem is not the unique idempotency index")
        elif not allow_legacy:
            raise ValueError("idx_idem index missing")
        if "idx_entries_ts" in idx:
            cols_idx = [c[2] for c in
                        self.db.execute("PRAGMA index_info(idx_entries_ts)")]
            if cols_idx != ["ts"]:
                raise ValueError("idx_entries_ts is not a ts index")
        elif not allow_legacy:
            raise ValueError("idx_entries_ts index missing")
        # Index SQL too: idx_idem ... (idem_key COLLATE NOCASE) has
        # the right column list but different uniqueness semantics.
        index_sql = {r[0]: norm(r[1]) for r in self.db.execute(
            "SELECT name, sql FROM sqlite_master WHERE type='index'")}
        if "idx_idem" in index_sql and index_sql["idx_idem"] != (
                "create unique index idx_idem on entries(idem_key) "
                "where idem_key is not null"):
            raise ValueError("idx_idem SQL differs")
        if "idx_entries_ts" in index_sql and index_sql["idx_entries_ts"] != \
                "create index idx_entries_ts on entries(ts)":
            raise ValueError("idx_entries_ts SQL differs")

    def _setup_schema(self):
        objs = self._schema_objects()
        if objs:
            # Existing DB: validate before touching anything. A
            # pre-idempotency ledger (8 columns, no index) migrates.
            cols = [(r[1], (r[2] or "").upper(), r[5]) for r in
                    self.db.execute("PRAGMA table_info(entries)")] \
                if any(n == "entries" for _, n, _ in objs) else []
            if cols == self._COLS[:-1] and len(objs) == 1:
                self.db.execute(
                    "ALTER TABLE entries ADD COLUMN idem_key TEXT")
                self.db.execute(
                    "CREATE UNIQUE INDEX idx_idem ON entries(idem_key) "
                    "WHERE idem_key IS NOT NULL")
            # Ledgers predating the ts index (max-ts walk-back check
            # must not be a full scan per append) gain it on open.
            names = {n for _, n, _ in objs}
            if "idx_entries_ts" not in names and \
                    any(n == "entries" for _, n, _ in objs):
                self.db.execute(
                    "CREATE INDEX idx_entries_ts ON entries(ts)")
            if "idx_idem" not in names and cols == self._COLS:
                # Dropped index heals only if no duplicate idem keys
                # were inserted while it was gone (creation fails).
                self.db.execute(
                    "CREATE UNIQUE INDEX idx_idem ON entries(idem_key) "
                    "WHERE idem_key IS NOT NULL")
            self._validate_schema()
            return
        self.db.execute("""CREATE TABLE entries(
            seq INTEGER PRIMARY KEY, ts REAL, kind TEXT,
            contract_id TEXT, payload TEXT, prev_hash TEXT,
            hash TEXT, signature TEXT, idem_key TEXT)""")
        self.db.execute(
            "CREATE UNIQUE INDEX idx_idem "
            "ON entries(idem_key) WHERE idem_key IS NOT NULL")
        self.db.execute("CREATE INDEX idx_entries_ts ON entries(ts)")

    def _chmod_db(self):
        for suffix in ("", "-wal", "-shm"):
            try:
                os.chmod(self.db_path + suffix, 0o600)
            except OSError:
                pass

    def _check_open(self):
        if self._closed:
            raise ValueError("ledger is closed")
        if os.getpid() != self._pid:
            raise RuntimeError(
                "ledger used after fork; reopen it in the child process")

    def close(self):
        if os.getpid() != self._pid:
            self._closed = True  # child's copy; never touch the DB
            return
        with self._lock:
            if self._closed:
                return
            self._closed = True
            try:
                if not self.read_only:
                    # Fold the WAL back into the DB file so copying
                    # the .db alone cannot lose/roll back entries.
                    self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.Error:
                pass
            self.db.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    @property
    def public_key(self):
        return self.signer.pub_b64

    def append(self, kind, payload, contract_id=None, ts=None,
               idempotency_key=None):
        self._check_open()
        if self.read_only:
            raise ValueError("ledger opened read-only")
        if self.signer.alg is None or (self.signer.alg == "ed25519"
                                       and self.signer.priv is None):
            raise ValueError("no signing key configured (public-key-only?)")
        if not isinstance(payload, dict):
            raise TypeError("payload must be a JSON object (dict)")
        kind = _norm_text("kind", kind, MAX_KIND_LEN)
        if kind == ROTATION_KIND:
            # Reserved: a hand-appended "rotation" could only ever be
            # a forgery attempt or confusion; rotate_key() seals the
            # real, dual-signed record.
            raise ValueError(
                f"kind {ROTATION_KIND!r} is reserved; use rotate_key()")
        contract_id = _norm_text("contract_id", contract_id,
                                 MAX_CONTRACT_LEN, allow_none=True)
        _check_payload(payload)
        if idempotency_key is not None:
            idempotency_key = _norm_text("idempotency_key",
                                         idempotency_key, MAX_IDEM_LEN)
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
        if not _valid_ts(ts):
            raise ValueError("ts must be a sane Unix timestamp")
        ts = float(ts)
        return self._append_entry(kind, payload, body, contract_id, ts,
                                  idempotency_key, self.signer, self.signer)

    def _append_entry(self, kind, payload, body, contract_id, ts,
                      idempotency_key, entry_signer, tip_signer,
                      expected_tip_hash=None):
        """Seal one entry. entry_signer signs the new entry;
        tip_signer must have signed the current tip (the same key
        for a normal append; old vs new key across a rotation).
        expected_tip_hash, when given, aborts if the tip moved since
        the caller verified the chain (rotation race guard)."""
        with self._lock, self.db:
            self.db.execute("BEGIN IMMEDIATE")
            # A trigger planted after open must be caught here, not
            # only at open time.
            self._validate_schema()
            if idempotency_key is not None:
                row = self.db.execute(
                    "SELECT * FROM entries WHERE idem_key=?",
                    (idempotency_key,)).fetchone()
                if row:  # replay of same append: return original, no dup
                    d = dict(row)
                    stored_body = d["payload"]
                    try:
                        d["payload"] = _strict_json_loads(stored_body) \
                            if isinstance(stored_body, str) else None
                    except (ValueError, TypeError, RecursionError):
                        # Deeply nested stored payload: clean refusal
                        # below, not a RecursionError crash.
                        d["payload"] = None
                    d.pop("idem_key", None)
                    # Compare canonical forms, not Python equality:
                    # {"x":1} == {"x":True} == {"x":1.0} in Python
                    # but they are different sealed records.
                    if (d["kind"] != kind or stored_body != body
                            or d["contract_id"] != contract_id):
                        raise ValueError(
                            "idempotency_key already used for a different entry")
                    # Never hand back a tampered original as if sealed:
                    # authenticate the entry itself and its link to
                    # its predecessor (deleted predecessor / moved /
                    # edited entry all fail). This used to verify the
                    # WHOLE chain per replay -- O(n) signature checks
                    # under the write lock, so a retry storm against
                    # a large ledger (100k Ed25519 entries ~ a minute
                    # each) blocked every append. Full-chain health
                    # remains verify()'s job; normal append likewise
                    # only authenticates the tip it extends.
                    # The original may predate a rotation: authenticate
                    # it under the key effective at its seq, not
                    # blindly under today's signing key.
                    history, hproblems, info = self._history_locked()
                    problems = list(hproblems)
                    def signer_at(seq):
                        if info is not None and isinstance(seq, int):
                            return _signer_for_seq(info["schedule"], seq)
                        return self.signer
                    if not isinstance(d["payload"], dict):
                        problems.append("stored payload unparseable")
                    elif not problems:
                        ok, problems = verify_entries(
                            [d], signer=signer_at(d["seq"]), partial=True)
                    if not problems:
                        if d["seq"] == 1:
                            if d["prev_hash"] != GENESIS:
                                problems.append("seq 1 prev_hash not genesis")
                        elif isinstance(d["seq"], int) and d["seq"] > 1:
                            pred_row = self.db.execute(
                                "SELECT * FROM entries WHERE seq = ?",
                                (d["seq"] - 1,)).fetchone()
                            if pred_row is None:
                                problems.append("predecessor missing")
                            else:
                                pred = self._row_entry(pred_row)
                                ok, pp = verify_entries(
                                    [pred], signer=signer_at(pred["seq"]),
                                    partial=True)
                                if pp or pred["hash"] != d["prev_hash"]:
                                    problems.append(
                                        "predecessor link broken")
                        else:
                            problems.append("bad seq")
                    if problems:
                        raise ValueError(
                            "existing entry for idempotency_key fails "
                            "verification (ledger tampered?): "
                            + "; ".join(problems[:3]))
                    return d
            row = self.db.execute(
                "SELECT seq, hash, signature FROM entries "
                "ORDER BY seq DESC LIMIT 1").fetchone()
            if expected_tip_hash is not None and (
                    (row["hash"] if row else GENESIS)
                    != expected_tip_hash):
                raise ValueError(
                    "ledger tip changed during rotation; retry")
            if row and not _valid_seq(row["seq"]):
                raise ValueError(
                    "ledger tip seq out of range; refusing to append")
            if row and row["seq"] >= MAX_SEQ:
                # seq+1 does not fit SQLite's int64 INTEGER: fail
                # cleanly instead of a raw OverflowError from the
                # INSERT binding. (An idempotent replay above still
                # returns its original entry — it needs no new seq.)
                raise ValueError(
                    "ledger exhausted: seq space (SQLite int64) full "
                    f"at {MAX_SEQ}; start a new ledger and anchor "
                    "this one's tip")
            if row:
                # Refuse to extend a chain whose tip this key did not
                # sign: wrong-key appends used to pollute the ledger
                # with entries no verifier of either key accepts.
                # This is also what stops a stale pre-rotation key
                # appending after rotation: the tip (the rotation
                # entry or later) is signed by the new key.
                if not isinstance(row["seq"], int) \
                        or not isinstance(row["hash"], str) \
                        or not tip_signer.verify_sig(row["hash"],
                                                     row["signature"]):
                    raise ValueError(
                        "ledger tip does not verify under this signing "
                        "key (wrong key or tampered tip); refusing to append")
            max_ts = self.db.execute(
                "SELECT MAX(ts) FROM entries").fetchone()[0]
            if max_ts is not None:
                if not isinstance(max_ts, (int, float)):
                    raise ValueError("ledger contains a non-numeric ts")
                # Against the maximum ts ever sealed, not just the
                # previous entry: 299s-back-per-entry otherwise walks
                # the chain arbitrarily far into the past.
                if ts < max_ts - MAX_FUTURE_TS:
                    raise ValueError(
                        "ts goes backwards beyond clock-skew tolerance")
            changes_before = self.db.total_changes
            seq = (row["seq"] + 1) if row else 1
            prev = row["hash"] if row else GENESIS
            h = entry_hash(prev, seq, ts, kind, contract_id, payload)
            sig = entry_signer.sign(h)
            self.db.execute(
                "INSERT INTO entries(seq,ts,kind,contract_id,payload,prev_hash,"
                "hash,signature,idem_key) VALUES (?,?,?,?,?,?,?,?,?)",
                (seq, ts, kind, contract_id, body, prev, h, sig,
                 idempotency_key))
            # Read back inside the transaction: a planted trigger (or
            # any storage-layer surprise) must not let append report
            # a sealed entry that is not what was actually stored,
            # and must not delete other rows as a side effect.
            stored = self.db.execute(
                "SELECT * FROM entries WHERE seq=?", (seq,)).fetchone()
            # Exactly one row may change: a trigger updating/deleting
            # other rows increments total_changes beyond our insert.
            if stored is None \
                    or self.db.total_changes != changes_before + 1 or \
                    (stored["ts"], stored["kind"], stored["contract_id"],
                     stored["payload"], stored["prev_hash"],
                     stored["hash"], stored["signature"],
                     stored["idem_key"]) != \
                    (ts, kind, contract_id, body, prev, h, sig,
                     idempotency_key):
                raise ValueError(
                    "stored entry does not match appended entry "
                    "(trigger or storage tampering?); rolled back")
        self._chmod_db()
        return {"seq": seq, "ts": ts, "kind": kind, "contract_id": contract_id,
                "payload": payload, "prev_hash": prev, "hash": h, "signature": sig}

    def _history_locked(self):
        """(history, problems, info) derived from the in-chain
        key_rotation entries. Caller holds the lock (inside a
        snapshot/transaction for a consistent view). HMAC ledgers
        have no key history: (None, problems, None)."""
        rows = self.db.execute(
            "SELECT * FROM entries WHERE kind=? ORDER BY seq LIMIT ?",
            (ROTATION_KIND, MAX_ROTATIONS + 1)).fetchall()
        if self.signer.alg != "ed25519":
            return None, (["key_rotation entries in a non-Ed25519 ledger"]
                          if rows else []), None
        if len(rows) > MAX_ROTATIONS:
            return None, [f"too many rotations (max {MAX_ROTATIONS})"], None
        history, problems = _history_from_rotation_entries(
            [self._row_entry(r) for r in rows],
            fallback_root=self.signer.pub_b64)
        if history is None:
            return None, problems, None
        vproblems, info = _validate_key_history(
            history, pinned_public_key=self.signer.pub_b64)
        return history, problems + vproblems, info

    def key_history(self):
        """The validated key history: root (original) public key,
        current public key, and every dual-signed rotation record.
        Pin the ROOT key out-of-band; verifiers validate the chain
        from it. Returns None for HMAC ledgers (no public keys, so
        no rotation — see rotate_key). Raises ValueError if the
        in-chain rotation records do not validate."""
        self._check_open()
        with self._lock, self._snapshot():
            history, problems, info = self._history_locked()
        if problems:
            raise ValueError("key history invalid: "
                             + "; ".join(problems[:5]))
        return history

    def rotate_key(self, new_private_key, ts=None):
        """Rotate the Ed25519 signing key. Seals a key_rotation entry
        signed by BOTH the current (old) and new keys as the next
        chain entry; that entry and everything after it are signed
        by the new key, everything before stays verifiable under the
        old keys via the key history. This Ledger then signs with
        the new key — update WITNESR_PRIVATE_KEY (and any sealer,
        e.g. Scopr's SCOPR_WITNESR_PRIVATE_KEY) to match, and export
        a fresh tip anchor so verifiers can pin the rotation.

        Refuses: HMAC/public-only/read-only ledgers, rotating to the
        same or any retired key, and rotating a chain that does not
        currently verify (rotation must not launder tampering under
        a fresh key). A stale old key cannot append afterwards.
        Note the honest limit: if the OLD key was already compromised
        before rotation, an attacker can fork a rival rotation from
        it — only a genuine history/anchor reaching the verifier
        (pin the root, anchor after rotating) distinguishes them."""
        self._check_open()
        if self.read_only:
            raise ValueError("ledger opened read-only")
        if self.signer.alg != "ed25519" or self.signer.priv is None:
            raise ValueError(
                "key rotation requires the current Ed25519 private key "
                "(HMAC keys are symmetric — there is no public key for "
                "a verifier to pin a rotation chain to; start a new "
                "Ed25519 ledger instead)")
        new_signer = Signer(private_key=new_private_key)
        if new_signer.pub_b64 == self.signer.pub_b64:
            raise ValueError("new key is the current key; nothing to rotate")
        ts = time.time() if ts is None else ts
        if not _valid_ts(ts):
            raise ValueError("ts must be a sane Unix timestamp")
        ts = float(ts)
        with self._lock, self._snapshot():
            ok, problems, stats, _, history, info = \
                self._verify_db_locked()
            tip_hash = stats["tip_hash"]
            last_seq = stats["last_seq"] or 0
        if not ok:
            raise ValueError("chain invalid, refusing to rotate: "
                             + "; ".join(problems[:5]))
        if last_seq >= MAX_SEQ:
            raise ValueError(
                "ledger exhausted: seq space (SQLite int64) full "
                f"at {MAX_SEQ}; start a new ledger instead of rotating")
        if info is None or info["current"] != self.signer.pub_b64:
            raise ValueError(
                "this key is not the ledger's current signing key "
                "(already rotated?); refusing to rotate")
        if new_signer.pub_b64 in info["keys"]:
            raise ValueError(
                "new key was already used in this ledger's history; "
                "rotate to a fresh key")
        rotations = history["rotations"]
        rec = _make_rotation_record(
            len(rotations) + 1, self.signer, new_signer,
            last_seq + 1, ts,
            rotations[-1]["rotation_hash"] if rotations else GENESIS)
        body = canonical(rec)
        if len(body.encode()) > MAX_PAYLOAD_BYTES:
            raise ValueError("rotation record too large")
        entry = self._append_entry(
            ROTATION_KIND, rec, body, None, ts, None,
            new_signer, self.signer, expected_tip_hash=tip_hash)
        old_public_key = self.signer.pub_b64
        self.signer = new_signer
        self.key = None
        return {"seq": entry["seq"],
                "old_public_key": old_public_key,
                "new_public_key": new_signer.pub_b64,
                "root_public_key": history["root_public_key"],
                "rotation_hash": rec["rotation_hash"],
                "key_history": {"version": 1,
                                "root_public_key":
                                    history["root_public_key"],
                                "current_public_key": new_signer.pub_b64,
                                "rotations": rotations + [rec]},
                "entry": entry}

    @staticmethod
    def _row_entry(r):
        d = dict(r); d.pop("idem_key", None)
        # Payload must be TEXT holding strict JSON. A BLOB copy,
        # duplicate keys, or NaN are parser differentials, not
        # the sealed record, even if one parser reads them alike.
        if isinstance(d["payload"], str):
            try:
                d["payload"] = _strict_json_loads(d["payload"])
            except (ValueError, TypeError, RecursionError):
                d["payload"] = {"__unparseable__": True}
        else:
            d["payload"] = {"__unparseable__": True}
        return d

    def _iter_entries_locked(self, contract_id=None):
        """Stream entries one row at a time. verify/tip/replay/export
        used to materialise every parsed payload in a list first:
        a 100k-entry ledger with large payloads needed gigabytes to
        answer 'what is the tip?' and held the lock throughout."""
        q, args = "SELECT * FROM entries", ()
        if contract_id is not None:
            q += " WHERE contract_id=?"; args = (contract_id,)
        q += " ORDER BY seq"
        cur = self.db.execute(q, args)
        while True:
            rows = cur.fetchmany(1000)
            if not rows:
                break
            for r in rows:
                yield self._row_entry(r)

    def _entries_locked(self, contract_id=None):
        return list(self._iter_entries_locked(contract_id))

    @contextmanager
    def _snapshot(self):
        """One WAL read snapshot across several SELECTs, so a
        concurrent process appending mid-verify/export cannot tear
        the view (aggregate from before, rows from after)."""
        if self.db.in_transaction:
            yield
            return
        self.db.execute("BEGIN")
        try:
            yield
        finally:
            try:
                self.db.rollback()
            except sqlite3.Error:
                pass

    def _verify_db_locked(self, collect_contract=_NO_COLLECT):
        """Stream-verify the whole DB; optionally collect one
        contract's entries (or all, when collect_contract is None)
        in the same pass. Caller holds the lock + a snapshot."""
        collected = [] if collect_contract is not _NO_COLLECT else None
        def gen():
            for e in self._iter_entries_locked():
                if collected is not None and (
                        collect_contract is None
                        or e["contract_id"] == collect_contract):
                    collected.append(e)
                yield e
        # Key history first: entries are authenticated under the key
        # effective at their seq (root before the first rotation,
        # each successor from its rotation entry onward).
        history, hproblems, info = self._history_locked()
        ok, problems, stats = _verify_iter(
            gen(), self.signer, partial=False, max_entries=None,
            schedule=info["schedule"] if info else None,
            history=history if info else None,
            require_rotations=True)
        problems = hproblems + problems
        return (ok and not hproblems), problems, stats, collected, \
            history, info

    def entries(self, contract_id=None):
        self._check_open()
        if contract_id is not None:
            contract_id = _norm_text("contract_id", contract_id,
                                     MAX_CONTRACT_LEN)
        with self._lock:
            return self._entries_locked(contract_id)

    def tip(self):
        """Anchor material for external pinning: entry count, last
        seq and tip hash from one consistent snapshot. Record these
        somewhere the ledger writer cannot rewrite, then pin them
        via verify(expected_tip_hash=..., expected_count=...).
        For a signed, self-verifying version use export_anchor()."""
        self._check_open()
        with self._lock, self._snapshot():
            count = self.db.execute(
                "SELECT COUNT(*) FROM entries").fetchone()[0]
            last = self.db.execute(
                "SELECT seq, hash FROM entries ORDER BY seq DESC "
                "LIMIT 1").fetchone()
            ok, _, _, _, _, _ = self._verify_db_locked()
            return {"entry_count": count,
                    "last_seq": last[0] if last else None,
                    "tip_hash": last[1] if last else GENESIS,
                    "chain_valid": ok}

    def verify(self, entries=None, expected_tip_hash=None,
               expected_count=None, anchor=None, previous_anchor=None):
        """Verify the chain. Tail truncation/rollback is undetectable
        from the DB alone — pin expected_tip_hash/expected_count from
        an earlier export, or pass a signed tip anchor (see
        export_anchor) stored externally: the anchored tip must
        still be present in the chain, so rollback/truncation/forking
        below it fails. Pass the newest anchor you have seen as
        previous_anchor so a replayed stale anchor is rejected.
        Historical entries verify under the key history (pin the
        root public key, or open with any key in the history)."""
        history = None
        current_last_seq, hash_at_anchor_seq = None, None
        hash_at_previous_seq, ts_at_anchor_seq = None, None
        anchor_seq = anchor.get("last_seq") if isinstance(anchor, dict) \
            else None
        previous_seq = previous_anchor.get("last_seq") \
            if isinstance(previous_anchor, dict) else None
        if entries is None:
            self._check_open()
            try:
                with self._lock, self._snapshot():
                    count = self.db.execute(
                        "SELECT COUNT(*) FROM entries").fetchone()[0]
                    last = self.db.execute(
                        "SELECT seq, hash FROM entries ORDER BY seq DESC "
                        "LIMIT 1").fetchone()
                    ok, problems, _, _, history, _ = \
                        self._verify_db_locked()
                    for seq_want in (anchor_seq, previous_seq):
                        # Bound before binding into SQLite: an anchor
                        # claiming seq > int64 max raises OverflowError
                        # on the query instead of failing verification
                        # (the anchor check below rejects it cleanly).
                        if _valid_seq(seq_want):
                            row = self.db.execute(
                                "SELECT hash, ts FROM entries "
                                "WHERE seq=?", (seq_want,)).fetchone()
                            if seq_want == anchor_seq:
                                hash_at_anchor_seq = \
                                    row[0] if row else None
                                ts_at_anchor_seq = \
                                    row[1] if row else None
                            if seq_want == previous_seq:
                                hash_at_previous_seq = \
                                    row[0] if row else None
                tip_hash = last[1] if last else GENESIS
                current_last_seq = last[0] if last else None
                entries = _Counted(count, tip_hash)
            except sqlite3.Error as e:
                return False, [f"ledger unreadable: {e}"]
        else:
            ok, problems = verify_entries(entries, signer=self.signer,
                                          max_entries=None)  # own DB
            if isinstance(entries, list):
                rot = [e for e in entries if isinstance(e, dict)
                       and e.get("kind") == ROTATION_KIND]
                if rot and self.signer.alg == "ed25519":
                    history, _ = _history_from_rotation_entries(rot)
                elif self.signer.alg == "ed25519":
                    history = {"version": 1,
                               "root_public_key": self.signer.pub_b64,
                               "current_public_key": self.signer.pub_b64,
                               "rotations": []}
                for e in entries:
                    if isinstance(e, dict) and e.get("seq") == anchor_seq:
                        hash_at_anchor_seq = e.get("hash")
                        ts_at_anchor_seq = e.get("ts")
                    if isinstance(e, dict) \
                            and e.get("seq") == previous_seq:
                        hash_at_previous_seq = e.get("hash")
                if entries and isinstance(entries[-1], dict) \
                        and isinstance(entries[-1].get("seq"), int):
                    current_last_seq = entries[-1]["seq"]
            entries = _Counted(
                len(entries) if isinstance(entries, list) else -1,
                entries[-1].get("hash") if isinstance(entries, list)
                and entries and isinstance(entries[-1], dict) else GENESIS)
        if expected_tip_hash is not None:
            if not isinstance(expected_tip_hash, str):
                ok = False
                problems.append("expected_tip_hash must be a string")
            else:
                tip = entries.tip_hash
                if not isinstance(tip, str) or not hmac.compare_digest(
                        tip, expected_tip_hash):
                    ok = False
                    problems.append("tip_hash does not match pinned tip "
                                    "(truncated/rolled back/forked?)")
        if expected_count is not None:
            if not isinstance(expected_count, int) \
                    or isinstance(expected_count, bool) \
                    or not 0 <= expected_count <= MAX_SEQ:
                ok = False
                problems.append(
                    f"expected_count must be an int in 0..{MAX_SEQ}")
            elif entries.count != expected_count:
                ok = False
                problems.append("entry count does not match pinned count")
        if anchor is not None:
            aproblems = _anchor_problems(
                anchor, previous_anchor=previous_anchor,
                key=self.signer.key if self.signer.alg == "hmac-sha256"
                else None,
                public_key=self.signer.pub_b64, context_history=history,
                current_last_seq=current_last_seq,
                hash_at_anchor_seq=hash_at_anchor_seq,
                hash_at_previous_seq=hash_at_previous_seq,
                ts_at_anchor_seq=ts_at_anchor_seq)
            if aproblems:
                ok = False
                problems.extend(aproblems)
        elif previous_anchor is not None:
            ok = False
            problems.append("previous_anchor without anchor")
        return ok, problems

    def export_anchor(self):
        """Mint a signed tip anchor: {entry_count, last_seq, tip_hash,
        anchored_at, key history}, signed by the CURRENT key. Store
        it EXTERNALLY — another system, a counterparty, a public
        timestamping service, anywhere the ledger writer cannot
        rewrite — and later check the ledger/pack against it with
        verify(anchor=...) / verify_pack(..., anchor=...). An anchor
        kept only beside the DB proves nothing: whoever rolls the
        DB back can roll the anchor back with it. Refuses to anchor
        a chain that does not currently verify, and (Ed25519) a
        stale pre-rotation key. Anchoring an empty ledger is
        allowed but proves nothing until entries exist."""
        self._check_open()
        if self.signer.alg is None or (self.signer.alg == "ed25519"
                                       and self.signer.priv is None):
            raise ValueError("no signing key configured (public-key-only?)")
        with self._lock, self._snapshot():
            ok, problems, stats, _, history, info = \
                self._verify_db_locked()
            if not ok:
                raise ValueError("chain invalid, refusing to anchor: "
                                 + "; ".join(problems[:5]))
            if self.signer.alg == "ed25519" and (
                    info is None
                    or info["current"] != self.signer.pub_b64):
                raise ValueError(
                    "this key is not the ledger's current signing key "
                    "(already rotated?); refusing to anchor")
            anchor = {"anchor_version": 1,
                      "issuer": "Markovski Systems — Witnesr",
                      "anchored_at": max(time.time(),
                                         stats["max_ts"] or 0),
                      "entry_count": stats["count"],
                      "last_seq": stats["last_seq"],
                      "tip_hash": stats["tip_hash"],
                      "sig_alg": self.signer.alg,
                      "public_key": self.signer.pub_b64,
                      "key_history": history
                      if self.signer.alg == "ed25519" else None,
                      "key_history_digest": _history_digest(history)
                      if self.signer.alg == "ed25519" else None}
            anchor["anchor_signature"] = self.signer.sign(
                "witnesr-tip-anchor-v1:" + canonical(_anchor_core(anchor)))
            return anchor

    def replay(self, contract_id, verify=True):
        """Timeline for a contract. Verifies the full chain first by
        default: replaying a tampered DB must not present a forged
        timeline as fact. Verification and filtering use ONE
        snapshot — verifying then re-reading was a TOCTOU window in
        which a tamper could land between the two reads.
        contract_id=None is rejected: it used to mean "all contracts"
        and leak every timeline to a caller asking for one."""
        contract_id = _norm_text("contract_id", contract_id,
                                 MAX_CONTRACT_LEN)
        self._check_open()
        with self._lock, self._snapshot():
            if verify:
                ok, problems, _, _, _, _ = self._verify_db_locked()
                if not ok:
                    raise ValueError("chain invalid, refusing to replay: "
                                     + "; ".join(problems[:5]))
            return [{"seq": e["seq"], "ts": e["ts"], "kind": e["kind"],
                     "payload": e["payload"], "hash": e["hash"]}
                    for e in self._iter_entries_locked(contract_id)]

    def export_pack(self, contract_id=None):
        self._check_open()
        if contract_id is not None:
            # Validate before signing: export_pack(123) used to mint
            # a signed pack that could never verify.
            contract_id = _norm_text("contract_id", contract_id,
                                     MAX_CONTRACT_LEN)
        with self._lock, self._snapshot():
            # Refuse to mint a pack verify_pack would reject as too
            # large: a >MAX_ENTRIES ledger exported fine and only
            # failed later, in the verifier's hands. Export a
            # per-contract slice instead.
            if contract_id is None:
                n = self.db.execute(
                    "SELECT COUNT(*) FROM entries").fetchone()[0]
            else:
                n = self.db.execute(
                    "SELECT COUNT(*) FROM entries WHERE contract_id = ?",
                    (contract_id,)).fetchone()[0]
            if n > MAX_ENTRIES:
                raise ValueError(
                    f"export of {n} entries exceeds the verifiable pack "
                    f"limit ({MAX_ENTRIES}); export per contract_id")
            # Flag reflects the FULL chain, not just the exported slice:
            # a slice can look clean while the ledger around it is cut.
            # Streamed: only the exported slice is held in memory.
            ok, _, stats, entries, history, info = \
                self._verify_db_locked(collect_contract=contract_id)
            rotated = bool(history and history.get("rotations"))
            if rotated and info is not None and (
                    self.signer.alg != "ed25519"
                    or self.signer.priv is None
                    or info["current"] != self.signer.pub_b64):
                # A pack spanning rotations is signed by the CURRENT
                # key and carries the key history; a stale/public
                # key must not mint one.
                raise ValueError(
                    "exporting a rotated ledger requires the current "
                    "Ed25519 private key")
            # A clock that jumped backwards after the newest append
            # must not mint a pack that fails its own
            # exported_at-predates-entries check.
            exported_at = max(time.time(), stats["max_ts"] or 0)
            # Pack v4 (with key history) only once rotated; v3
            # otherwise, byte-for-byte the pre-rotation format.
            pack = {"pack_version": 4 if rotated else 3,
                    "issuer": "Markovski Systems — Witnesr",
                    "exported_at": exported_at, "contract_id": contract_id,
                    "sig_alg": self.signer.alg,
                    "public_key": self.signer.pub_b64,
                    "entry_count": len(entries),
                    "first_seq": entries[0]["seq"] if entries else None,
                    "last_seq": entries[-1]["seq"] if entries else None,
                    "entries": entries,
                    "tip_hash": entries[-1]["hash"] if entries else GENESIS,
                    "entries_digest": _entries_digest(entries),
                    "chain_valid_at_export": ok}
            if rotated:
                pack["key_history"] = history
            pack["pack_signature"] = self.signer.sign(
                f"witnesr-pack-v{pack['pack_version']}:"
                + canonical(_pack_core(pack)))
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
    if pack.get("pack_version") in (3, 4):
        keys.append("entries_digest")
    if pack.get("pack_version") == 4:
        # The key history is inside the signed core: swapping in a
        # rival history breaks the pack signature even before the
        # rotation chain itself is validated.
        keys.append("key_history")
    return {k: pack.get(k) for k in keys}

def _as_signer(key, signer, public_key):
    given = [v for v in (key, signer, public_key) if v is not None]
    if len(given) > 1:
        raise ValueError("supply only one of key/signer/public_key")
    if signer is not None:
        return signer
    if public_key is not None:
        return Signer(public_key=public_key)
    return Signer(key=key)

_HEX = set("0123456789abcdef")

def verify_entries(entries, key=None, partial=False, signer=None,
                   public_key=None, max_entries=MAX_ENTRIES,
                   key_history=None):
    """Verify entries under one key, or — when the ledger has
    rotated — under its key history: pin the ROOT public key (or
    supply any key in the history) and each entry is checked under
    the key effective at its seq. key_history is required for a
    partial slice spanning a rotation (the rotation entries
    themselves are not in a per-contract slice); a full entry list
    carries its rotation entries and the history is derived and
    validated from them."""
    try:
        signer = _as_signer(key, signer, public_key)
    except Exception as e:
        return False, [f"bad verification key: {e}"]
    if signer.alg is None:
        return False, ["no key or public_key supplied"]
    if not isinstance(entries, list):
        return False, ["entries must be a list"]
    if max_entries is not None and len(entries) > max_entries:
        return False, [f"too many entries (max {max_entries})"]
    if key_history is not None:
        if signer.alg != "ed25519":
            return False, ["key history verification requires an "
                           "Ed25519 public key (pin the root key)"]
        problems, info = _validate_key_history(
            key_history, pinned_public_key=signer.pub_b64)
        if problems:
            return False, problems
        ok, problems, _ = _verify_iter(
            entries, signer, partial, max_entries,
            schedule=info["schedule"], history=key_history,
            require_rotations=not partial)
        return ok, problems
    rot = [e for e in entries if isinstance(e, dict)
           and e.get("kind") == ROTATION_KIND]
    if rot:
        if signer.alg != "ed25519":
            return False, ["key_rotation entries in a non-Ed25519 ledger"]
        history, hproblems = _history_from_rotation_entries(rot)
        if history is None:
            return False, hproblems
        vproblems, info = _validate_key_history(
            history, pinned_public_key=signer.pub_b64)
        if hproblems or vproblems:
            return False, hproblems + vproblems
        ok, problems, _ = _verify_iter(
            entries, signer, partial, max_entries,
            schedule=info["schedule"], history=history,
            require_rotations=not partial)
        return ok, problems
    ok, problems, _ = _verify_iter(entries, signer, partial, max_entries)
    return ok, problems

def _verify_iter(entries, signer, partial=False, max_entries=MAX_ENTRIES,
                 schedule=None, history=None, require_rotations=False):
    """Streaming core of verify_entries: one entry at a time, so
    verifying a large ledger is O(1) memory. Returns
    (ok, problems, {count, last_seq, tip_hash, max_ts}). With a key
    schedule, each entry is authenticated under the key effective at
    its seq, and key_rotation entries must match the history record
    for their seq exactly; require_rotations (full chains/packs)
    additionally demands every history rotation be present in the
    stream — a history claiming a rotation the entries do not
    contain is a skipped/truncated rotation."""
    problems, prev_hash, prev_seq, max_ts = [], GENESIS, 0, None
    count, last_seq, tip_hash = 0, None, GENESIS
    now = time.time()
    rot_by_seq = {}
    if isinstance(history, dict) and isinstance(
            history.get("rotations"), list):
        rot_by_seq = {r["effective_from_seq"]: r
                      for r in history["rotations"]
                      if isinstance(r, dict)
                      and _valid_seq(r.get("effective_from_seq"))}
    seen_rotations = set()
    for e in entries:
        count += 1
        if max_entries is not None and count > max_entries:
            problems.append(f"too many entries (max {max_entries})")
            break
        if isinstance(e, dict):
            last_seq = e.get("seq")
            tip_hash = e.get("hash")
        try:
            if not isinstance(e, dict) or set(e) != ENTRY_FIELDS:
                problems.append("entry has missing/extra fields")
                continue
            seq, ts = e["seq"], e["ts"]
            if not _valid_seq(seq):
                # No {seq!r}: repr of an absurd int is itself an
                # error/DoS surface; the bound is the useful part.
                problems.append(
                    f"bad seq (must be an int in 1..{MAX_SEQ})"); continue
            if not _valid_ts(ts, now):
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
            # Against the max ts seen, not just the previous entry:
            # stepping back 299s/entry otherwise walks arbitrarily
            # far into the past while every step looks like skew.
            if max_ts is not None and isinstance(ts, (int, float)) \
                    and not isinstance(ts, bool) \
                    and ts < max_ts - MAX_FUTURE_TS:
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
            entry_signer = _signer_for_seq(schedule, seq) \
                if schedule else signer
            if not entry_signer.verify_sig(e["hash"], e["signature"]):
                problems.append(
                    f"bad signature at seq {seq} (wrong key or forged)")
            if e["kind"] == ROTATION_KIND:
                rec = rot_by_seq.get(seq)
                if rec is None or e["payload"] != rec \
                        or e["contract_id"] is not None:
                    problems.append(
                        f"key_rotation entry at seq {seq} does not match "
                        "the key history (forged/skipped rotation?)")
                else:
                    seen_rotations.add(seq)
            prev_hash, prev_seq = e["hash"], seq
            if _valid_ts(ts, now):
                max_ts = ts if max_ts is None else max(max_ts, ts)
        except Exception:
            problems.append("malformed entry (missing/wrong-typed fields)")
        if len(problems) >= 50:
            # A forged 100k-entry pack must not buy 100k signature
            # verifications (or a multi-MB problems list) once it is
            # already certainly invalid.
            problems.append("too many problems; verification stopped early")
            break
    if require_rotations and rot_by_seq:
        missing = sorted(set(rot_by_seq) - seen_rotations)
        if missing:
            problems.append(
                "key history rotation(s) at seq "
                + ", ".join(str(s) for s in missing)
                + " missing from entries (skipped/truncated rotation?)")
    return (not problems), problems, {
        "count": count, "last_seq": last_seq, "tip_hash": tip_hash,
        "max_ts": max_ts}

def verify_pack(pack, key=None, public_key=None, expected_tip_hash=None,
                min_last_seq=None, anchor=None, previous_anchor=None):
    """Verify with public_key (Ed25519, preferred), pack's embedded public
    key if none given, or legacy HMAC key. NOTE: an embedded public key
    proves internal consistency, not identity — pin the issuer's real
    public key out-of-band for cross-owner trust. For a rotated ledger
    (pack v4, carrying the key history) pin the ROOT/original public
    key: the dual-signed rotation chain is validated from it and each
    entry checked under the key effective at its seq. A stale/rolled-back
    pack still verifies on its own; pin expected_tip_hash or
    min_last_seq, or pass a signed tip anchor (stored externally;
    previous_anchor rejects replayed stale anchors) to reject replays
    of old packs. Legacy v2/v3 packs verify exactly as before.
    Never raises on malformed input: returns (False, problems)."""
    if not isinstance(pack, dict):
        return False, ["pack must be an object"]
    version = pack.get("pack_version")
    if not isinstance(version, int) or isinstance(version, bool) \
            or version not in (2, 3, 4):
        return False, [f"unsupported pack_version {version!r}"]
    expected_fields = {2: PACK_FIELDS, 3: PACK_FIELDS_V3,
                       4: PACK_FIELDS_V4}[version]
    if set(pack) != expected_fields:
        return False, ["pack has missing/extra fields"]
    entries = pack["entries"]
    if not isinstance(entries, list):
        return False, ["entries must be a list"]
    if len(entries) > MAX_ENTRIES:
        return False, [f"too many entries (max {MAX_ENTRIES})"]
    if key is not None and public_key is not None:
        return False, ["supply only one of key/public_key"]
    if expected_tip_hash is not None \
            and not isinstance(expected_tip_hash, str):
        return False, ["expected_tip_hash must be a string"]
    if min_last_seq is not None and (
            not isinstance(min_last_seq, int)
            or isinstance(min_last_seq, bool)
            or not 0 <= min_last_seq <= MAX_SEQ):
        return False, [f"min_last_seq must be an int in 0..{MAX_SEQ}"]
    # Cheap structural checks before any signature work (CPU DoS).
    problems = []
    if not isinstance(pack["entry_count"], int) \
            or isinstance(pack["entry_count"], bool) \
            or not 0 <= pack["entry_count"] <= MAX_ENTRIES \
            or pack["entry_count"] != len(entries):
        problems.append("entry_count mismatch (truncated/extended)")
    if not _valid_ts(pack["exported_at"]):
        problems.append("bad/future exported_at")
    if not isinstance(pack["issuer"], str) or not pack["issuer"] \
            or len(pack["issuer"]) > 128 or _bad_text(pack["issuer"]):
        problems.append("bad issuer")
    for f in ("first_seq", "last_seq"):
        v = pack[f]
        if v is not None and not _valid_seq(v):
            problems.append(f"bad {f}")
    for f in ("tip_hash", "entries_digest") if version in (3, 4) \
            else ("tip_hash",):
        v = pack[f]
        if not isinstance(v, str) or len(v) != 64 \
                or any(c not in _HEX for c in v):
            problems.append(f"bad {f} format")
    # sig_alg and public_key must agree: an "hmac" pack carrying a
    # public key (or vice versa) is key-confusion bait.
    if pack["sig_alg"] == "ed25519":
        if not isinstance(pack["public_key"], str):
            problems.append("ed25519 pack without public_key")
    elif pack["sig_alg"] == "hmac-sha256":
        if pack["public_key"] is not None:
            problems.append("hmac pack carrying a public_key")
    else:
        problems.append("unknown sig_alg")
    # A pack cannot have been exported before its newest entry
    # existed (beyond clock skew): backdated export metadata.
    entry_ts = [e["ts"] for e in entries if isinstance(e, dict)
                and _finite_number(e.get("ts"))]
    if entry_ts and _finite_number(pack["exported_at"]) \
            and pack["exported_at"] < max(entry_ts) - MAX_FUTURE_TS:
        problems.append("exported_at predates newest entry")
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
    if version == 4 and pack["sig_alg"] != "ed25519":
        problems.append("pack v4 (key history) requires ed25519")
    if problems:
        return False, problems
    try:
        if public_key is not None:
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
    history, pack_signer = None, signer
    if version == 4:
        # Validate the rotation chain from the pinned root (any key
        # in the history may be pinned; root is the stable choice).
        # With no pin, the embedded history root is the trust start —
        # internal consistency only, exactly like an embedded key.
        history = pack["key_history"]
        hproblems, info = _validate_key_history(
            history,
            pinned_public_key=signer.pub_b64
            if signer.alg == "ed25519" else None)
        if signer.alg != "ed25519":
            hproblems.append("pack v4 requires an Ed25519 public key "
                             "(pin the root key)")
        if info is not None and info["current"] != pack["public_key"]:
            hproblems.append("pack public_key is not the key history's "
                             "current key")
        if hproblems:
            return False, hproblems
        if not history["rotations"]:
            return False, ["pack v4 without any rotation; "
                           "re-export (unrotated packs are v3)"]
        pack_signer = Signer(public_key=info["current"])
        ok, problems = verify_entries(
            entries, signer=signer,
            partial=pack.get("contract_id") is not None,
            key_history=history)
    else:
        if public_key is not None and pack.get("public_key") \
                and not hmac.compare_digest(signer.pub_b64,
                                            str(pack["public_key"])):
            return False, ["pack public_key does not match pinned "
                           "public key"]
        if pack["sig_alg"] == "ed25519" and pack.get("public_key"):
            history = {"version": 1,
                       "root_public_key": pack["public_key"],
                       "current_public_key": pack["public_key"],
                       "rotations": []}
        ok, problems = verify_entries(
            entries, signer=signer,
            partial=pack.get("contract_id") is not None)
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
    if version in (3, 4) and not hmac.compare_digest(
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
    if version in (3, 4):
        core_msg = f"witnesr-pack-v{version}:" + core_msg
    if not pack_signer.verify_sig(core_msg, pack.get("pack_signature", "")):
        ok = False; problems.append("pack signature invalid")
    if anchor is not None:
        anchor_seq = anchor.get("last_seq") \
            if isinstance(anchor, dict) else None
        previous_seq = previous_anchor.get("last_seq") \
            if isinstance(previous_anchor, dict) else None
        hash_at_anchor_seq = hash_at_previous_seq = None
        ts_at_anchor_seq = None
        for e in entries:
            if isinstance(e, dict) and e.get("seq") == anchor_seq:
                hash_at_anchor_seq = e.get("hash")
                ts_at_anchor_seq = e.get("ts")
            if isinstance(e, dict) and e.get("seq") == previous_seq:
                hash_at_previous_seq = e.get("hash")
        aproblems = _anchor_problems(
            anchor, previous_anchor=previous_anchor,
            key=key if signer.alg == "hmac-sha256" else None,
            public_key=signer.pub_b64, context_history=history,
            current_last_seq=pack.get("last_seq"),
            hash_at_anchor_seq=hash_at_anchor_seq,
            partial=pack.get("contract_id") is not None,
            hash_at_previous_seq=hash_at_previous_seq,
            ts_at_anchor_seq=ts_at_anchor_seq)
        if aproblems:
            ok = False
            problems.extend(aproblems)
    elif previous_anchor is not None:
        ok = False
        problems.append("previous_anchor without anchor")
    return ok, problems

# --- signed tip anchors: external anti-rollback checkpoints ---
def _anchor_core(anchor):
    return {k: anchor.get(k) for k in sorted(ANCHOR_FIELDS
                                            - {"anchor_signature"})}

def verify_anchor(anchor, key=None, public_key=None, min_last_seq=None,
                  previous_anchor=None):
    """Verify a signed tip anchor on its own: structure, key history
    (pin the ROOT public key; any key in the anchor's history may be
    pinned), and the current-at-anchor-time key's signature. With no
    pin, the embedded history proves internal consistency only, not
    identity. previous_anchor enforces monotonicity: an anchor older
    than the newest one already seen (a replayed stale anchor) is
    rejected, as is a same-seq anchor with a different tip (fork).
    Checking a ledger/pack AGAINST an anchor is Ledger.verify(
    anchor=...) / verify_pack(..., anchor=...). Never raises."""
    return _verify_anchor(anchor, key=key, public_key=public_key,
                          min_last_seq=min_last_seq,
                          previous_anchor=previous_anchor)

def _verify_anchor(anchor, key=None, public_key=None, min_last_seq=None,
                   previous_anchor=None, context_history=None):
    if not isinstance(anchor, dict) or set(anchor) != ANCHOR_FIELDS:
        return False, ["anchor has missing/extra fields"]
    if anchor["anchor_version"] != 1 \
            or isinstance(anchor["anchor_version"], bool):
        return False, [f"unsupported anchor_version "
                       f"{anchor['anchor_version']!r}"]
    if key is not None and public_key is not None:
        return False, ["supply only one of key/public_key"]
    if min_last_seq is not None and (
            not isinstance(min_last_seq, int)
            or isinstance(min_last_seq, bool)
            or not 0 <= min_last_seq <= MAX_SEQ):
        return False, [f"min_last_seq must be an int in 0..{MAX_SEQ}"]
    problems = []
    if not isinstance(anchor["issuer"], str) or not anchor["issuer"] \
            or len(anchor["issuer"]) > 128 or _bad_text(anchor["issuer"]):
        problems.append("bad issuer")
    if not _valid_ts(anchor["anchored_at"]):
        problems.append("bad/future anchored_at")
    count, last_seq = anchor["entry_count"], anchor["last_seq"]
    if not isinstance(count, int) or isinstance(count, bool) \
            or not 0 <= count <= MAX_SEQ:
        problems.append("bad entry_count")
    if last_seq is not None and not _valid_seq(last_seq):
        problems.append("bad last_seq")
    if count == 0 and isinstance(count, int) \
            and not isinstance(count, bool):
        if last_seq is not None:
            problems.append("empty anchor with last_seq set")
        if anchor["tip_hash"] != GENESIS:
            problems.append("empty anchor tip_hash is not genesis")
    elif isinstance(count, int) and not isinstance(count, bool) \
            and count > 0 and last_seq != count:
        # Anchors cover the full ledger, whose seqs are contiguous
        # from 1: count and last_seq are the same number.
        problems.append("anchor entry_count/last_seq inconsistent")
    if not isinstance(anchor["tip_hash"], str) \
            or len(anchor["tip_hash"]) != 64 \
            or any(c not in _HEX for c in anchor["tip_hash"]):
        problems.append("bad tip_hash format")
    signer = None
    if anchor["sig_alg"] == "ed25519":
        if key is not None:
            problems.append("ed25519 anchor verified with an HMAC key")
        history = anchor["key_history"]
        hproblems, info = _validate_key_history(history)
        problems.extend(hproblems)
        if info is not None:
            if info["current"] != anchor["public_key"]:
                problems.append("anchor public_key is not the key "
                                "history's current key")
            try:
                digest = _history_digest(history)
            except Exception:
                digest = None
            if digest is None or not isinstance(
                    anchor["key_history_digest"], str) \
                    or not hmac.compare_digest(
                        digest, anchor["key_history_digest"]):
                problems.append("key_history_digest mismatch")
            if public_key is not None and public_key not in info["keys"]:
                # A pin from AFTER this anchor (e.g. the current key,
                # anchor predates rotation) is still sound when the
                # ledger/pack history being checked extends this
                # anchor's history and contains the pin.
                ctx_keys = []
                if isinstance(context_history, dict):
                    ctx_keys = [context_history.get("root_public_key")] + [
                        r.get("new_public_key") for r in
                        context_history.get("rotations") or []
                        if isinstance(r, dict)]
                if not (public_key in ctx_keys
                        and _histories_compatible(history, context_history)):
                    problems.append(
                        "pinned public key is not in the anchor's key "
                        "history (pin the root/original key)")
            signer = Signer(public_key=info["current"]) \
                if _valid_pubkey(info["current"]) else None
    elif anchor["sig_alg"] == "hmac-sha256":
        if public_key is not None:
            problems.append("hmac anchor verified with a public key")
        if anchor["public_key"] is not None \
                or anchor["key_history"] is not None \
                or anchor["key_history_digest"] is not None:
            problems.append("hmac anchor carrying public-key material")
        if key is None:
            problems.append("no key supplied for hmac anchor")
        else:
            try:
                signer = Signer(key=key)
            except Exception as e:
                problems.append(f"bad verification key: {e}")
    else:
        problems.append("unknown sig_alg")
    if signer is not None:
        try:
            msg = "witnesr-tip-anchor-v1:" + canonical(_anchor_core(anchor))
        except Exception:
            msg = None
        if msg is None or not signer.verify_sig(
                msg, anchor["anchor_signature"]):
            problems.append("anchor signature invalid")
    if min_last_seq is not None and isinstance(last_seq, int) \
            and last_seq < min_last_seq:
        problems.append("anchor is older than pinned min_last_seq "
                        "(stale/replayed anchor?)")
    if previous_anchor is not None:
        pok, pproblems = _verify_anchor(
            previous_anchor, key=key, public_key=public_key,
            context_history=context_history)
        if not pok:
            problems.append("previous anchor invalid: "
                            + "; ".join(pproblems[:3]))
        else:
            seq = last_seq if isinstance(last_seq, int) else 0
            prev_seq = previous_anchor.get("last_seq")
            prev_seq = prev_seq if isinstance(prev_seq, int) else 0
            if seq < prev_seq:
                problems.append(
                    "anchor is older than the previous anchor "
                    "(stale/replayed anchor?)")
            elif seq == prev_seq and seq > 0 and \
                    anchor["tip_hash"] != previous_anchor["tip_hash"]:
                problems.append(
                    "anchor conflicts with previous anchor at the "
                    "same seq (forked ledger?)")
            # Time must not run backwards either: a backdated fresh
            # anchor (re-signed by a compromised/current key) would
            # otherwise let a fork claim it was checkpointed before
            # the genuine anchor the verifier already holds.
            if isinstance(anchor["anchored_at"], (int, float)) \
                    and isinstance(previous_anchor.get("anchored_at"),
                                   (int, float)) \
                    and anchor["anchored_at"] \
                    < previous_anchor["anchored_at"] - MAX_FUTURE_TS:
                problems.append(
                    "anchor anchored_at predates the previous anchor "
                    "(backdated anchor?)")
            if anchor["sig_alg"] == "ed25519" \
                    and previous_anchor.get("sig_alg") == "ed25519" \
                    and not _histories_compatible(
                        anchor["key_history"],
                        previous_anchor["key_history"]):
                problems.append(
                    "anchor key history diverges from previous anchor "
                    "(forked rotation history?)")
    return (not problems), problems

def _anchor_problems(anchor, previous_anchor=None, key=None,
                     public_key=None, context_history=None,
                     current_last_seq=None, hash_at_anchor_seq=None,
                     partial=False, hash_at_previous_seq=None,
                     ts_at_anchor_seq=None):
    """Validate an anchor, then check the anchored tip is still
    present in the chain/pack being verified: appending since the
    anchor is fine, but a shorter chain (rollback/truncation), a
    different hash at the anchored seq (fork/rewrite), or a key
    history diverging from the anchor's all fail. The PREVIOUS
    anchor's tip must be present too: it is the checkpoint the
    verifier already trusts, and a forked chain carrying a fresh
    anchor minted by a compromised current key must not pass just
    because the fresh anchor is newer. anchored_at must not predate
    the anchored entry itself."""
    ok, problems = _verify_anchor(
        anchor, key=key, public_key=public_key,
        previous_anchor=previous_anchor, context_history=context_history)
    if not ok:
        return problems
    if anchor["sig_alg"] == "ed25519" and context_history is not None \
            and not _histories_compatible(anchor["key_history"],
                                          context_history):
        problems.append("key history diverges from the anchor's "
                        "(forked rotation history?)")
    if previous_anchor is not None \
            and previous_anchor.get("last_seq") is not None:
        if hash_at_previous_seq is not None:
            if not isinstance(hash_at_previous_seq, str) \
                    or not hmac.compare_digest(
                        hash_at_previous_seq,
                        previous_anchor["tip_hash"]):
                problems.append(
                    "hash at previous anchored seq does not match the "
                    "previous anchor (rolled back and rewritten / "
                    "forked below the previous anchor?)")
        elif partial:
            problems.append(
                "pack does not contain the previous anchored seq; "
                "verify a full pack against these anchors")
        elif not isinstance(current_last_seq, int) \
                or current_last_seq < previous_anchor["last_seq"]:
            problems.append(
                "chain ends before the previous anchored tip "
                "(truncated/rolled back below the previous anchor?)")
        else:
            problems.append(
                "previous anchored seq missing from chain "
                "(truncated/rolled back?)")
    anchor_seq = anchor["last_seq"]
    if anchor_seq is None:
        return problems  # empty anchor: nothing to roll back below
    if isinstance(ts_at_anchor_seq, (int, float)) \
            and not isinstance(ts_at_anchor_seq, bool) \
            and isinstance(anchor["anchored_at"], (int, float)) \
            and anchor["anchored_at"] < ts_at_anchor_seq - MAX_FUTURE_TS:
        problems.append(
            "anchored_at predates the anchored entry "
            "(backdated anchor?)")
    if hash_at_anchor_seq is not None:
        if not isinstance(hash_at_anchor_seq, str) \
                or not hmac.compare_digest(hash_at_anchor_seq,
                                           anchor["tip_hash"]):
            problems.append(
                "hash at anchored seq does not match the anchor "
                "(rolled back and rewritten / forked?)")
    elif partial:
        problems.append(
            "pack does not contain the anchored seq; verify a full "
            "pack against this anchor")
    elif not isinstance(current_last_seq, int) \
            or current_last_seq < anchor_seq:
        problems.append(
            "chain ends before the anchored tip "
            "(truncated/rolled back below the anchor?)")
    else:
        problems.append("anchored seq missing from chain "
                        "(truncated/rolled back?)")
    return problems

"""Adversarial round 3 regression tests (local, unpublished).

W3 seq overflow (probe 2027-01-02): a tip at seq 2**63-1 made the
next append raise raw OverflowError from the SQLite int64 binding,
and partial verify_entries accepted a validly signed seq=2**70
entry no real ledger could contain. Same class in the other integer
fields: huge-int ts/exported_at/anchored_at/rotated_at crashed
math.isfinite() with OverflowError, and pack/anchor counts and seqs
were unbounded above.
"""
import hashlib
import os
import sqlite3
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from witnesr import (Ledger, generate_keypair, verify_anchor,
                     verify_entries, verify_pack, GENESIS)
from witnesr.ledger import (MAX_SEQ, Signer, _anchor_core, _pack_core,
                            canonical, entry_hash)

KEY = "k" * 40
HUGE = 10 ** 400  # math.isfinite(HUGE) raises OverflowError


def craft_entry(seq, ts=None, key=KEY):
    """Validly hashed+signed entry for any seq/ts, crafted the way an
    attacker with the HMAC key would (hash built by hand so huge-ts
    entries, which entry_hash refuses, can be crafted too)."""
    ts = time.time() if ts is None else ts
    body = canonical({"seq": seq, "ts": float(ts) if isinstance(
        ts, (int, float)) and not isinstance(ts, bool)
        and abs(ts) < 10 ** 300 else ts,
        "kind": "verdict", "contract_id": None, "payload": {"r": 1}})
    h = hashlib.sha256((GENESIS + body).encode()).hexdigest()
    return {"seq": seq, "ts": ts, "kind": "verdict", "contract_id": None,
            "payload": {"r": 1}, "prev_hash": GENESIS, "hash": h,
            "signature": Signer(key=key).sign(h)}


class SeqOverflowTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.db = os.path.join(self.dir, "w.db")

    def test_append_past_max_seq_clean_value_error(self):
        priv, _pub = generate_keypair()
        led = Ledger(self.db, private_key=priv)
        e = led.append("verdict", {"r": 1})
        # Rewrite the tip to the last representable seq, validly signed.
        h = entry_hash(GENESIS, MAX_SEQ, e["ts"], "verdict", None, {"r": 1})
        raw = sqlite3.connect(self.db)
        raw.execute("UPDATE entries SET seq=?, prev_hash=?, hash=?, "
                    "signature=?",
                    (MAX_SEQ, GENESIS, h, Signer(private_key=priv).sign(h)))
        raw.commit()
        raw.close()
        with self.assertRaises(ValueError) as cm:  # not OverflowError
            led.append("verdict", {"r": 2})
        self.assertIn("exhausted", str(cm.exception))
        self.assertEqual(led.tip()["entry_count"], 1)  # nothing appended
        led.close()

    def test_partial_verify_rejects_out_of_range_seq(self):
        for seq in (2 ** 63, 2 ** 70, 0, -1, True, 1.0, "1"):
            with self.subTest(seq=repr(seq)):
                ok, problems = verify_entries(
                    [craft_entry(seq)], key=KEY, partial=True)
                self.assertFalse(ok)
                self.assertTrue(any("bad seq" in p for p in problems),
                                problems)

    def test_partial_verify_accepts_max_seq_boundary(self):
        ok, problems = verify_entries(
            [craft_entry(MAX_SEQ)], key=KEY, partial=True)
        self.assertTrue(ok, problems)

    def test_entry_hash_huge_ts_clean_value_error(self):
        # entry_hash stays a pure hash (seq range is append/verify's
        # job), but a ts too large for float must not OverflowError.
        with self.assertRaises(ValueError):
            entry_hash(GENESIS, 1, HUGE, "verdict", None, {"r": 1})


class HugeIntFieldTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.db = os.path.join(self.dir, "w.db")
        self.led = Ledger(self.db, key=KEY)
        self.led.append("verdict", {"r": 1})

    def tearDown(self):
        self.led.close()

    def test_append_and_rotate_huge_ts_clean_value_error(self):
        with self.assertRaises(ValueError):  # not OverflowError
            self.led.append("verdict", {"r": 2}, ts=HUGE)
        priv, _ = generate_keypair()
        ed = Ledger(os.path.join(self.dir, "ed.db"), private_key=priv)
        ed.append("verdict", {"r": 1})
        new_priv, _ = generate_keypair()
        with self.assertRaises(ValueError):
            ed.rotate_key(new_priv, ts=HUGE)
        ed.close()

    def test_verify_entries_huge_ts_rejected_not_raised(self):
        ok, problems = verify_entries(
            [craft_entry(1, ts=HUGE)], key=KEY, partial=True)
        self.assertFalse(ok)
        self.assertTrue(any("ts" in p for p in problems), problems)

    def test_pack_huge_fields_rejected_not_raised(self):
        pack = self.led.export_pack()
        for field, value in (("exported_at", HUGE),
                             ("entry_count", 2 ** 70),
                             ("first_seq", 2 ** 70),
                             ("last_seq", 2 ** 70)):
            with self.subTest(field=field):
                bad = dict(pack, **{field: value})
                # Re-sign so only the bound, not the signature, rejects.
                bad["pack_signature"] = Signer(key=KEY).sign(
                    "witnesr-pack-v3:" + canonical(_pack_core(bad)))
                ok, problems = verify_pack(bad, key=KEY)
                self.assertFalse(ok, problems)
        bad = dict(pack, entries=[craft_entry(1, ts=HUGE)])
        ok, _ = verify_pack(bad, key=KEY)
        self.assertFalse(ok)

    def test_anchor_huge_fields_rejected_not_raised(self):
        anchor = self.led.export_anchor()
        cases = ({"anchored_at": HUGE},
                 {"entry_count": 2 ** 70, "last_seq": 2 ** 70},
                 {"last_seq": True})
        for mut in cases:
            with self.subTest(mut=mut):
                bad = dict(anchor, **mut)
                bad["anchor_signature"] = Signer(key=KEY).sign(
                    "witnesr-tip-anchor-v1:"
                    + canonical(_anchor_core(bad)))
                ok, problems = verify_anchor(bad, key=KEY)
                self.assertFalse(ok, problems)
                # Ledger.verify binds the anchor seq into SQLite:
                # must fail verification, not raise OverflowError.
                ok, problems = self.led.verify(anchor=bad)
                self.assertFalse(ok, problems)

    def test_caller_pins_huge_rejected_not_raised(self):
        pack = self.led.export_pack()
        anchor = self.led.export_anchor()
        self.assertFalse(verify_pack(pack, key=KEY,
                                     min_last_seq=2 ** 70)[0])
        self.assertFalse(verify_anchor(anchor, key=KEY,
                                       min_last_seq=2 ** 70)[0])
        self.assertFalse(self.led.verify(expected_count=2 ** 70)[0])

    def test_key_history_huge_seq_and_ts_rejected_not_raised(self):
        _priv, root = generate_keypair()
        _priv2, new = generate_keypair()
        base = {"type": "witnesr-key-rotation", "version": 1,
                "rotation_index": 1, "old_public_key": root,
                "new_public_key": new, "effective_from_seq": 2,
                "rotated_at": time.time(), "prev_rotation_hash": GENESIS,
                "rotation_hash": "0" * 64, "old_signature": "x",
                "new_signature": "x"}
        for mut, needle in (({"effective_from_seq": 2 ** 70},
                             "effective_from_seq"),
                            ({"rotated_at": HUGE}, "rotated_at")):
            with self.subTest(mut=mut):
                history = {"version": 1, "root_public_key": root,
                           "current_public_key": new,
                           "rotations": [dict(base, **mut)]}
                ok, problems = verify_entries(
                    [], public_key=root, partial=True,
                    key_history=history)
                self.assertFalse(ok)
                self.assertTrue(any(needle in p for p in problems),
                                problems)


if __name__ == "__main__":
    unittest.main()

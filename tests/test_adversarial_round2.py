"""Adversarial round 2 regression tests (local, unpublished).

NFC-colliding payload keys, JS prototype-pollution keys, CLI
terminal injection via bidi/C1 characters, RecursionError on a
deeply nested stored payload during idempotent replay, and foreign
DBs being WAL-mutated before schema refusal.
"""
import os
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from witnesr import Ledger
from witnesr.cli import _clean


class Round2Tests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.db = os.path.join(self.dir, "w.db")
        self.led = Ledger(self.db, key="k" * 40)

    def tearDown(self):
        self.led.close()

    def test_nfc_colliding_payload_keys_rejected(self):
        with self.assertRaises(ValueError):
            self.led.append("verdict", {"é": 1, "e\u0301": 2})
        # A single non-NFC key is still fine.
        self.led.append("verdict", {"e\u0301": 2})

    def test_prototype_pollution_keys_rejected(self):
        for payload in ({"__proto__": {"x": 1}},
                        {"constructor": {"prototype": {"x": 1}}},
                        {"a": {"prototype": 1}}):
            with self.assertRaises(ValueError):
                self.led.append("verdict", payload)

    def test_cli_clean_neutralises_bidi_and_c1(self):
        cleaned = _clean("file\u202egnp.exe\x85\x1b[31m")
        self.assertNotIn("\u202e", cleaned)
        self.assertNotIn("\x85", cleaned)
        self.assertNotIn("\x1b", cleaned)

    def test_idem_replay_deeply_nested_stored_payload_clean_refusal(self):
        self.led.append("verdict", {"x": 1}, idempotency_key="deep1")
        self.led.close()
        conn = sqlite3.connect(self.db)
        conn.execute("UPDATE entries SET payload=? WHERE idem_key='deep1'",
                     ("[" * 100000 + "]" * 100000,))
        conn.commit()
        conn.close()
        self.led = Ledger(self.db, key="k" * 40)
        with self.assertRaises(ValueError):  # not RecursionError
            self.led.append("verdict", {"x": 1}, idempotency_key="deep1")
        ok, _ = self.led.verify()
        self.assertFalse(ok)

    def test_foreign_db_not_wal_mutated_before_refusal(self):
        foreign = os.path.join(self.dir, "foreign.db")
        conn = sqlite3.connect(foreign)
        conn.execute("CREATE TABLE t(x)")
        conn.execute("INSERT INTO t VALUES(1)")
        conn.commit()
        conn.close()
        with self.assertRaises(ValueError):
            Ledger(foreign, key="k" * 40)
        conn = sqlite3.connect(foreign)
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        conn.close()
        self.assertNotEqual(mode, "wal")
        self.assertFalse(os.path.exists(foreign + "-wal"))


if __name__ == "__main__":
    unittest.main()

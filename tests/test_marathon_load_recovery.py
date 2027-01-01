# Copyright (c) 2027 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
"""Second-wave marathon: load / recovery.

Restart persistence, DB corruption, large-ledger verify/export,
fork/rollback anchoring via tip, concurrent export+append,
clock skew, disk-full simulation (PRAGMA max_page_count).
Each test pins a break found against the previous build.
"""
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import witnesr.ledger as ledger_mod
import witnesr.cli as cli_mod
from witnesr import Ledger, verify_pack, generate_keypair

KEY = "test-key-123456"


def tmpdb():
    return os.path.join(tempfile.mkdtemp(), "w.db")


class LoadRecovery(unittest.TestCase):
    def setUp(self):
        self.db = tmpdb()
        self.led = Ledger(self.db, key=KEY)

    def tearDown(self):
        try:
            self.led.close()
        except Exception:
            pass

    # --- restart persistence ---

    def test_restart_continues_chain_and_anchor_catches_wal_less_copy(self):
        for i in range(5):
            self.led.append("v", {"i": i}, "job")
        tip = self.led.tip()
        self.led.close()
        self.led = Ledger(self.db, key=KEY)
        self.assertEqual(self.led.append("v", {"i": 5}, "job")["seq"], 6)
        self.assertTrue(self.led.verify(
            expected_count=6)[0])
        # Copying only the .db while entries sit in the WAL is a
        # rollback; the pinned tip/count must catch it.
        db2 = tmpdb()
        led2 = Ledger(db2, key=KEY)
        for i in range(50):
            led2.append("v", {"i": i, "b": "x" * 2000}, "job")
        anchor = led2.tip()
        copy = db2 + ".copy"
        shutil.copy(db2, copy)  # no -wal sidecar
        rolled = Ledger(copy, key=KEY)
        self.assertFalse(rolled.verify(
            expected_tip_hash=anchor["tip_hash"],
            expected_count=anchor["entry_count"])[0])
        rolled.close(); led2.close()

    # --- large ledger: streaming, export cap, idem cost ---

    def test_tip_verify_replay_export_do_not_load_all_entries(self):
        # Break: tip()/verify()/replay()/export_pack() materialised
        # every parsed payload; tip on a large ledger needed the
        # whole ledger in RAM. They must stream now.
        for i in range(300):
            self.led.append("v", {"i": i, "b": "x" * 500},
                            "alice" if i % 2 else "bob")
        with patch.object(Ledger, "entries",
                          side_effect=AssertionError("load-all used")):
            self.assertEqual(self.led.tip()["entry_count"], 300)
            self.assertTrue(self.led.verify()[0])
            self.assertEqual(len(self.led.replay("alice")), 150)
            pack = self.led.export_pack("alice")
        self.assertEqual(pack["entry_count"], 150)
        self.assertTrue(verify_pack(pack, key=KEY)[0])

    def test_large_ledger_round_trip(self):
        start = time.time()
        for i in range(5000):
            self.led.append("v", {"i": i}, "job")
        self.assertLess(time.time() - start, 30)
        self.assertTrue(self.led.verify()[0])
        pack = self.led.export_pack()
        self.assertEqual(pack["entry_count"], 5000)
        self.assertTrue(verify_pack(pack, key=KEY)[0])
        self.assertEqual(self.led.tip()["last_seq"], 5000)

    def test_export_refuses_unverifiable_oversize_pack(self):
        # Break: a >MAX_ENTRIES ledger exported happily and the
        # pack only failed later in the verifier's hands.
        for i in range(6):
            self.led.append("v", {"i": i}, "job")
        with patch.object(ledger_mod, "MAX_ENTRIES", 5):
            with self.assertRaises(ValueError):
                self.led.export_pack()
            # A per-contract slice under the cap still exports.
            self.led.append("v", {"i": 99}, "other")
            self.assertEqual(
                self.led.export_pack("other")["entry_count"], 1)

    def test_cli_export_refuses_pack_verify_pack_would_reject(self):
        self.led.append("v", {"b": "x" * 5000}, "job")
        pack = self.led.export_pack()
        out = os.path.join(tempfile.mkdtemp(), "pack.json")
        with patch.object(cli_mod, "MAX_PACK_BYTES", 1024):
            with self.assertRaises(ValueError):
                cli_mod._write_pack(out, pack, db_path=self.db)
        self.assertFalse(os.path.exists(out))

    def test_idempotent_replay_is_constant_time(self):
        # Break: every idempotent replay re-verified the whole
        # chain under the write lock (a retry storm against a
        # 100k-entry Ed25519 ledger blocked appends for ~a minute
        # per replay). Entry + predecessor authentication suffices.
        for i in range(200):
            self.led.append("v", {"i": i}, "job")
        first = self.led.append("v", {"i": "x"}, "job",
                                idempotency_key="k")
        with patch.object(Ledger, "_entries_locked",
                          side_effect=AssertionError("full scan used")):
            again = self.led.append("v", {"i": "x"}, "job",
                                    idempotency_key="k")
        self.assertEqual(again["seq"], first["seq"])
        self.assertEqual(len(self.led.entries()), 201)

    def test_idempotent_replay_tampered_predecessor_refused(self):
        self.led.append("v", {"i": 0}, "job")
        self.led.append("v", {"i": 1}, "job", idempotency_key="k")
        c = sqlite3.connect(self.db)
        c.execute("UPDATE entries SET payload = '{\"i\":999}' WHERE seq = 1")
        c.commit(); c.close()
        with self.assertRaises(ValueError):
            Ledger(self.db, key=KEY).append(
                "v", {"i": 1}, "job", idempotency_key="k")

    # --- fork / rollback anchoring via tip ---

    def test_fork_same_count_caught_by_tip_pin(self):
        for i in range(5):
            self.led.append("v", {"i": i}, "job")
        self.led.close()
        fork_db = self.db + ".fork"
        shutil.copy(self.db, fork_db)
        self.led = Ledger(self.db, key=KEY)
        self.led.append("v", {"i": "honest"}, "job")
        honest = self.led.tip()
        fork = Ledger(fork_db, key=KEY)
        fork.append("v", {"i": "forked"}, "job")
        # Same count, internally valid -- only the tip pin catches it.
        self.assertTrue(fork.verify()[0])
        self.assertFalse(fork.verify(
            expected_tip_hash=honest["tip_hash"],
            expected_count=honest["entry_count"])[0])
        fork.close()

    def test_rollback_and_stale_pack_caught_by_anchor(self):
        for i in range(5):
            self.led.append("v", {"i": i}, "job")
        stale_pack = self.led.export_pack()
        for i in range(5, 8):
            self.led.append("v", {"i": i}, "job")
        anchor = self.led.tip()
        self.assertFalse(verify_pack(
            stale_pack, key=KEY, expected_tip_hash=anchor["tip_hash"])[0])
        self.assertFalse(verify_pack(
            stale_pack, key=KEY, min_last_seq=anchor["last_seq"])[0])
        # Tail truncation of the DB itself, pinned by tip+count.
        c = sqlite3.connect(self.db)
        c.execute("DELETE FROM entries WHERE seq > 5")
        c.commit(); c.close()
        self.assertFalse(Ledger(self.db, key=KEY).verify(
            expected_tip_hash=anchor["tip_hash"],
            expected_count=anchor["entry_count"])[0])

    # --- concurrent export + append ---

    def test_concurrent_export_append_and_second_writer(self):
        for i in range(50):
            self.led.append("v", {"i": i}, "job")
        errors = []

        def append_range(led, base, n):
            try:
                for i in range(n):
                    led.append("v", {"i": base + i}, "job")
            except Exception as e:  # noqa: BLE001
                errors.append(repr(e))

        def export_loop():
            try:
                for _ in range(30):
                    pack = self.led.export_pack()
                    ok, problems = verify_pack(pack, key=KEY)
                    if not ok:
                        errors.append(str(problems))
            except Exception as e:  # noqa: BLE001
                errors.append(repr(e))

        other = Ledger(self.db, key=KEY)
        threads = [threading.Thread(target=append_range,
                                     args=(self.led, 1000, 100)),
                   threading.Thread(target=append_range,
                                     args=(other, 2000, 100)),
                   threading.Thread(target=export_loop),
                   threading.Thread(target=export_loop)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertTrue(self.led.verify()[0])
        self.assertEqual(self.led.tip()["entry_count"], 250)
        other.close()

    # --- disk full ---

    def test_disk_full_append_rolls_back_and_retry_succeeds(self):
        self.led.append("v", {"i": 0}, "job")
        self.led.db.execute("PRAGMA max_page_count = 10")
        with self.assertRaises(sqlite3.OperationalError):
            for i in range(200):
                self.led.append("v", {"b": "x" * 60000, "i": i}, "job",
                                idempotency_key=f"full-{i}")
        # No partial entry, chain intact.
        self.assertTrue(self.led.verify()[0])
        count = self.led.tip()["entry_count"]
        self.led.db.execute("PRAGMA max_page_count = 1073741823")
        # Retrying the failed append with its idempotency key is
        # safe: exactly one new entry, chain still valid.
        entry = self.led.append("v", {"i": "retry"}, "job",
                                idempotency_key="after-full")
        again = self.led.append("v", {"i": "retry"}, "job",
                                idempotency_key="after-full")
        self.assertEqual(entry["seq"], again["seq"])
        self.assertEqual(self.led.tip()["entry_count"], count + 1)
        self.assertTrue(self.led.verify()[0])

    # --- DB corruption ---

    def test_corrupt_and_truncated_db_clean_error(self):
        garbage = tmpdb()
        with open(garbage, "wb") as fh:
            fh.write(b"NOTADB" * 1000)
        with self.assertRaises(sqlite3.DatabaseError):
            Ledger(garbage, key=KEY)
        with self.assertRaises(sqlite3.DatabaseError):
            Ledger(garbage, key=KEY, read_only=True)
        for i in range(20):
            self.led.append("v", {"b": "x" * 5000, "i": i}, "job")
        self.led.close()
        size = os.path.getsize(self.db)
        os.truncate(self.db, size // 2)
        for suffix in ("-wal", "-shm"):
            try:
                os.unlink(self.db + suffix)
            except OSError:
                pass
        with self.assertRaises(sqlite3.DatabaseError):
            Ledger(self.db, key=KEY)
        self.led = Ledger(tmpdb(), key=KEY)

    # --- clock skew ---

    def test_clock_skew_future_entry_then_normal_appends(self):
        self.led.append("v", {"i": 1}, "job", ts=time.time() + 299)
        # Issuer clock was ahead; honest appends at real now must
        # not be rejected as walk-back, and the pack must verify
        # (exported_at clamped to the newest entry, not predating it).
        self.led.append("v", {"i": 2}, "job")
        self.assertTrue(self.led.verify()[0])
        pack = self.led.export_pack()
        self.assertGreaterEqual(
            pack["exported_at"],
            max(e["ts"] for e in pack["entries"]) - 300)
        self.assertTrue(verify_pack(pack, key=KEY)[0])

    def test_verify_rejects_entry_beyond_future_skew(self):
        # A verifier whose clock is behind must not accept entries
        # stamped beyond the tolerated skew.
        self.led.append("v", {"i": 1}, "job")
        entries = self.led.entries()
        entries[0]["ts"] = time.time() + 3600
        self.assertFalse(self.led.verify(entries)[0])


if __name__ == "__main__":
    unittest.main()

# Copyright (c) 2027 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
"""Full-suite test 1 Jan 2027 regression tests."""
import copy, os, stat, sys, tempfile, time, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from witnesr import Ledger, verify_pack, generate_keypair

class FullTest(unittest.TestCase):
    def setUp(self):
        self.db = os.path.join(tempfile.mkdtemp(), "w.db")
        self.priv, self.pub = generate_keypair()
        self.led = Ledger(self.db, private_key=self.priv)
        self.led.append("verdict", {"result": "FALSE"}, "job-1")
    def test_unsigned_pack_metadata_now_signed(self):
        p = self.led.export_pack("job-1")
        for k, v in (("issuer", "Evil"), ("chain_valid_at_export", False),
                     ("exported_at", 0)):
            q = copy.deepcopy(p); q[k] = v
            self.assertFalse(verify_pack(q, public_key=self.pub)[0], k)
    def test_idem_collision_different_verdict_rejected(self):
        self.led.append("verdict", {"r": 1}, "job-1", idempotency_key="k")
        with self.assertRaises(ValueError):
            self.led.append("verdict", {"r": 2}, "job-1", idempotency_key="k")
        with self.assertRaises(ValueError):
            self.led.append("verdict", {"r": 1}, "job-1",
                            idempotency_key="x" * 1000)
    def test_backdated_append_rejected(self):
        with self.assertRaises(ValueError):
            self.led.append("verdict", {"r": 2}, "job-1", ts=1000000000)
        self.assertTrue(self.led.verify()[0])
    def test_non_string_payload_keys_rejected(self):
        with self.assertRaises(ValueError):
            self.led.append("verdict", {1: "a", True: "b"}, "job-1")
    def test_verify_pack_malformed_entries_no_crash(self):
        self.assertFalse(verify_pack({"entries": 123},
                                     public_key=self.pub)[0])
    def test_wal_sidecars_owner_only(self):
        for suffix in ("", "-wal", "-shm"):
            path = self.db + suffix
            if os.path.exists(path):
                self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600,
                                 path)
if __name__ == "__main__":
    unittest.main()

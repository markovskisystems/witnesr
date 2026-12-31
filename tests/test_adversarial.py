import copy, json, os, sqlite3, stat, sys, tempfile, threading, time, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from witnesr import Ledger, verify_pack, generate_keypair

class Ed25519Tests(unittest.TestCase):
    def setUp(self):
        self.db = os.path.join(tempfile.mkdtemp(), "w.db")
        self.priv, self.pub = generate_keypair()
        self.led = Ledger(self.db, private_key=self.priv)
        for i in range(3):
            self.led.append("verdict", {"result": "VERIFIED", "i": i}, "job-1")
    def test_pack_verifies_with_public_key_only(self):
        pack = self.led.export_pack("job-1")
        self.assertTrue(verify_pack(pack, public_key=self.pub)[0])
        self.assertTrue(verify_pack(pack)[0])  # embedded pubkey
    def test_wrong_public_key_and_forged_pack_fail(self):
        pack = self.led.export_pack("job-1")
        _, other_pub = generate_keypair()
        self.assertFalse(verify_pack(pack, public_key=other_pub)[0])
        forged = copy.deepcopy(pack)
        forged["entries"][0]["payload"]["result"] = "FALSE"
        self.assertFalse(verify_pack(forged, public_key=self.pub)[0])
        # attacker re-signs whole pack with own key, swaps embedded pubkey:
        atk_priv, atk_pub = generate_keypair()
        atk = Ledger(os.path.join(tempfile.mkdtemp(), "a.db"), private_key=atk_priv)
        for i in range(3):
            atk.append("verdict", {"result": "FALSE", "i": i}, "job-1")
        evil = atk.export_pack("job-1")
        self.assertTrue(verify_pack(evil)[0])  # internally consistent…
        self.assertFalse(verify_pack(evil, public_key=self.pub)[0])  # …not ours
    def test_hmac_key_cannot_verify_ed25519_pack(self):
        pack = self.led.export_pack("job-1")
        self.assertFalse(verify_pack(pack, key="test-key-long")[0])

class AdversarialTests(unittest.TestCase):
    def setUp(self):
        self.db = os.path.join(tempfile.mkdtemp(), "w.db")
        self.priv, self.pub = generate_keypair()
        self.led = Ledger(self.db, private_key=self.priv)
        for i in range(4):
            self.led.append("verdict", {"result": "VERIFIED", "i": i}, "job-1")
    def test_truncation_and_reorder_detected(self):
        pack = self.led.export_pack()
        t = copy.deepcopy(pack); t["entries"] = t["entries"][:-1]
        self.assertFalse(verify_pack(t, public_key=self.pub)[0])
        r = copy.deepcopy(pack); r["entries"][1], r["entries"][2] = \
            r["entries"][2], r["entries"][1]
        self.assertFalse(verify_pack(r, public_key=self.pub)[0])
        d = copy.deepcopy(pack); d["entries"].append(d["entries"][-1])
        self.assertFalse(verify_pack(d, public_key=self.pub)[0])
    def test_seq_gap_and_ts_tamper_detected(self):
        c = sqlite3.connect(self.db)
        c.execute("DELETE FROM entries WHERE seq=2"); c.commit(); c.close()
        self.assertFalse(Ledger(self.db, private_key=self.priv).verify()[0])
        db2 = os.path.join(tempfile.mkdtemp(), "w.db")
        led = Ledger(db2, private_key=self.priv); led.append("v", {"a": 1})
        c = sqlite3.connect(db2)
        c.execute("UPDATE entries SET ts=ts-99999"); c.commit(); c.close()
        self.assertFalse(Ledger(db2, private_key=self.priv).verify()[0])
    def test_guards(self):
        with self.assertRaises(ValueError):
            self.led.append("verdict", {"x": "y" * 70000})
        with self.assertRaises(ValueError):
            self.led.append("verdict", {"x": 1}, ts=time.time() + 99999)
        with self.assertRaises(ValueError):
            self.led.append("", {"x": 1})
        with self.assertRaises((ValueError, TypeError)):
            self.led.append("verdict", {"x": float("nan")})
        with self.assertRaises(ValueError):
            Ledger(os.path.join(tempfile.mkdtemp(), "x.db"), key="short")
    def test_idempotent_replay_no_duplicate(self):
        a = self.led.append("verdict", {"r": 1}, "job-1", idempotency_key="k1")
        b = self.led.append("verdict", {"r": 1}, "job-1", idempotency_key="k1")
        self.assertEqual(a["seq"], b["seq"])
        self.assertTrue(self.led.verify()[0])
    def test_concurrent_append_race(self):
        db = os.path.join(tempfile.mkdtemp(), "w.db")
        led = Ledger(db, private_key=self.priv)
        errs = []
        def work(n):
            try:
                for i in range(25):
                    led.append("verdict", {"n": n, "i": i}, "job-1")
            except Exception as e:
                errs.append(e)
        ts = [threading.Thread(target=work, args=(n,)) for n in range(8)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(errs, [])
        es = led.entries()
        self.assertEqual(len(es), 200)
        self.assertEqual([e["seq"] for e in es], list(range(1, 201)))
        self.assertTrue(led.verify()[0], led.verify()[1])
    def test_malformed_pack_and_entries(self):
        self.assertFalse(verify_pack("nope", public_key=self.pub)[0])
        self.assertFalse(verify_pack({"entries": [{"seq": "x"}]},
                                     public_key=self.pub)[0])
        self.assertFalse(verify_pack({"entries": "x"},
                                     public_key=self.pub)[0])
    def test_db_permissions_600(self):
        self.assertEqual(stat.S_IMODE(os.stat(self.db).st_mode), 0o600)

if __name__ == "__main__":
    unittest.main()

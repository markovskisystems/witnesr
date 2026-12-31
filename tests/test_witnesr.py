import copy, json, os, sqlite3, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from witnesr import Ledger, verify_pack

class WitnesrTests(unittest.TestCase):
    def setUp(self):
        self.db = os.path.join(tempfile.mkdtemp(), "w.db")
        self.led = Ledger(self.db, "test-key")
    def seed(self, n=3):
        for i in range(n):
            self.led.append("verdict", {"result": "VERIFIED", "i": i}, "job-1")
    def test_empty_ledger_verifies(self):
        self.assertEqual(self.led.verify(), (True, []))
        self.assertEqual(self.led.replay("job-1"), [])
    def test_chain_integrity(self):
        self.seed(5)
        ok, problems = self.led.verify()
        self.assertTrue(ok, problems)
        es = self.led.entries()
        self.assertEqual([e["seq"] for e in es], [1, 2, 3, 4, 5])
        for a, b in zip(es, es[1:]):
            self.assertEqual(b["prev_hash"], a["hash"])
    def test_tamper_payload_detected(self):
        self.seed()
        c = sqlite3.connect(self.db)
        c.execute("UPDATE entries SET payload=? WHERE seq=2",
                  (json.dumps({"result": "FALSE", "i": 1}),)); c.commit(); c.close()
        ok, problems = Ledger(self.db, "test-key").verify()
        self.assertFalse(ok); self.assertTrue(any("seq 2" in p for p in problems))
    def test_tamper_delete_detected(self):
        self.seed()
        c = sqlite3.connect(self.db)
        c.execute("DELETE FROM entries WHERE seq=2"); c.commit(); c.close()
        self.assertFalse(Ledger(self.db, "test-key").verify()[0])
    def test_wrong_key_fails(self):
        self.seed()
        ok, problems = Ledger(self.db, "wrong-key").verify()
        self.assertFalse(ok); self.assertTrue(any("signature" in p for p in problems))
    def test_replay_order_and_filter(self):
        self.led.append("contract", {"intent": "a"}, "job-1")
        self.led.append("verdict", {"result": "FALSE"}, "job-2")
        self.led.append("verdict", {"result": "VERIFIED"}, "job-1")
        tl = self.led.replay("job-1")
        self.assertEqual([e["kind"] for e in tl], ["contract", "verdict"])
        self.assertLess(tl[0]["seq"], tl[1]["seq"])
    def test_pack_verify_and_tamper(self):
        self.seed()
        pack = self.led.export_pack("job-1")
        self.assertTrue(verify_pack(pack, "test-key")[0])
        bad = copy.deepcopy(pack); bad["entries"][0]["payload"]["result"] = "FALSE"
        self.assertFalse(verify_pack(bad, "test-key")[0])
        bad2 = copy.deepcopy(pack); bad2["entries"] = bad2["entries"][:-1]
        self.assertFalse(verify_pack(bad2, "test-key")[0])
        self.assertFalse(verify_pack(pack, "wrong-key")[0])
    def test_payload_must_be_object(self):
        with self.assertRaises(TypeError):
            self.led.append("verdict", ["not", "a", "dict"])
    def test_key_required(self):
        os.environ.pop("WITNESR_KEY", None)
        with self.assertRaises(ValueError):
            Ledger(os.path.join(tempfile.mkdtemp(), "x.db"))

if __name__ == "__main__":
    unittest.main()

# Copyright (c) 2027 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
"""Adversarial marathon 1 Jan 2027 regression tests."""
import base64, copy, json, os, sqlite3, stat, subprocess, sys, tempfile
import threading, time, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from witnesr import Ledger, verify_pack, generate_keypair
from witnesr.ledger import Signer, canonical, entry_hash, GENESIS, _pack_core

def tmpdb():
    return os.path.join(tempfile.mkdtemp(), "w.db")

class Marathon(unittest.TestCase):
    def setUp(self):
        self.db = tmpdb()
        self.priv, self.pub = generate_keypair()
        self.led = Ledger(self.db, private_key=self.priv)

    def test_int_ts_does_not_poison_chain(self):
        self.led.append("v", {"a": 1}, ts=int(time.time()))
        self.assertTrue(self.led.verify()[0], self.led.verify()[1])

    def test_tuple_payload_idempotent_replay(self):
        a = self.led.append("v", {"x": (1, 2)}, "c", idempotency_key="k")
        b = self.led.append("v", {"x": (1, 2)}, "c", idempotency_key="k")
        self.assertEqual(a["seq"], b["seq"])
        self.assertEqual(b["payload"], {"x": [1, 2]})

    def test_partial_pack_middle_splice_rejected(self):
        for i in range(9):
            self.led.append("v", {"r": i}, "job" if i % 4 == 0 else "x")
        pack = self.led.export_pack("job")  # seqs 1, 5, 9
        other = Ledger(tmpdb(), private_key=self.priv)  # same key, other DB
        for i in range(6):
            other.append("v", {"r": "f"}, "x")
        spliced = other.append("v", {"r": "SPLICED"}, "job")  # seq 7
        q = copy.deepcopy(pack); q["entries"][1] = spliced
        self.assertFalse(verify_pack(q, public_key=self.pub)[0])

    def test_extra_unsigned_fields_rejected(self):
        self.led.append("v", {"r": 1}, "job")
        p = self.led.export_pack("job"); p["verdict"] = "VERIFIED"
        self.assertFalse(verify_pack(p, public_key=self.pub)[0])
        p = self.led.export_pack("job"); p["entries"][0]["admin"] = True
        self.assertFalse(verify_pack(p, public_key=self.pub)[0])

    def test_malformed_pack_never_crashes(self):
        self.led.append("v", {"r": 1}, "job")
        p = self.led.export_pack()
        for k, v in (("exported_at", float("nan")), ("exported_at", {}),
                     ("entry_count", "1"), ("tip_hash", 123),
                     ("pack_version", 999), ("pack_version", 3.0),
                     ("entries_digest", 42), ("sig_alg", None)):
            q = copy.deepcopy(p); q[k] = v
            self.assertFalse(verify_pack(q, public_key=self.pub)[0], k)
        self.assertFalse(verify_pack(p, public_key="!!!")[0])
        self.assertFalse(verify_pack(p, key="x")[0])
        self.assertFalse(verify_pack(p, public_key=self.pub,
                                     key="hmac-key-long")[0])

    def test_zero_public_key_forgery_rejected(self):
        zero_pub = base64.b64encode(bytes(32)).decode()
        zero_sig = "ed25519:" + base64.b64encode(bytes(64)).decode()
        with self.assertRaises(ValueError):
            Signer(public_key=zero_pub)
        ts = time.time()
        h = entry_hash(GENESIS, 1, ts, "verdict", "job", {"r": "FORGED"})
        pack = {"pack_version": 2, "issuer": "x", "exported_at": ts,
                "contract_id": None, "sig_alg": "ed25519",
                "public_key": zero_pub, "entry_count": 1, "first_seq": 1,
                "last_seq": 1, "tip_hash": h, "chain_valid_at_export": True,
                "entries": [{"seq": 1, "ts": ts, "kind": "verdict",
                             "contract_id": "job", "payload": {"r": "FORGED"},
                             "prev_hash": GENESIS, "hash": h,
                             "signature": zero_sig}],
                "pack_signature": zero_sig}
        self.assertFalse(verify_pack(pack)[0])

    def test_ambiguous_credentials_rejected(self):
        _, other_pub = generate_keypair()
        with self.assertRaises(ValueError):
            Ledger(tmpdb(), private_key=self.priv, public_key=other_pub)
        with self.assertRaises(ValueError):
            Signer(key="hmac-key-long", private_key=self.priv)

    def test_replay_refuses_tampered_db(self):
        self.led.append("v", {"r": "FALSE"}, "job")
        c = sqlite3.connect(self.db)
        c.execute("UPDATE entries SET payload=?",
                  (json.dumps({"r": "VERIFIED"}),)); c.commit(); c.close()
        with self.assertRaises(ValueError):
            Ledger(self.db, private_key=self.priv).replay("job")

    def test_idem_replay_of_tampered_original_rejected(self):
        self.led.append("v", {"r": "FALSE"}, "job", idempotency_key="k")
        c = sqlite3.connect(self.db)
        c.execute("UPDATE entries SET payload=?",
                  (json.dumps({"r": "VERIFIED"}),)); c.commit(); c.close()
        with self.assertRaises(ValueError):
            Ledger(self.db, private_key=self.priv).append(
                "v", {"r": "VERIFIED"}, "job", idempotency_key="k")

    def test_control_and_surrogate_text_rejected_cleanly(self):
        for kind, payload, contract in (
                ("v\nINJECTED", {"x": 1}, "job"),
                ("v\u202eevil", {"x": 1}, "job"),
                ("v", {"x": "\ud800"}, "job"),
                ("v", {"x": 1}, "")):
            with self.assertRaises(ValueError):
                self.led.append(kind, payload, contract)
        self.assertTrue(self.led.verify()[0])

    def test_b64_pad_bit_malleability_rejected(self):
        self.led.append("v", {"r": 1}, "job")
        p = self.led.export_pack()
        sig = p["entries"][0]["signature"][8:]
        alpha = ("ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                 "abcdefghijklmnopqrstuvwxyz0123456789+/")
        s = sig.rstrip("=")
        variant = s[:-1] + alpha[alpha.index(s[-1]) ^ 1] + "=" * (len(sig) - len(s))
        self.assertEqual(base64.b64decode(variant), base64.b64decode(sig))
        q = copy.deepcopy(p); q["entries"][0]["signature"] = "ed25519:" + variant
        self.assertFalse(verify_pack(q, public_key=self.pub)[0])

    def test_pinned_tip_catches_rollback_and_stale_pack(self):
        for i in range(3):
            self.led.append("v", {"i": i}, "job")
        tip = self.led.entries()[-1]["hash"]
        old_pack = self.led.export_pack()
        self.led.append("v", {"i": 3}, "job")
        new_tip = self.led.entries()[-1]["hash"]
        self.assertFalse(verify_pack(old_pack, public_key=self.pub,
                                     expected_tip_hash=new_tip)[0])
        self.assertFalse(verify_pack(old_pack, public_key=self.pub,
                                     min_last_seq=4)[0])
        c = sqlite3.connect(self.db)
        c.execute("DELETE FROM entries WHERE seq=4"); c.commit(); c.close()
        led2 = Ledger(self.db, private_key=self.priv)
        self.assertTrue(led2.verify()[0])  # undetectable unanchored…
        self.assertFalse(led2.verify(expected_tip_hash=new_tip)[0])  # …pinned: caught
        self.assertEqual(tip, led2.entries()[-1]["hash"])

    def test_future_dated_signed_entry_rejected(self):
        ts = time.time() + 10 * 365 * 86400
        h = entry_hash(GENESIS, 1, ts, "v", "job", {"r": 1})
        e = {"seq": 1, "ts": ts, "kind": "v", "contract_id": "job",
             "payload": {"r": 1}, "prev_hash": GENESIS, "hash": h,
             "signature": self.led.signer.sign(h)}
        from witnesr import verify_entries
        self.assertFalse(verify_entries([e], public_key=self.pub)[0])

    def test_concurrent_readers_and_writer(self):
        errs = []
        def writer():
            try:
                for i in range(60):
                    self.led.append("v", {"i": i}, "job")
            except Exception as e:
                errs.append(e)
        def reader():
            try:
                for _ in range(60):
                    self.led.verify(); self.led.export_pack("job")
                    self.led.entries()
            except Exception as e:
                errs.append(e)
        ths = [threading.Thread(target=writer)] + \
              [threading.Thread(target=reader) for _ in range(3)]
        [t.start() for t in ths]; [t.join() for t in ths]
        self.assertEqual(errs, [])
        self.assertTrue(self.led.verify()[0])

    def test_legacy_v2_full_pack_ok_partial_rejected(self):
        for i in range(3):
            self.led.append("v", {"i": i}, "job")
        for contract in (None, "job"):
            pack = self.led.export_pack(contract)
            pack["pack_version"] = 2
            del pack["entries_digest"]
            pack["pack_signature"] = self.led.signer.sign(
                canonical(_pack_core(pack)))
            ok = verify_pack(pack, public_key=self.pub)[0]
            self.assertEqual(ok, contract is None, contract)

    def test_cli_hardening(self):
        env = dict(os.environ, WITNESR_PRIVATE_KEY=self.priv,
                   PYTHONPATH=os.path.join(os.path.dirname(__file__), "..")
                   + os.pathsep + os.environ.get("PYTHONPATH", ""))
        def cli(*args):
            r = subprocess.run([sys.executable, "-m", "witnesr.cli", *args],
                               capture_output=True, text=True, env=env,
                               timeout=30)
            return r.returncode, r.stdout + r.stderr
        db = tmpdb()
        self.assertEqual(cli("--db", db, "append", '{"x":NaN}')[0], 2)
        self.assertEqual(cli("--db", db, "append",
                             '{"x":1,"x":2}')[0], 2)  # duplicate keys
        self.assertNotIn("Traceback", cli("--db", db, "append", "{oops")[1])
        self.assertEqual(cli("--db", db, "append", "--contract-id", "job",
                             '{"r":"FALSE"}')[0], 0)
        # attacker pack + only our private key in env: must not be VALID
        atk_priv, _ = generate_keypair()
        atk = Ledger(tmpdb(), private_key=atk_priv)
        atk.append("v", {"r": "evil"}, "job")
        d = tempfile.mkdtemp(); apack = os.path.join(d, "atk.json")
        json.dump(atk.export_pack(), open(apack, "w"))
        rc, out = cli("verify-pack", apack)
        self.assertEqual(rc, 1, out)
        # export refuses symlink, writes 0600
        victim = os.path.join(d, "victim"); open(victim, "w").write("KEEP")
        link = os.path.join(d, "link.json"); os.symlink(victim, link)
        self.assertEqual(cli("--db", db, "export", "--out", link)[0], 2)
        self.assertEqual(open(victim).read(), "KEEP")
        out_path = os.path.join(d, "pack.json")
        self.assertEqual(cli("--db", db, "export", "--out", out_path)[0], 0)
        self.assertEqual(stat.S_IMODE(os.stat(out_path).st_mode), 0o600)
        # tampered DB: CLI replay refuses
        c = sqlite3.connect(db)
        c.execute("UPDATE entries SET payload=?",
                  (json.dumps({"r": "VERIFIED"}),)); c.commit(); c.close()
        rc, out = cli("--db", db, "replay", "job")
        self.assertEqual(rc, 2, out)
        self.assertNotIn("VERIFIED", out)

if __name__ == "__main__":
    unittest.main()

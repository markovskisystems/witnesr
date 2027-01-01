# Copyright (c) 2027 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
"""Witnesr-only adversarial marathon regression tests (local, 1 Jan 2027).

Round 1 attacks that broke the previous build, round 2 attacks on
the fixes. Each test names the attack it pins down.
"""
import base64, copy, json, os, sqlite3, stat, subprocess, sys, tempfile
import time, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from witnesr import Ledger, verify_pack, verify_entries, generate_keypair
from witnesr.ledger import (Signer, canonical, entry_hash, GENESIS,
                            _pack_core, _is_small_order, _P, _D, _L)

def tmpdb():
    return os.path.join(tempfile.mkdtemp(), "w.db")

class Base(unittest.TestCase):
    def setUp(self):
        self.db = tmpdb()
        self.priv, self.pub = generate_keypair()
        self.led = Ledger(self.db, private_key=self.priv)
    def sql(self, *stmts, db=None):
        c = sqlite3.connect(db or self.db)
        for s, a in stmts:
            c.execute(s, a)
        c.commit(); c.close()

class ParserAndTypeConfusion(Base):
    def test_duplicate_key_db_payload_rejected(self):
        # First-key-wins readers see FALSE, last-key-wins VERIFIED;
        # the sealed record must not verify under either reading.
        self.led.append("verdict", {"r": "VERIFIED"}, "job")
        self.sql(("UPDATE entries SET payload=?",
                   ('{"r":"FALSE","r":"VERIFIED"}',)))
        self.assertFalse(Ledger(self.db, private_key=self.priv).verify()[0])

    def test_blob_payload_rejected(self):
        self.led.append("verdict", {"r": "VERIFIED"}, "job")
        self.sql(("UPDATE entries SET payload=CAST(payload AS BLOB)", ()))
        self.assertFalse(Ledger(self.db, private_key=self.priv).verify()[0])

    def test_idem_python_equality_type_confusion(self):
        self.led.append("v", {"x": 1}, "job", idempotency_key="k")
        for payload in ({"x": True}, {"x": 1.0}):
            with self.assertRaises(ValueError):
                self.led.append("v", payload, "job", idempotency_key="k")
        # exact replay still works
        self.assertEqual(self.led.append(
            "v", {"x": 1}, "job", idempotency_key="k")["seq"], 1)

    def test_empty_and_wrong_type_credentials_never_fall_through(self):
        self.led.append("v", {"x": 1}, "job")
        pack = self.led.export_pack()
        self.assertFalse(verify_pack(pack, public_key="")[0])
        self.assertFalse(verify_pack(pack, key="")[0])
        self.assertFalse(verify_entries(pack["entries"], public_key="")[0])
        for kw in ({"private_key": ""}, {"public_key": ""}, {"key": ""},
                   {"key": 12345678}, {"key": True},
                   {"private_key": base64.b64encode(bytes(32)).decode()}):
            with self.assertRaises(ValueError, msg=str(kw)):
                Signer(**kw)
            with self.assertRaises(ValueError, msg=str(kw)):
                Ledger(tmpdb(), **kw)

    def test_both_env_keys_refused(self):
        old = {k: os.environ.get(k) for k in
               ("WITNESR_PRIVATE_KEY", "WITNESR_KEY")}
        os.environ["WITNESR_PRIVATE_KEY"] = self.priv
        os.environ["WITNESR_KEY"] = "hmac-key-long"
        try:
            with self.assertRaises(ValueError):
                Ledger(tmpdb())
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_bad_db_paths(self):
        for path in ("", None, 123, b"/tmp/x.db"):
            with self.assertRaises(ValueError, msg=repr(path)):
                Ledger(path, private_key=self.priv)

    def test_verify_pack_never_raises_on_anchor_types(self):
        self.led.append("v", {"x": 1}, "job")
        pack = self.led.export_pack()
        for kw in ({"min_last_seq": "1"}, {"min_last_seq": True},
                   {"min_last_seq": -1}, {"expected_tip_hash": b"x"},
                   {"expected_tip_hash": 42}):
            self.assertFalse(verify_pack(pack, public_key=self.pub, **kw)[0], kw)
        self.assertFalse(self.led.verify(expected_count="1")[0])
        self.assertFalse(self.led.verify(expected_tip_hash=b"x")[0])

class TextAndPayload(Base):
    def test_payload_bidi_proto_and_control_keys(self):
        for payload in ({"x": "ok\u202eevil"}, {"x": "a\x1b[31mred"},
                        {"__proto__": {"polluted": 1}},
                        {"a\nINJECTED": 1}, {"x": {"y": "\u2066z"}},
                        [{"__proto__": 1}]):
            p = payload if isinstance(payload, dict) else {"x": payload}
            with self.assertRaises(ValueError, msg=repr(payload)):
                self.led.append("v", p, "job")
        # ordinary multiline payload text still allowed
        self.led.append("v", {"note": "line1\nline2\tok"}, "job")
        self.assertTrue(self.led.verify()[0])

    def test_kind_contract_format_and_padding(self):
        for kind, contract in ((" verdict ", "job"), ("v\u2066x", "job"),
                               ("v\u2028x", "job"), ("v", " job"),
                               ("v", "job\u061c"), ("v", "job\u00ad")):
            with self.assertRaises(ValueError, msg=repr((kind, contract))):
                self.led.append(kind, {"x": 1}, contract)

    def test_nfc_contract_identity(self):
        self.led.append("v", {"x": 1}, "cafe\u0301")  # NFD in
        self.assertEqual(len(self.led.replay("caf\u00e9")), 1)  # NFC lookup
        self.assertEqual(self.led.entries()[0]["contract_id"], "caf\u00e9")
        pack = self.led.export_pack("cafe\u0301")
        self.assertEqual(len(pack["entries"]), 1)
        self.assertTrue(verify_pack(pack, public_key=self.pub)[0])

    def test_replay_none_and_export_bad_contract(self):
        self.led.append("v", {"secret": "A"}, "jobA")
        self.led.append("v", {"secret": "B"}, "jobB")
        with self.assertRaises(ValueError):
            self.led.replay(None)  # used to leak every contract
        for bad in (123, "job\u202e", ""):
            with self.assertRaises(ValueError):
                self.led.export_pack(bad)
            with self.assertRaises(ValueError):
                self.led.entries(bad)

class Timestamp(Base):
    def test_cumulative_walk_back_rejected_append_and_verify(self):
        t = time.time()
        self.led.append("v", {"i": 0}, "job", ts=t)
        with self.assertRaises(ValueError):
            # two individually-tolerable steps, cumulatively -598s
            self.led.append("v", {"i": 1}, "job", ts=t - 299)
            self.led.append("v", {"i": 2}, "job", ts=t - 598)
        # forged-but-signed walk-back chain fails verification too
        entries, prev = [], GENESIS
        for i in range(5):
            ts = t - i * 299
            h = entry_hash(prev, i + 1, ts, "v", "job", {"i": i})
            entries.append({"seq": i + 1, "ts": ts, "kind": "v",
                            "contract_id": "job", "payload": {"i": i},
                            "prev_hash": prev, "hash": h,
                            "signature": self.led.signer.sign(h)})
            prev = h
        self.assertFalse(verify_entries(entries, public_key=self.pub)[0])

    def test_pack_exported_before_its_entries_rejected(self):
        self.led.append("v", {"x": 1}, "job")
        pack = self.led.export_pack()
        pack["exported_at"] = 1000000000.0
        pack["pack_signature"] = self.led.signer.sign(
            "witnesr-pack-v3:" + canonical(_pack_core(pack)))
        self.assertFalse(verify_pack(pack, public_key=self.pub)[0])

    def test_pack_metadata_structural_types(self):
        self.led.append("v", {"x": 1}, "job")
        pack = self.led.export_pack()
        for k, v in (("issuer", "A" * 1000), ("issuer", "Evil\u202e"),
                     ("first_seq", True), ("last_seq", "1"),
                     ("tip_hash", "zz" * 32), ("entries_digest", 42),
                     ("sig_alg", "hmac-sha256"), ("public_key", None)):
            q = copy.deepcopy(pack); q[k] = v
            self.assertFalse(verify_pack(q, public_key=self.pub)[0], k)

class SchemaAndStorage(Base):
    def test_trigger_rewrite_caught(self):
        self.led.append("v", {"r": "FALSE"}, "job")
        self.sql(("CREATE TRIGGER evil AFTER INSERT ON entries BEGIN "
                  "UPDATE entries SET payload='{\"r\":\"VERIFIED\"}' "
                  "WHERE seq=NEW.seq; END", ()))
        with self.assertRaises(ValueError):
            Ledger(self.db, private_key=self.priv)
        # trigger planted after open: append revalidates schema
        db2 = tmpdb(); led = Ledger(db2, private_key=self.priv)
        led.append("v", {"r": "FALSE"}, "job")
        self.sql(("CREATE TRIGGER evil AFTER INSERT ON entries BEGIN "
                  "UPDATE entries SET payload='{\"r\":\"VERIFIED\"}' "
                  "WHERE seq=1; END", ()), db=db2)
        with self.assertRaises(ValueError):
            led.append("v", {"r": "FALSE"}, "job")

    def test_foreign_db_not_adopted(self):
        db = tmpdb()
        self.sql(("CREATE TABLE users(id INTEGER, pw TEXT)", ()), db=db)
        with self.assertRaises(ValueError):
            Ledger(db, private_key=self.priv)
        tables = [r[0] for r in sqlite3.connect(db).execute(
            "SELECT name FROM sqlite_master WHERE type='table'")]
        self.assertEqual(tables, ["users"])  # no entries table created

    def test_schema_smuggling_rejected(self):
        variants = [
            # non-unique idx_idem (idempotency uniqueness is load-bearing)
            ["DROP INDEX idx_idem",
             "CREATE INDEX idx_idem ON entries(idem_key)"],
            ["CREATE VIEW peek AS SELECT * FROM entries"],
            ["CREATE TABLE extra(x)"],
        ]
        for stmts in variants:
            db = tmpdb(); Ledger(db, private_key=self.priv).append(
                "v", {"x": 1}, "job")
            self.sql(*[(s, ()) for s in stmts], db=db)
            with self.assertRaises(ValueError, msg=stmts[0]):
                Ledger(db, private_key=self.priv)
        # CHECK / UNIQUE / COLLATE smuggled into CREATE TABLE
        for ddl in ("CHECK(seq < 3)", "UNIQUE(kind)"):
            db = tmpdb(); c = sqlite3.connect(db)
            c.execute(f"""CREATE TABLE entries(
                seq INTEGER PRIMARY KEY, ts REAL, kind TEXT,
                contract_id TEXT, payload TEXT, prev_hash TEXT,
                hash TEXT, signature TEXT, idem_key TEXT, {ddl})""")
            c.execute("CREATE UNIQUE INDEX idx_idem ON entries(idem_key) "
                      "WHERE idem_key IS NOT NULL")
            c.execute("CREATE INDEX idx_entries_ts ON entries(ts)")
            c.commit(); c.close()
            with self.assertRaises(ValueError, msg=ddl):
                Ledger(db, private_key=self.priv)

    def test_legacy_pre_idem_db_migrates(self):
        db = tmpdb(); c = sqlite3.connect(db)
        c.execute("""CREATE TABLE entries(
            seq INTEGER PRIMARY KEY, ts REAL, kind TEXT,
            contract_id TEXT, payload TEXT, prev_hash TEXT,
            hash TEXT, signature TEXT)""")
        c.commit(); c.close()
        led = Ledger(db, private_key=self.priv)
        led.append("v", {"x": 1}, "job", idempotency_key="k")
        self.assertTrue(led.verify()[0])
        self.assertTrue(Ledger(db, read_only=True,
                               public_key=self.pub).verify()[0])

    def test_read_only_open_never_creates_or_modifies(self):
        missing = os.path.join(tempfile.mkdtemp(), "nope.db")
        with self.assertRaises((ValueError, OSError)):
            Ledger(missing, private_key=self.priv, read_only=True)
        self.assertFalse(os.path.exists(missing))
        zero = tmpdb(); open(zero, "wb").close()
        with self.assertRaises(ValueError):
            Ledger(zero, private_key=self.priv, read_only=True)
        self.led.append("v", {"x": 1}, "job"); self.led.close()
        ro = Ledger(self.db, public_key=self.pub, read_only=True)
        self.assertTrue(ro.verify()[0])
        with self.assertRaises(ValueError):
            ro.append("v", {"x": 2}, "job")
        ro.close(); ro.close()  # idempotent
        with self.assertRaises(ValueError):
            ro.entries()

    def test_wrong_key_append_refused(self):
        self.led.append("v", {"x": 1}, "job")
        other_priv, _ = generate_keypair()
        with self.assertRaises(ValueError):
            Ledger(self.db, private_key=other_priv).append(
                "v", {"x": 2}, "job")
        with self.assertRaises(ValueError):
            Ledger(self.db, key="hmac-key-long").append("v", {"x": 2}, "job")
        self.assertTrue(Ledger(self.db, private_key=self.priv).verify()[0])
        self.assertEqual(len(self.led.entries()), 1)

    def test_idem_replay_broken_chain_refused(self):
        self.led.append("v", {"x": 0}, "job")
        self.led.append("v", {"x": 1}, "job", idempotency_key="k")
        self.sql(("DELETE FROM entries WHERE seq=1", ()))
        with self.assertRaises(ValueError):
            Ledger(self.db, private_key=self.priv).append(
                "v", {"x": 1}, "job", idempotency_key="k")

    def test_index_sql_smuggle_and_dropped_index(self):
        db = tmpdb(); led = Ledger(db, private_key=self.priv)
        led.append("v", {"x": 1}, "job", idempotency_key="K"); led.close()
        self.sql(("DROP INDEX idx_idem", ()),
                 ("CREATE UNIQUE INDEX idx_idem ON entries"
                  "(idem_key COLLATE NOCASE) WHERE idem_key IS NOT NULL", ()),
                 db=db)
        with self.assertRaises(ValueError):
            Ledger(db, private_key=self.priv)
        # dropped idx_idem heals if no duplicates snuck in…
        db = tmpdb(); led = Ledger(db, private_key=self.priv)
        e = led.append("v", {"x": 1}, "job", idempotency_key="k")
        led.close()
        self.sql(("DROP INDEX idx_idem", ()), db=db)
        self.assertTrue(Ledger(db, private_key=self.priv).verify()[0])
        # …but not if duplicate idem keys were inserted meanwhile
        db = tmpdb(); led = Ledger(db, private_key=self.priv)
        e = led.append("v", {"x": 1}, "job", idempotency_key="k")
        led.close()
        c = sqlite3.connect(db); c.execute("DROP INDEX idx_idem")
        c.execute("INSERT INTO entries VALUES(2,?,?,?,?,?,?,?,?)",
                  (e["ts"], "v", "job", '{"x":1}', e["hash"], e["hash"],
                   e["signature"], "k"))
        c.commit(); c.close()
        with self.assertRaises(sqlite3.Error):
            Ledger(db, private_key=self.priv)

    def test_wal_sidecar_symlink_refused(self):
        db = tmpdb()
        victim = os.path.join(tempfile.mkdtemp(), "victim")
        open(victim, "w").write("KEEP")
        os.symlink(victim, db + "-wal")
        with self.assertRaises(ValueError):
            Ledger(db, private_key=self.priv)
        self.assertEqual(open(victim).read(), "KEEP")

    def test_tip_anchor(self):
        self.assertEqual(self.led.tip()["tip_hash"], GENESIS)
        self.led.append("v", {"x": 1}, "job")
        tip = self.led.tip()
        self.assertTrue(tip["chain_valid"])
        self.assertEqual((tip["entry_count"], tip["last_seq"]), (1, 1))
        self.assertTrue(self.led.verify(
            expected_tip_hash=tip["tip_hash"],
            expected_count=tip["entry_count"])[0])
        self.sql(("UPDATE entries SET payload='{\"x\":2}'", ()))
        self.assertFalse(Ledger(self.db, private_key=self.priv)
                         .tip()["chain_valid"])

    def test_fork_guard(self):
        if not hasattr(os, "fork"):
            self.skipTest("no fork")
        self.led.append("v", {"x": 1}, "job")
        pid = os.fork()
        if pid == 0:
            try:
                self.led.append("v", {"x": 2}, "job")
                os._exit(0)
            except RuntimeError:
                os._exit(3)
        _, status = os.waitpid(pid, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), 3)
        self.assertEqual(len(self.led.entries()), 1)

class Crypto(Base):
    def test_small_order_fast_matches_slow_definition(self):
        def slow(raw):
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
            if x * x % _P != x2 or (x == 0 and sign):
                return True
            if (x & 1) != sign:
                x = _P - x
            def add(p1, p2):
                x1, y1 = p1; x2_, y2_ = p2
                t = _D * x1 * x2_ % _P * y1 % _P * y2_ % _P
                return ((x1 * y2_ + x2_ * y1) * pow(1 + t, _P - 2, _P) % _P,
                        (y1 * y2_ + x1 * x2_) * pow(1 - t, _P - 2, _P) % _P)
            p2 = add((x, y), (x, y)); p4 = add(p2, p2); p8 = add(p4, p4)
            return p8 == (0, 1)
        # all 8 small-order encodings + invalid sign variants
        small = ["00" * 32, "00" * 31 + "80", "01" + "00" * 31,
                 "01" + "00" * 30 + "80",
                 "ec" + "ff" * 30 + "7f", "ec" + "ff" * 31,
                 "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
                 "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
                 "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
                 "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"]
        for h in small:
            raw = bytes.fromhex(h)
            self.assertTrue(_is_small_order(raw), h)
            self.assertEqual(_is_small_order(raw), slow(raw), h)
            with self.assertRaises(ValueError):
                Signer(public_key=base64.b64encode(raw).decode())
        for _ in range(60):
            raw = os.urandom(32)
            self.assertEqual(_is_small_order(raw), slow(raw), raw.hex())
        for _ in range(20):
            _, pub = generate_keypair()
            self.assertFalse(_is_small_order(base64.b64decode(pub)))

    def test_signature_malleability_variants(self):
        signer = Signer(private_key=self.priv)
        sig = signer.sign("msg")
        raw = bytearray(base64.b64decode(sig[8:]))
        variants = []
        s_val = int.from_bytes(raw[32:], "little")
        variants.append(bytes(raw[:32]) + (s_val + _L).to_bytes(32, "little"))
        variants.append(bytes(raw[:32]) + bytes(32))          # S = 0
        variants.append(bytes(32) + bytes(raw[32:]))          # R = 0
        r = bytearray(raw); r[31] ^= 0x80                     # R sign flip
        variants.append(bytes(r))
        for v in variants:
            self.assertFalse(Signer(public_key=self.pub).verify_sig(
                "msg", "ed25519:" + base64.b64encode(v).decode()))
        self.assertTrue(Signer(public_key=self.pub).verify_sig("msg", sig))

    def test_verify_problems_capped_early(self):
        entries = [{"seq": i, "ts": time.time(), "kind": "v",
                    "contract_id": "job", "payload": {"x": i},
                    "prev_hash": "0" * 64, "hash": "0" * 64,
                    "signature": "ed25519:" + base64.b64encode(
                        os.urandom(64)).decode()}
                   for i in range(1, 5001)]
        ok, problems = verify_entries(entries, public_key=self.pub)
        self.assertFalse(ok)
        self.assertLessEqual(len(problems), 60)

class Cli(Base):
    def setUp(self):
        super().setUp()
        self.dir = tempfile.mkdtemp()
        self.env = dict(os.environ, WITNESR_PRIVATE_KEY=self.priv,
                        PYTHONPATH=os.path.join(
                            os.path.dirname(__file__), "..")
                        + os.pathsep + os.environ.get("PYTHONPATH", ""))
        self.env.pop("WITNESR_KEY", None)
    def cli(self, *args, env=None, input=None):
        r = subprocess.run([sys.executable, "-m", "witnesr.cli", *args],
                           capture_output=True, text=True,
                           env=env or self.env, timeout=30, input=input)
        return r.returncode, r.stdout + r.stderr

    def test_missing_db_never_valid(self):
        for cmd in (["verify"], ["replay", "job"], ["export"], ["tip"]):
            missing = os.path.join(self.dir, "missing.db")
            rc, out = self.cli("--db", missing, *cmd)
            self.assertNotEqual(rc, 0, (cmd, out))
            self.assertFalse(os.path.exists(missing), cmd)

    def test_verify_pack_requires_pin(self):
        atk_priv, _ = generate_keypair()
        atk = Ledger(tmpdb(), private_key=atk_priv)
        atk.append("v", {"r": "evil"}, "job")
        path = os.path.join(self.dir, "atk.json")
        json.dump(atk.export_pack(), open(path, "w"))
        env = dict(self.env); env.pop("WITNESR_PRIVATE_KEY")
        rc, out = self.cli("verify-pack", path, env=env)
        self.assertEqual(rc, 2, out)  # not PACK VALID on embedded key
        rc, out = self.cli("verify-pack", path,
                           "--allow-embedded-key", env=env)
        self.assertEqual(rc, 0, out)
        self.assertIn("embedded", out)
        rc, _ = self.cli("verify-pack", path, "--public-key", "",
                         env=env)
        self.assertNotEqual(rc, 0)

    def test_verify_pack_fifo_and_device_do_not_hang(self):
        fifo = os.path.join(self.dir, "fifo"); os.mkfifo(fifo)
        for path in (fifo, "/dev/zero", "/dev/null"):
            rc, out = self.cli("verify-pack", path)
            self.assertNotEqual(rc, 0, path)

    def test_export_refuses_overwrite_db_and_hardlink(self):
        db = os.path.join(self.dir, "w.db")
        self.assertEqual(self.cli("--db", db, "append", '{"x":1}')[0], 0)
        rc, _ = self.cli("--db", db, "export", "--out", db)
        self.assertEqual(rc, 2)
        hard = os.path.join(self.dir, "hard.db"); os.link(db, hard)
        rc, _ = self.cli("--db", db, "export", "--out", hard)
        self.assertEqual(rc, 2)
        # DB intact and still verifies
        self.assertEqual(self.cli("--db", db, "verify")[0], 0)

    def test_db_symlink_refused_and_escape_sanitised(self):
        victim = os.path.join(self.dir, "victim.db")
        Ledger(victim, private_key=self.priv).append("v", {"x": 1}, "job")
        link = os.path.join(self.dir, "link.db"); os.symlink(victim, link)
        rc, _ = self.cli("--db", link, "append", '{"x":2}')
        self.assertEqual(rc, 2)
        esc = os.path.join(self.dir, "evil\x1b[31m.db")
        rc, out = self.cli("--db", esc, "init")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("\x1b", out)

    def test_pins_tip_stdin_and_public_key_verify(self):
        db = os.path.join(self.dir, "w.db")
        rc, out = self.cli("--db", db, "append", "--contract-id", "job",
                           "-", input='{"r":"FALSE"}')
        self.assertEqual(rc, 0, out)
        rc, out = self.cli("--db", db, "tip")
        self.assertEqual(rc, 0, out)
        tip = json.loads(out)
        self.assertTrue(tip["chain_valid"])
        rc, _ = self.cli("--db", db, "verify",
                         "--expected-tip", tip["tip_hash"],
                         "--expected-count", "1")
        self.assertEqual(rc, 0)
        rc, _ = self.cli("--db", db, "verify", "--expected-count", "2")
        self.assertEqual(rc, 1)
        # cross-owner: verify/replay with public key only, no env secret
        env = dict(self.env); env.pop("WITNESR_PRIVATE_KEY")
        rc, out = self.cli("--db", db, "verify", "--public-key", self.pub,
                           env=env)
        self.assertEqual(rc, 0, out)
        rc, out = self.cli("--db", db, "replay", "job",
                           "--public-key", self.pub, env=env)
        self.assertEqual(rc, 0, out)
        self.assertIn("FALSE", out)
        # pack anti-rollback pin
        pack_path = os.path.join(self.dir, "pack.json")
        self.assertEqual(self.cli("--db", db, "export",
                                  "--out", pack_path)[0], 0)
        rc, _ = self.cli("verify-pack", pack_path, "--min-last-seq", "2")
        self.assertEqual(rc, 1)
        rc, _ = self.cli("verify-pack", pack_path, "--min-last-seq", "1")
        self.assertEqual(rc, 0)

    def test_export_invalid_chain_exit_nonzero(self):
        db = os.path.join(self.dir, "w.db")
        self.cli("--db", db, "append", '{"r":"FALSE"}')
        self.sql(("UPDATE entries SET payload='{\"r\":\"VERIFIED\"}'", ()),
                 db=db)
        rc, out = self.cli("--db", db, "export", "--out",
                           os.path.join(self.dir, "p.json"))
        self.assertEqual(rc, 1, out)
        self.assertIn("INVALID", out)
        rc, out = self.cli("--db", db, "init")
        self.assertEqual(rc, 1, out)

if __name__ == "__main__":
    unittest.main()

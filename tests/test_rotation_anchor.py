import copy, json, os, shutil, sqlite3, subprocess, sys, tempfile
import unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from witnesr import (Ledger, verify_pack, verify_anchor, verify_entries,
                     generate_keypair, GENESIS)
from witnesr.ledger import Signer, canonical, entry_hash

class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.db = os.path.join(self.dir, "w.db")
        self.priv, self.pub = generate_keypair()      # root key
        self.priv2, self.pub2 = generate_keypair()    # successor
        self.priv3, self.pub3 = generate_keypair()    # second successor
        self.atk_priv, self.atk_pub = generate_keypair()
        self.led = Ledger(self.db, private_key=self.priv)
    def seed(self, n=3, led=None):
        led = led or self.led
        for i in range(n):
            led.append("verdict", {"result": "VERIFIED", "i": i}, "job-1")
    def rotated(self):
        self.seed(3)
        result = self.led.rotate_key(self.priv2)
        self.seed(2)
        return result

class Rotation(Base):
    def test_rotate_then_append_verifies_under_root_pin(self):
        result = self.rotated()
        self.assertEqual(result["seq"], 4)
        self.assertEqual(result["root_public_key"], self.pub)
        self.assertEqual(result["new_public_key"], self.pub2)
        # New private key, root pin, and current pin all verify the
        # whole chain; historical entries stay under the old key.
        self.assertTrue(self.led.verify()[0], self.led.verify()[1])
        self.assertTrue(Ledger(self.db, public_key=self.pub,
                               read_only=True).verify()[0])
        self.assertTrue(Ledger(self.db, public_key=self.pub2,
                               read_only=True).verify()[0])
        self.assertTrue(Ledger(self.db, private_key=self.priv2).verify()[0])
        es = self.led.entries()
        self.assertEqual(es[3]["kind"], "key_rotation")
        self.assertTrue(Signer(public_key=self.pub).verify_sig(
            es[0]["hash"], es[0]["signature"]))
        self.assertTrue(Signer(public_key=self.pub2).verify_sig(
            es[4]["hash"], es[4]["signature"]))
        hist = self.led.key_history()
        self.assertEqual(hist["root_public_key"], self.pub)
        self.assertEqual(hist["current_public_key"], self.pub2)
        self.assertEqual(len(hist["rotations"]), 1)

    def test_double_rotation_chain(self):
        self.rotated()
        self.led.rotate_key(self.priv3)
        self.seed(1)
        self.assertTrue(Ledger(self.db, public_key=self.pub,
                               read_only=True).verify()[0])
        pack = self.led.export_pack()
        self.assertEqual(pack["pack_version"], 4)
        self.assertEqual(len(pack["key_history"]["rotations"]), 2)
        self.assertTrue(verify_pack(pack, public_key=self.pub)[0],
                        verify_pack(pack, public_key=self.pub)[1])

    def test_stale_old_key_cannot_append_or_export_or_anchor(self):
        self.rotated()
        stale = Ledger(self.db, private_key=self.priv)
        with self.assertRaises(ValueError):
            stale.append("verdict", {"i": 99}, "job-1")
        with self.assertRaises(ValueError):
            stale.export_pack()
        with self.assertRaises(ValueError):
            stale.export_anchor()
        with self.assertRaises(ValueError):
            stale.rotate_key(self.priv3)

    def test_rotation_refusals(self):
        self.seed(1)
        with self.assertRaises(ValueError):  # same key
            self.led.rotate_key(self.priv)
        with self.assertRaises(ValueError):  # public-only
            Ledger(self.db, public_key=self.pub).rotate_key(self.priv2)
        with self.assertRaises(ValueError):  # read-only
            Ledger(self.db, private_key=self.priv,
                   read_only=True).rotate_key(self.priv2)
        self.led.rotate_key(self.priv2)
        with self.assertRaises(ValueError):  # reuse retired root key
            self.led.rotate_key(self.priv)
        with self.assertRaises(ValueError):  # reserved kind
            self.led.append("key_rotation", {"x": 1})

    def test_hmac_ledger_cannot_rotate_but_anchors(self):
        db = os.path.join(self.dir, "h.db")
        led = Ledger(db, "hmac-secret-key")
        led.append("verdict", {"i": 1}, "job-1")
        with self.assertRaises(ValueError):
            led.rotate_key(self.priv2)
        self.assertIsNone(led.key_history())
        anchor = led.export_anchor()
        self.assertTrue(verify_anchor(anchor, key="hmac-secret-key")[0])
        self.assertFalse(verify_anchor(anchor, key="wrong-secret-key")[0])
        self.assertTrue(led.verify(anchor=anchor)[0])

    def test_rotate_empty_ledger_and_tampered_chain_refused(self):
        result = self.led.rotate_key(self.priv2)
        self.assertEqual(result["seq"], 1)
        self.seed(1)
        self.assertTrue(Ledger(self.db, public_key=self.pub,
                               read_only=True).verify()[0])
        c = sqlite3.connect(self.db)
        c.execute("UPDATE entries SET payload='{\"i\":666}' WHERE seq=2")
        c.commit(); c.close()
        with self.assertRaises(ValueError):
            Ledger(self.db, private_key=self.priv2).rotate_key(self.priv3)

    def test_idempotent_replay_across_rotation(self):
        e = self.led.append("verdict", {"i": 1}, "job-1",
                            idempotency_key="k1")
        self.led.rotate_key(self.priv2)
        again = self.led.append("verdict", {"i": 1}, "job-1",
                                idempotency_key="k1")
        self.assertEqual(again["seq"], e["seq"])
        self.assertEqual(len(self.led.entries()), 2)

    def _insert_rotation_entry(self, rec, entry_signer_priv):
        """Append a hand-crafted key_rotation entry via raw SQL,
        bypassing rotate_key — the attacker's route."""
        es = self.led.entries()
        seq = es[-1]["seq"] + 1
        ts = es[-1]["ts"] + 1
        rec = dict(rec, effective_from_seq=seq, rotated_at=ts)
        from witnesr.ledger import _rotation_msg, _rotation_hash
        rec["rotation_hash"] = _rotation_hash(rec)
        h = entry_hash(es[-1]["hash"], seq, ts, "key_rotation", None, rec)
        sig = Signer(private_key=entry_signer_priv).sign(h)
        c = sqlite3.connect(self.db)
        c.execute("INSERT INTO entries VALUES(?,?,?,?,?,?,?,?,NULL)",
                  (seq, ts, "key_rotation", None, canonical(rec),
                   es[-1]["hash"], h, sig))
        c.commit(); c.close()
        return rec

    def test_forged_rotation_attacker_key_rejected(self):
        self.seed(2)
        from witnesr.ledger import _rotation_msg
        rec = {"type": "witnesr-key-rotation", "version": 1,
               "rotation_index": 1, "old_public_key": self.pub,
               "new_public_key": self.atk_pub,
               "prev_rotation_hash": GENESIS}
        # Attacker signs BOTH halves; the old-key half is not the
        # root key's, so the chain from the pinned root breaks.
        atk = Signer(private_key=self.atk_priv)
        rec["old_signature"] = atk.sign(_rotation_msg(
            dict(rec, effective_from_seq=3, rotated_at=0)))
        rec["new_signature"] = rec["old_signature"]
        self._insert_rotation_entry(rec, self.atk_priv)
        ok, problems = Ledger(self.db, public_key=self.pub,
                              read_only=True).verify()
        self.assertFalse(ok)
        self.assertTrue(any("signature" in p for p in problems), problems)

    def test_unsigned_rotation_rejected(self):
        self.seed(2)
        rec = {"type": "witnesr-key-rotation", "version": 1,
               "rotation_index": 1, "old_public_key": self.pub,
               "new_public_key": self.atk_pub,
               "prev_rotation_hash": GENESIS,
               "old_signature": "", "new_signature": ""}
        self._insert_rotation_entry(rec, self.atk_priv)
        self.assertFalse(Ledger(self.db, public_key=self.pub,
                                read_only=True).verify()[0])

    def test_deleted_rotation_entry_rejected(self):
        self.rotated()
        c = sqlite3.connect(self.db)
        c.execute("DELETE FROM entries WHERE kind='key_rotation'")
        c.commit(); c.close()
        self.assertFalse(Ledger(self.db, public_key=self.pub,
                                read_only=True).verify()[0])

class RotationPacks(Base):
    def test_pack_v4_partial_spanning_rotation_root_pin(self):
        self.rotated()
        pack = self.led.export_pack("job-1")
        self.assertEqual(pack["pack_version"], 4)
        self.assertEqual(pack["public_key"], self.pub2)
        self.assertTrue(verify_pack(pack, public_key=self.pub)[0],
                        verify_pack(pack, public_key=self.pub)[1])
        self.assertFalse(verify_pack(pack, public_key=self.atk_pub)[0])

    def test_unrotated_pack_stays_v3_and_old_pack_still_verifies(self):
        self.seed(2)
        old_pack = self.led.export_pack("job-1")
        self.assertEqual(old_pack["pack_version"], 3)
        self.assertNotIn("key_history", old_pack)
        self.led.rotate_key(self.priv2)
        self.seed(1)
        # Pre-rotation pack verifies under the root pin afterwards.
        self.assertTrue(verify_pack(old_pack, public_key=self.pub)[0])

    def test_tampered_key_history_rejected(self):
        self.rotated()
        self.led.rotate_key(self.priv3)
        self.seed(1)
        pack = self.led.export_pack()
        self.assertTrue(verify_pack(pack, public_key=self.pub)[0])
        for mutate in (
                lambda p: p["key_history"].__setitem__(
                    "current_public_key", self.atk_pub),
                lambda p: p["key_history"]["rotations"][0].__setitem__(
                    "new_public_key", self.atk_pub),
                lambda p: p["key_history"]["rotations"].pop(0),   # skipped
                lambda p: p["key_history"]["rotations"].reverse(),  # reorder
                lambda p: p["key_history"]["rotations"][0].__setitem__(
                    "old_signature", ""),
                lambda p: p["key_history"].__setitem__(
                    "root_public_key", self.atk_pub)):
            bad = copy.deepcopy(pack)
            mutate(bad)
            self.assertFalse(verify_pack(bad, public_key=self.pub)[0],
                             verify_pack(bad, public_key=self.pub))

    def test_verify_entries_slice_needs_history(self):
        self.rotated()
        entries = [e for e in self.led.entries()
                   if e["contract_id"] == "job-1"]
        hist = self.led.key_history()
        self.assertTrue(verify_entries(
            entries, public_key=self.pub, partial=True,
            key_history=hist)[0])
        self.assertFalse(verify_entries(
            entries, public_key=self.pub, partial=True)[0])
        self.assertFalse(verify_entries(
            entries, public_key=self.atk_pub, partial=True,
            key_history=hist)[0])

class Anchors(Base):
    def test_anchor_verify_and_append_after_anchor_ok(self):
        self.seed(3)
        anchor = self.led.export_anchor()
        self.assertEqual((anchor["entry_count"], anchor["last_seq"]), (3, 3))
        self.assertTrue(verify_anchor(anchor, public_key=self.pub)[0])
        self.assertFalse(verify_anchor(anchor, public_key=self.atk_pub)[0])
        self.seed(2)  # appending past the anchor is fine
        self.assertTrue(self.led.verify(anchor=anchor)[0],
                        self.led.verify(anchor=anchor)[1])

    def test_rollback_and_truncation_below_anchor_detected(self):
        self.seed(5)
        anchor = self.led.export_anchor()
        c = sqlite3.connect(self.db)
        c.execute("DELETE FROM entries WHERE seq > 3")
        c.commit(); c.close()
        rolled = Ledger(self.db, private_key=self.priv)
        self.assertTrue(rolled.verify()[0])  # undetectable unanchored
        ok, problems = rolled.verify(anchor=anchor)
        self.assertFalse(ok)
        self.assertTrue(any("anchor" in p for p in problems), problems)

    def test_fork_below_anchor_detected(self):
        self.seed(3)
        self.led.close()
        fork_db = os.path.join(self.dir, "fork.db")
        shutil.copy(self.db, fork_db)
        main = Ledger(self.db, private_key=self.priv)
        main.append("verdict", {"i": "main"}, "job-1")
        anchor = main.export_anchor()
        fork = Ledger(fork_db, private_key=self.priv)
        fork.append("verdict", {"i": "fork"}, "job-1")
        fork.append("verdict", {"i": "more"}, "job-1")
        self.assertTrue(fork.verify()[0])
        self.assertFalse(fork.verify(anchor=anchor)[0])

    def test_replayed_stale_anchor_rejected(self):
        self.seed(2)
        old = self.led.export_anchor()
        self.seed(2)
        new = self.led.export_anchor()
        self.assertTrue(verify_anchor(new, public_key=self.pub,
                                      previous_anchor=old)[0])
        self.assertTrue(verify_anchor(new, public_key=self.pub,
                                      previous_anchor=new)[0])
        self.assertFalse(verify_anchor(old, public_key=self.pub,
                                       previous_anchor=new)[0])
        self.assertFalse(self.led.verify(
            anchor=old, previous_anchor=new)[0])
        self.assertTrue(self.led.verify(
            anchor=new, previous_anchor=old)[0])

    def test_fork_with_fresh_anchor_fails_previous_anchor(self):
        # Adversarial: fork below the genuine anchor, mint a NEWER
        # anchor over the fork with the (compromised) current key,
        # and present it with the genuine anchor as previous. The
        # previous tip must still be present in the chain/pack.
        self.seed(3)
        self.led.close()
        fork_db = os.path.join(self.dir, "fork.db")
        shutil.copy(self.db, fork_db)
        main = Ledger(self.db, private_key=self.priv)
        main.append("verdict", {"i": "main"}, "job-1")
        genuine = main.export_anchor()          # seq 4
        fork = Ledger(fork_db, private_key=self.priv)
        fork.append("verdict", {"i": "fork"}, "job-1")
        fork.append("verdict", {"i": "more"}, "job-1")
        fork_anchor = fork.export_anchor()      # seq 5, newer
        self.assertTrue(verify_anchor(fork_anchor, public_key=self.pub,
                                      previous_anchor=genuine)[0])
        self.assertFalse(fork.verify(anchor=fork_anchor,
                                     previous_anchor=genuine)[0])
        self.assertFalse(verify_pack(fork.export_pack(),
                                     public_key=self.pub,
                                     anchor=fork_anchor,
                                     previous_anchor=genuine)[0])
        # The genuine chain still passes both anchors.
        main.append("verdict", {"i": "next"}, "job-1")
        newer = main.export_anchor()
        self.assertTrue(main.verify(anchor=newer,
                                    previous_anchor=genuine)[0])

    def test_backdated_anchor_rejected(self):
        # Adversarial: re-sign an anchor with anchored_at moved
        # before the previous anchor / before its own tip entry.
        from witnesr.ledger import _anchor_core
        self.seed(2)
        old = self.led.export_anchor()
        self.seed(2)
        new = self.led.export_anchor()
        backdated = copy.deepcopy(new)
        backdated["anchored_at"] = old["anchored_at"] - 100000
        backdated["anchor_signature"] = Signer(
            private_key=self.priv).sign(
                "witnesr-tip-anchor-v1:" + canonical(
                    _anchor_core(backdated)))
        self.assertFalse(verify_anchor(backdated, public_key=self.pub,
                                       previous_anchor=old)[0])
        self.assertFalse(self.led.verify(anchor=backdated,
                                         previous_anchor=old)[0])
        # anchored_at predating the anchored entry itself.
        predated = copy.deepcopy(new)
        predated["anchored_at"] = self.led.entries()[0]["ts"] - 5000
        predated["anchor_signature"] = Signer(
            private_key=self.priv).sign(
                "witnesr-tip-anchor-v1:" + canonical(
                    _anchor_core(predated)))
        self.assertFalse(self.led.verify(anchor=predated)[0])
        self.assertFalse(verify_pack(self.led.export_pack(),
                                     public_key=self.pub,
                                     anchor=predated)[0])

    def test_tampered_and_forged_anchor_rejected(self):
        self.seed(2)
        anchor = self.led.export_anchor()
        bad = copy.deepcopy(anchor)
        bad["tip_hash"] = "f" * 64
        self.assertFalse(verify_anchor(bad, public_key=self.pub)[0])
        bad2 = copy.deepcopy(anchor)
        bad2["last_seq"] = bad2["entry_count"] = 99
        self.assertFalse(verify_anchor(bad2, public_key=self.pub)[0])
        atk_db = os.path.join(self.dir, "atk.db")
        atk = Ledger(atk_db, private_key=self.atk_priv)
        atk.append("verdict", {"i": 1}, "job-1")
        forged = atk.export_anchor()
        self.assertFalse(verify_anchor(forged, public_key=self.pub)[0])
        self.assertFalse(self.led.verify(anchor=forged)[0])

    def test_anchor_across_rotation(self):
        self.seed(2)
        pre = self.led.export_anchor()
        self.led.rotate_key(self.priv2)
        self.seed(2)
        post = self.led.export_anchor()
        # Pre-rotation anchor still checks out after rotation, and
        # the post-rotation anchor validates from the root pin.
        self.assertTrue(self.led.verify(anchor=pre)[0],
                        self.led.verify(anchor=pre)[1])
        self.assertTrue(verify_anchor(post, public_key=self.pub)[0])
        self.assertTrue(verify_anchor(post, public_key=self.pub,
                                      previous_anchor=pre)[0])
        # Rolling back to before the rotation fails the post anchor.
        c = sqlite3.connect(self.db)
        c.execute("DELETE FROM entries WHERE seq > 2")
        c.commit(); c.close()
        rolled = Ledger(self.db, private_key=self.priv)
        self.assertFalse(rolled.verify(anchor=post)[0])

    def test_pack_against_anchor(self):
        self.seed(2)
        stale_pack = self.led.export_pack()
        self.seed(2)
        anchor = self.led.export_anchor()
        fresh_pack = self.led.export_pack()
        self.assertTrue(verify_pack(fresh_pack, public_key=self.pub,
                                    anchor=anchor)[0])
        self.assertFalse(verify_pack(stale_pack, public_key=self.pub,
                                     anchor=anchor)[0])
        # Partial pack that does not contain the anchored seq cannot
        # confirm it; one that does, can.
        other = self.led.export_pack("no-such-contract")
        self.assertFalse(verify_pack(other, public_key=self.pub,
                                     anchor=anchor)[0])
        partial = self.led.export_pack("job-1")
        self.assertTrue(verify_pack(partial, public_key=self.pub,
                                    anchor=anchor)[0])

    def test_anchor_refuses_invalid_chain_and_empty_anchor(self):
        anchor = self.led.export_anchor()
        self.assertEqual(anchor["entry_count"], 0)
        self.assertTrue(verify_anchor(anchor, public_key=self.pub)[0])
        self.seed(2)
        c = sqlite3.connect(self.db)
        c.execute("UPDATE entries SET payload='{\"i\":666}' WHERE seq=1")
        c.commit(); c.close()
        with self.assertRaises(ValueError):
            Ledger(self.db, private_key=self.priv).export_anchor()

class Cli(Base):
    def cli(self, *args, env=None):
        e = dict(os.environ)
        repo = os.path.join(os.path.dirname(__file__), "..")
        e["PYTHONPATH"] = os.path.abspath(repo) + os.pathsep \
            + e.get("PYTHONPATH", "")
        e.pop("WITNESR_KEY", None)
        e.pop("WITNESR_NEW_PRIVATE_KEY", None)
        e.update(env or {})
        r = subprocess.run([sys.executable, "-m", "witnesr.cli", *args],
                           capture_output=True, text=True, env=e,
                           cwd=self.dir)
        return r.returncode, r.stdout + r.stderr

    def test_cli_rotate_anchor_verify_flow(self):
        env = {"WITNESR_PRIVATE_KEY": self.priv}
        rc, out = self.cli("--db", self.db, "append", "--contract-id",
                           "job-1", '{"i":1}', env=env)
        self.assertEqual(rc, 0, out)
        rc, out = self.cli("--db", self.db, "anchor", "--out",
                           "a1.json", env=env)
        self.assertEqual(rc, 0, out)
        rc, out = self.cli("--db", self.db, "rotate-key",
                           env=dict(env, WITNESR_NEW_PRIVATE_KEY=self.priv2))
        self.assertEqual(rc, 0, out)
        self.assertIn(self.pub, out)  # root pin reminder
        env2 = {"WITNESR_PRIVATE_KEY": self.priv2}
        rc, out = self.cli("--db", self.db, "append", "--contract-id",
                           "job-1", '{"i":2}', env=env2)
        self.assertEqual(rc, 0, out)
        # Old key can no longer append via CLI either.
        rc, out = self.cli("--db", self.db, "append", '{"i":3}', env=env)
        self.assertEqual(rc, 2, out)
        rc, out = self.cli("--db", self.db, "anchor", "--out",
                           "a2.json", env=env2)
        self.assertEqual(rc, 0, out)
        # Verify chain from root pin + latest anchor, previous = a1.
        rc, out = self.cli("--db", self.db, "verify",
                           "--public-key", self.pub,
                           "--anchor", "a2.json",
                           "--previous-anchor", "a1.json")
        self.assertEqual(rc, 0, out)
        self.assertIn("CHAIN VALID", out)
        # Replayed stale anchor as the anchor, with a2 as previous.
        rc, out = self.cli("--db", self.db, "verify",
                           "--public-key", self.pub,
                           "--anchor", "a1.json",
                           "--previous-anchor", "a2.json")
        self.assertEqual(rc, 1, out)
        rc, out = self.cli("verify-anchor", "a2.json",
                           "--public-key", self.pub,
                           "--previous-anchor", "a1.json")
        self.assertEqual(rc, 0, out)
        self.assertIn("ANCHOR VALID", out)
        # Export pack v4 and verify with root pin + anchor.
        rc, out = self.cli("--db", self.db, "export", "--out",
                           "pack.json", env=env2)
        self.assertEqual(rc, 0, out)
        rc, out = self.cli("verify-pack", "pack.json",
                           "--public-key", self.pub,
                           "--anchor", "a2.json")
        self.assertEqual(rc, 0, out)
        self.assertIn("PACK VALID", out)

    def test_cli_rotate_key_generates_new_key(self):
        env = {"WITNESR_PRIVATE_KEY": self.priv}
        rc, out = self.cli("--db", self.db, "init", env=env)
        self.assertEqual(rc, 0, out)
        rc, out = self.cli("--db", self.db, "rotate-key", env=env)
        self.assertEqual(rc, 0, out)
        new_priv = [ln.split("=", 1)[1] for ln in out.splitlines()
                    if ln.startswith("WITNESR_PRIVATE_KEY=")][0]
        rc, out = self.cli("--db", self.db, "append", '{"i":1}',
                           env={"WITNESR_PRIVATE_KEY": new_priv})
        self.assertEqual(rc, 0, out)
        rc, out = self.cli("--db", self.db, "verify",
                           "--public-key", self.pub)
        self.assertEqual(rc, 0, out)

if __name__ == "__main__":
    unittest.main()

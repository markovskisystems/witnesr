"""Witnesr demo: append 3 verdicts, verify OK, tamper one, verify FAILS, replay.
Run: WITNESR_KEY=demo-key python3 examples/demo.py"""
import json, os, sqlite3, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from witnesr import Ledger, verify_pack

key = os.environ.get("WITNESR_KEY", "demo-key")
db = os.path.join(tempfile.mkdtemp(), "witnesr.db")
led = Ledger(db, key)

led.append("contract", {"intent": "migrate backend", "owner": "team-a"}, "job-1")
led.append("claim_conflict", {"resource": "repo:api/main.py", "verdict": "stop_and_ask",
                              "holder": "agent-rust", "challenger": "agent-go"}, "job-1")
led.append("verdict", {"result": "VERIFIED", "checks": ["pr_merged"]}, "job-1")
print("appended 3 entries")

ok, problems = led.verify()
print("verify:", "CHAIN VALID" if ok else problems)

pack = led.export_pack("job-1")
print("evidence pack:", len(pack["entries"]), "entries, tip", pack["tip_hash"][:16] + "…")
print("pack verify:", "VALID" if verify_pack(pack, key)[0] else "INVALID")

# Tamper: rewrite history — pretend the verdict was FALSE
conn = sqlite3.connect(db)
conn.execute("UPDATE entries SET payload=? WHERE seq=3",
             (json.dumps({"result": "FALSE", "checks": []}),))
conn.commit(); conn.close()

ok, problems = Ledger(db, key).verify()
print("after tampering verify:", "CHAIN VALID (BAD!)" if ok else "CHAIN INVALID ✓")
for p in problems: print("  -", p)

print("\nreplay job-1:")
for e in Ledger(db, key).replay("job-1"):
    print(f"  #{e['seq']} [{e['kind']}] {json.dumps(e['payload'])}")

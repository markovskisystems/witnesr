"""Witnesr CLI: init / append / verify / replay / export / verify-pack.
Key from WITNESR_KEY env var. Stdlib only."""
import argparse, json, os, sys
from .ledger import Ledger, verify_pack

def main(argv=None):
    p = argparse.ArgumentParser(prog="witnesr")
    p.add_argument("--db", default="witnesr.db")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    a = sub.add_parser("append"); a.add_argument("--kind", default="verdict")
    a.add_argument("--contract-id"); a.add_argument("payload", help="JSON object")
    sub.add_parser("verify")
    r = sub.add_parser("replay"); r.add_argument("contract_id")
    e = sub.add_parser("export"); e.add_argument("--contract-id")
    e.add_argument("--out", default="evidence-pack.json")
    v = sub.add_parser("verify-pack"); v.add_argument("pack")
    args = p.parse_args(argv)
    key = os.environ.get("WITNESR_KEY", "")
    if not key:
        print("WITNESR_KEY env var required", file=sys.stderr); return 2
    if args.cmd == "verify-pack":
        pack = json.load(open(args.pack))
        ok, problems = verify_pack(pack, key)
        print("PACK VALID" if ok else "PACK INVALID: " + "; ".join(problems))
        return 0 if ok else 1
    led = Ledger(args.db, key)
    if args.cmd == "init":
        print(f"ledger ready at {args.db} ({len(led.entries())} entries)")
    elif args.cmd == "append":
        e = led.append(args.kind, json.loads(args.payload), args.contract_id)
        print(f"appended seq={e['seq']} hash={e['hash'][:16]}…")
    elif args.cmd == "verify":
        ok, problems = led.verify()
        print(f"CHAIN VALID ({len(led.entries())} entries)" if ok
              else "CHAIN INVALID: " + "; ".join(problems))
        return 0 if ok else 1
    elif args.cmd == "replay":
        for e in led.replay(args.contract_id):
            print(f"#{e['seq']} [{e['kind']}] {json.dumps(e['payload'])}")
    elif args.cmd == "export":
        pack = led.export_pack(args.contract_id)
        json.dump(pack, open(args.out, "w"), indent=2)
        print(f"evidence pack -> {args.out} ({len(pack['entries'])} entries)")
    return 0

if __name__ == "__main__":
    sys.exit(main())

"""Witnesr CLI: keygen / init / append / verify / replay / export / verify-pack.
Ed25519 via WITNESR_PRIVATE_KEY (preferred) or HMAC via WITNESR_KEY."""
import argparse, json, os, sys
from .ledger import Ledger, verify_pack, generate_keypair

def main(argv=None):
    p = argparse.ArgumentParser(prog="witnesr")
    p.add_argument("--db", default="witnesr.db")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init"); sub.add_parser("keygen")
    a = sub.add_parser("append"); a.add_argument("--kind", default="verdict")
    a.add_argument("--contract-id"); a.add_argument("payload", help="JSON object")
    sub.add_parser("verify")
    r = sub.add_parser("replay"); r.add_argument("contract_id")
    e = sub.add_parser("export"); e.add_argument("--contract-id")
    e.add_argument("--out", default="evidence-pack.json")
    v = sub.add_parser("verify-pack"); v.add_argument("pack")
    v.add_argument("--public-key", help="pin issuer Ed25519 public key (base64)")
    args = p.parse_args(argv)
    if args.cmd == "keygen":
        priv, pub = generate_keypair()
        print("WITNESR_PRIVATE_KEY=" + priv)
        print("public key (share/pin this): " + pub)
        return 0
    priv = os.environ.get("WITNESR_PRIVATE_KEY") or None
    key = os.environ.get("WITNESR_KEY", "") or None
    if args.cmd == "verify-pack":
        pack = json.load(open(args.pack))
        ok, problems = verify_pack(pack, key=None if args.public_key else key,
                                   public_key=args.public_key)
        print("PACK VALID" if ok else "PACK INVALID: " + "; ".join(problems))
        return 0 if ok else 1
    led = Ledger(args.db, key=key, private_key=priv)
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
        os.chmod(args.out, 0o600)
        print(f"evidence pack -> {args.out} ({len(pack['entries'])} entries)")
    return 0

if __name__ == "__main__":
    sys.exit(main())

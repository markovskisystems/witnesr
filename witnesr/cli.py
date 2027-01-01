"""Witnesr CLI: keygen / init / append / verify / replay / export / verify-pack.
Ed25519 via WITNESR_PRIVATE_KEY (preferred) or HMAC via WITNESR_KEY."""
import argparse, json, os, sqlite3, sys, tempfile
from .ledger import Ledger, Signer, verify_pack, generate_keypair

MAX_PACK_BYTES = 64 * 1024 * 1024
MAX_PAYLOAD_ARG = 256 * 1024

def _strict_json(text):
    """Reject NaN/Infinity and duplicate keys: two parsers must never
    disagree about what a pack/payload says."""
    def no_dupes(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"duplicate JSON key {k!r}")
            obj[k] = v
        return obj
    def no_const(c):
        raise ValueError(f"non-JSON constant {c}")
    return json.loads(text, object_pairs_hook=no_dupes,
                      parse_constant=no_const)

def _keys():
    priv = os.environ.get("WITNESR_PRIVATE_KEY") or None
    # Private key wins outright; never pass both credentials down.
    key = None if priv else (os.environ.get("WITNESR_KEY", "") or None)
    return priv, key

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
    v.add_argument("--expected-tip",
                   help="pin tip_hash from a trusted anchor (anti-rollback)")
    args = p.parse_args(argv)
    try:
        return _run(args)
    except (ValueError, TypeError, OSError, sqlite3.Error,
            RecursionError) as e:
        # Clean failure, no traceback, for malformed input / corrupt DB.
        print(f"error: {e}", file=sys.stderr)
        return 2

def _run(args):
    if args.cmd == "keygen":
        priv, pub = generate_keypair()
        print("WITNESR_PRIVATE_KEY=" + priv)
        print("public key (share/pin this): " + pub)
        return 0
    priv, key = _keys()
    if args.cmd == "verify-pack":
        if os.path.getsize(args.pack) > MAX_PACK_BYTES:
            print("PACK INVALID: pack file too large")
            return 1
        with open(args.pack, encoding="utf-8") as fh:
            pack = _strict_json(fh.read())
        public_key = args.public_key
        if not public_key and priv:
            # Operator holds the private key: pin its public half.
            # Falling through to the pack's embedded key here would
            # accept any attacker's self-signed pack as VALID.
            public_key = Signer(private_key=priv).pub_b64
            key = None
        ok, problems = verify_pack(
            pack, key=None if public_key else key,
            public_key=public_key, expected_tip_hash=args.expected_tip)
        print("PACK VALID" if ok else "PACK INVALID: " + "; ".join(problems))
        return 0 if ok else 1
    led = Ledger(args.db, key=key, private_key=priv)
    if args.cmd == "init":
        print(f"ledger ready at {args.db} ({len(led.entries())} entries)")
    elif args.cmd == "append":
        if len(args.payload) > MAX_PAYLOAD_ARG:
            raise ValueError("payload argument too large")
        e = led.append(args.kind, _strict_json(args.payload),
                       args.contract_id)
        print(f"appended seq={e['seq']} hash={e['hash'][:16]}…")
    elif args.cmd == "verify":
        ok, problems = led.verify()
        print(f"CHAIN VALID ({len(led.entries())} entries)" if ok
              else "CHAIN INVALID: " + "; ".join(problems))
        return 0 if ok else 1
    elif args.cmd == "replay":
        # led.replay verifies the chain first and refuses tampered DBs.
        for e in led.replay(args.contract_id):
            print(f"#{e['seq']} [{json.dumps(e['kind'])}] "
                  f"{json.dumps(e['payload'])}")
    elif args.cmd == "export":
        pack = led.export_pack(args.contract_id)
        _write_pack(args.out, pack)
        print(f"evidence pack -> {args.out} ({len(pack['entries'])} entries)")
    return 0

def _write_pack(out, pack):
    """Atomic 0600 write that never follows a symlink at `out`
    (a planted symlink must not truncate its target)."""
    if os.path.islink(out):
        raise ValueError(f"refusing to export through symlink {out}")
    directory = os.path.dirname(os.path.abspath(out))
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".witnesr-pack-")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(pack, fh, indent=2)
            fh.flush(); os.fsync(fh.fileno())
        os.replace(tmp, out)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise

if __name__ == "__main__":
    sys.exit(main())

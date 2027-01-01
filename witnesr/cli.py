"""Witnesr CLI: keygen / init / append / verify / replay / export /
verify-pack / tip / rotate-key / anchor / verify-anchor. Ed25519 via
WITNESR_PRIVATE_KEY (preferred) or HMAC via WITNESR_KEY; exactly one
may be set. After rotate-key, verifiers keep pinning the ROOT
(original) public key; anchors must be stored externally."""
import argparse, json, os, sqlite3, stat, sys, tempfile
from .ledger import (Ledger, Signer, verify_pack, verify_anchor,
                     generate_keypair)

MAX_PACK_BYTES = 64 * 1024 * 1024
MAX_ANCHOR_BYTES = 1024 * 1024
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

def _clean(s):
    """Neutralise terminal escapes / newlines in paths and error
    text before printing (a crafted filename must not repaint the
    operator's terminal or forge log lines). C1 controls and
    bidi/format characters count too: U+202E in a filename visually
    reverses the rest of the line ("file\\u202egnp.exe")."""
    import unicodedata
    out = []
    for ch in str(s):
        o = ord(ch)
        if o < 0x20 or 0x7f <= o <= 0x9f \
                or unicodedata.category(ch) in ("Cf", "Cc", "Cs"):
            out.append(f"\\u{o:04x}" if o > 0xff else f"\\x{o:02x}")
        else:
            out.append(ch)
    return "".join(out)

def _keys():
    priv = os.environ.get("WITNESR_PRIVATE_KEY") or None
    key = os.environ.get("WITNESR_KEY") or None
    if priv and key:
        raise ValueError(
            "both WITNESR_PRIVATE_KEY and WITNESR_KEY are set; unset one")
    return priv, key

def main(argv=None):
    p = argparse.ArgumentParser(prog="witnesr", allow_abbrev=False)
    p.add_argument("--db", default="witnesr.db")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init"); sub.add_parser("keygen")
    a = sub.add_parser("append"); a.add_argument("--kind", default="verdict")
    a.add_argument("--contract-id")
    a.add_argument("payload", help="JSON object, or - to read it from stdin "
                                   "(keeps it out of shell history / ps)")
    vfy = sub.add_parser("verify")
    vfy.add_argument("--public-key",
                     help="verify with this pinned public key only "
                          "(the ROOT/original key after rotation)")
    vfy.add_argument("--expected-tip",
                     help="pin tip_hash from a trusted anchor (anti-rollback)")
    vfy.add_argument("--expected-count", type=int,
                     help="pin entry count from a trusted anchor")
    vfy.add_argument("--anchor",
                     help="signed tip anchor file (stored externally); "
                          "rollback below it fails verification")
    vfy.add_argument("--previous-anchor",
                     help="newest anchor already seen; a stale/replayed "
                          "--anchor older than it is rejected")
    r = sub.add_parser("replay"); r.add_argument("contract_id")
    r.add_argument("--public-key",
                   help="verify with this pinned public key only")
    e = sub.add_parser("export"); e.add_argument("--contract-id")
    e.add_argument("--out", default="evidence-pack.json")
    t = sub.add_parser("tip")
    t.add_argument("--public-key",
                   help="open with this pinned public key only")
    v = sub.add_parser("verify-pack"); v.add_argument("pack")
    v.add_argument("--public-key",
                   help="pin issuer Ed25519 public key (base64; the "
                        "ROOT/original key after rotation)")
    v.add_argument("--expected-tip",
                   help="pin tip_hash from a trusted anchor (anti-rollback)")
    v.add_argument("--min-last-seq", type=int,
                   help="reject packs older than this last_seq (anti-rollback)")
    v.add_argument("--anchor",
                   help="signed tip anchor file (stored externally); "
                        "a pack rolled back below it fails")
    v.add_argument("--previous-anchor",
                   help="newest anchor already seen; a stale/replayed "
                        "--anchor older than it is rejected")
    v.add_argument("--allow-embedded-key", action="store_true",
                   help="accept the pack's embedded public key "
                        "(internal consistency only, NOT identity)")
    sub.add_parser(
        "rotate-key",
        help="rotate the Ed25519 signing key (dual-signed record "
             "sealed in-chain; verifiers keep pinning the root key). "
             "New key from WITNESR_NEW_PRIVATE_KEY, else generated "
             "and printed once")
    an = sub.add_parser(
        "anchor",
        help="export a signed tip anchor; store it EXTERNALLY "
             "(anti-rollback checkpoint)")
    an.add_argument("--out", default="tip-anchor.json")
    va = sub.add_parser("verify-anchor"); va.add_argument("anchor")
    va.add_argument("--public-key",
                    help="pin the ROOT/original Ed25519 public key (base64)")
    va.add_argument("--previous-anchor",
                    help="newest anchor already seen; reject stale replays")
    va.add_argument("--allow-embedded-key", action="store_true",
                    help="accept the anchor's embedded key history "
                         "(internal consistency only, NOT identity)")
    args = p.parse_args(argv)
    try:
        return _run(args)
    except (ValueError, TypeError, OSError, sqlite3.Error,
            RecursionError) as e:
        # Clean failure, no traceback, for malformed input / corrupt DB.
        print(f"error: {_clean(e)}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 1

def _check_db_path(db, must_exist):
    """A planted symlink/FIFO/device at the DB path must not redirect
    appends into another file or hang the CLI. (The library API
    still allows an explicit symlink; the CLI default path is the
    one an attacker can plant.)"""
    if os.path.islink(db):
        raise ValueError(f"refusing to use symlinked ledger path {_clean(db)}")
    if os.path.exists(db):
        if not stat.S_ISREG(os.stat(db).st_mode):
            raise ValueError(f"ledger path is not a regular file: {_clean(db)}")
    elif must_exist:
        # verify/replay/export/tip on a missing DB used to create an
        # empty ledger and report it VALID.
        raise ValueError(f"ledger does not exist: {_clean(db)}")

def _open(args, read_only, public_key=None):
    priv, key = _keys()
    if public_key is not None:
        # Explicit pin wins over env; empty string is an error in
        # Signer, never a fall-through to some other credential.
        return Ledger(args.db, public_key=public_key, read_only=read_only)
    return Ledger(args.db, key=key, private_key=priv, read_only=read_only)

def _read_pack(path, max_bytes=MAX_PACK_BYTES):
    # Regular files only, size checked on the opened fd, read capped:
    # getsize()+read() hung forever on FIFOs and /dev/zero and raced
    # a growing file into unbounded memory.
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("pack is not a regular file")
        if st.st_size > max_bytes:
            return None
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8")
    finally:
        os.close(fd)

def _read_anchor(path):
    text = _read_pack(path, max_bytes=MAX_ANCHOR_BYTES)
    if text is None:
        raise ValueError("anchor file too large")
    return _strict_json(text)

def _resolve_pin(public_key, priv, key, allow_embedded, what):
    """Pinning rules shared by verify-pack / verify-anchor. Returns
    (public_key, key, error_rc_or_None). An operator holding the
    private key pins its public half; no credential at all refuses
    to call the embedded key VALID unless explicitly allowed."""
    if public_key is None and priv:
        public_key = Signer(private_key=priv).pub_b64
        key = None
    if public_key is None and key is None and not allow_embedded:
        print(f"error: no pinned key: pass --public-key (or set "
              f"WITNESR_PRIVATE_KEY / WITNESR_KEY), or "
              f"--allow-embedded-key to check internal consistency "
              f"only", file=sys.stderr)
        return None, None, 2
    if public_key is None and key is None:
        print(f"warning: verifying against the {what}'s embedded key; "
              f"this does not establish who issued it", file=sys.stderr)
    return public_key, key, None

def _run(args):
    if args.cmd == "keygen":
        priv, pub = generate_keypair()
        print("WITNESR_PRIVATE_KEY=" + priv)
        print("public key (share/pin this): " + pub)
        print("warning: store the private key like a password; anyone "
              "holding it can forge the ledger", file=sys.stderr)
        return 0
    priv, key = _keys()
    if args.cmd == "verify-pack":
        text = _read_pack(args.pack)
        if text is None:
            print("PACK INVALID: pack file too large")
            return 1
        pack = _strict_json(text)
        public_key, key, err = _resolve_pin(
            args.public_key, priv, key, args.allow_embedded_key, "pack")
        if err is not None:
            return err
        ok, problems = verify_pack(
            pack, key=None if public_key is not None else key,
            public_key=public_key, expected_tip_hash=args.expected_tip,
            min_last_seq=args.min_last_seq,
            anchor=_read_anchor(args.anchor) if args.anchor else None,
            previous_anchor=_read_anchor(args.previous_anchor)
            if args.previous_anchor else None)
        print("PACK VALID" if ok else "PACK INVALID: " + "; ".join(_clean(x) for x in problems))
        return 0 if ok else 1
    if args.cmd == "verify-anchor":
        anchor = _read_anchor(args.anchor)
        public_key, key, err = _resolve_pin(
            args.public_key, priv, key, args.allow_embedded_key, "anchor")
        if err is not None:
            return err
        ok, problems = verify_anchor(
            anchor, key=None if public_key is not None else key,
            public_key=public_key,
            previous_anchor=_read_anchor(args.previous_anchor)
            if args.previous_anchor else None)
        print("ANCHOR VALID" if ok else
              "ANCHOR INVALID: " + "; ".join(_clean(x) for x in problems))
        return 0 if ok else 1
    read_only = args.cmd in ("verify", "replay", "export", "tip", "anchor")
    _check_db_path(args.db, must_exist=read_only or args.cmd == "rotate-key")
    public_key = getattr(args, "public_key", None)
    led = _open(args, read_only=read_only, public_key=public_key)
    try:
        if args.cmd == "init":
            entries = led.entries()
            ok, problems = led.verify(entries)
            print(f"ledger ready at {_clean(args.db)} "
                  f"({len(entries)} entries)")
            if not ok:
                print("CHAIN INVALID: " + "; ".join(_clean(x) for x in problems[:5]),
                      file=sys.stderr)
                return 1
        elif args.cmd == "append":
            payload_text = args.payload
            if payload_text == "-":
                payload_text = sys.stdin.read(MAX_PAYLOAD_ARG + 1)
            if len(payload_text) > MAX_PAYLOAD_ARG:
                raise ValueError("payload argument too large")
            e = led.append(args.kind, _strict_json(payload_text),
                           args.contract_id)
            print(f"appended seq={e['seq']} hash={e['hash'][:16]}…")
        elif args.cmd == "verify":
            entries = led.entries()  # one snapshot for count + chain
            ok, problems = led.verify(
                entries, expected_tip_hash=args.expected_tip,
                expected_count=args.expected_count,
                anchor=_read_anchor(args.anchor) if args.anchor else None,
                previous_anchor=_read_anchor(args.previous_anchor)
                if args.previous_anchor else None)
            print(f"CHAIN VALID ({len(entries)} entries)" if ok
                  else "CHAIN INVALID: " + "; ".join(_clean(x) for x in problems[:10]))
            return 0 if ok else 1
        elif args.cmd == "rotate-key":
            if not priv:
                raise ValueError(
                    "rotate-key needs the current Ed25519 private key "
                    "in WITNESR_PRIVATE_KEY (HMAC ledgers cannot rotate)")
            new_priv = os.environ.get("WITNESR_NEW_PRIVATE_KEY") or None
            generated = new_priv is None
            if generated:
                new_priv, _ = generate_keypair()
            result = led.rotate_key(new_priv)
            print(f"rotated at seq={result['seq']}")
            print("old public key: " + result["old_public_key"])
            print("new public key: " + result["new_public_key"])
            print("root public key (verifiers keep pinning this): "
                  + result["root_public_key"])
            if generated:
                print("WITNESR_PRIVATE_KEY=" + new_priv)
                print("warning: store the new private key like a "
                      "password; it is printed only this once, and "
                      "the old key can no longer append",
                      file=sys.stderr)
            else:
                print("update WITNESR_PRIVATE_KEY to the new key "
                      "(and any sealer using the old key); the old "
                      "key can no longer append", file=sys.stderr)
            print("next: export a fresh tip anchor (witnesr anchor) "
                  "and store it externally", file=sys.stderr)
        elif args.cmd == "anchor":
            anchor = led.export_anchor()
            _write_pack(args.out, anchor, db_path=args.db,
                        label="tip anchor")
            print(f"tip anchor -> {_clean(args.out)} "
                  f"(seq={anchor['last_seq']}, "
                  f"tip={anchor['tip_hash'][:16]}…)")
            print("store this anchor EXTERNALLY (somewhere the ledger "
                  "writer cannot rewrite); keep the latest one and "
                  "pass it as --previous-anchor next time",
                  file=sys.stderr)
            if anchor["entry_count"] == 0:
                print("warning: anchor covers 0 entries and proves "
                      "nothing until entries exist", file=sys.stderr)
        elif args.cmd == "tip":
            tip = led.tip()
            print(json.dumps(tip, sort_keys=True))
            if not tip["chain_valid"]:
                print("warning: chain INVALID; do not anchor this tip",
                      file=sys.stderr)
                return 1
        elif args.cmd == "replay":
            # led.replay verifies the chain first and refuses tampered DBs.
            for e in led.replay(args.contract_id):
                print(f"#{e['seq']} [{json.dumps(e['kind'])}] "
                      f"{json.dumps(e['payload'])}")
        elif args.cmd == "export":
            pack = led.export_pack(args.contract_id)
            _write_pack(args.out, pack, db_path=args.db)
            print(f"evidence pack -> {_clean(args.out)} "
                  f"({len(pack['entries'])} entries)")
            if not pack["chain_valid_at_export"]:
                print("warning: chain was INVALID at export; this pack "
                      "will not verify", file=sys.stderr)
                return 1
            if not pack["entries"]:
                print("warning: pack contains 0 entries (check "
                      "--contract-id)", file=sys.stderr)
        return 0
    finally:
        led.close()

def _write_pack(out, pack, db_path=None, label="evidence pack"):
    """Atomic 0600 write that never follows a symlink at `out`
    (a planted symlink must not truncate its target), never
    overwrites a non-regular file, and never overwrites the
    ledger DB itself."""
    if os.path.islink(out):
        raise ValueError(f"refusing to export through symlink {_clean(out)}")
    if os.path.exists(out) and not stat.S_ISREG(os.stat(out).st_mode):
        raise ValueError(f"refusing to export over non-regular file "
                         f"{_clean(out)}")
    if db_path and (os.path.realpath(out) == os.path.realpath(db_path)
                    or (os.path.exists(out) and os.path.exists(db_path)
                        and os.path.samefile(out, db_path))):
        raise ValueError("refusing to export pack over the ledger DB")
    # Never mint a pack verify-pack would refuse to read: fail at
    # export, in the operator's hands, not later in the verifier's.
    data = json.dumps(pack, indent=2)
    if len(data.encode("utf-8")) > MAX_PACK_BYTES:
        raise ValueError(
            f"{label} would exceed {MAX_PACK_BYTES} bytes and "
            "verify-pack would reject it; export per --contract-id")
    directory = os.path.dirname(os.path.abspath(out))
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".witnesr-pack-")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(data)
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

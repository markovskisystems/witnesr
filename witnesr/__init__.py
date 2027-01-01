"""Witnesr — evidence layer of the Agent Referee (Markovski Systems, Suite v4).
Scopr authorizes. Tripwr detects. Witnesr proves."""
from .ledger import (Ledger, verify_entries, verify_pack, verify_anchor,
                     generate_keypair, GENESIS)
__all__ = ["Ledger", "verify_entries", "verify_pack", "verify_anchor",
           "generate_keypair", "GENESIS"]

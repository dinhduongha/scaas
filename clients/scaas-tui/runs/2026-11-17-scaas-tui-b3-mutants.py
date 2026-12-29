# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""scaas-tui plan B3 (the PTY acceptance flows that need no PqChat or PqVault write), one mutant per check (the SDK plan's
runner form: clients/scaas-sdk/runs/mutants_lib.py). `seed_lifecycle` (tests/pty.rs, no chain): a lock that locks every
seed; the import's words in another order. `b3_node_list` (tests/group.rs, anvil): the chain profile's RPC policy ignored;
failover read as a strict majority; a chain switch that never reads the balances again. `b3_register` (tests/group.rs,
anvil): the registration's first write dropped; the registration the registry holds already not said. Modes `run` and
`check`."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L  # noqa: E402

L.OUT = Path(__file__).parent
L.PREFIX = "2026-11-17-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]
C = "cd clients/scaas-tui && PATH=$HOME/.foundry/bin:$PATH ../../scripts/capped cargo test --locked --offline -j2 "
SEEDS = C + "--features test-hooks --test pty seed_lifecycle"
NODES = C + "--features pqchat,dev-chain-profiles,test-hooks --test group b3_node_list -- --ignored"
REG = C + "--features pqchat,dev-chain-profiles,test-hooks --test group b3_register -- --ignored"
MUTANTS = [
    ("a lock locks every seed",
     [("clients/scaas-tui/src/app.rs", "return vec![Cmd::Overwrite, Cmd::VaultLock { seed }];",
       "let _ = seed; return self.lock_all();")],
     SEEDS),
    ("the import's words reversed",
     [("clients/scaas-tui/src/app.rs", "f.fields.get(IMPORT_WORDS).unwrap_or_default().iter(),",
       "f.fields.get(IMPORT_WORDS).unwrap_or_default().iter().rev(),")],
     SEEDS),
    ("the RPC policy ignored",
     [("clients/scaas-tui/src/chain_profiles.rs", "rpc_policy: pol(p.rpc_policy),", "rpc_policy: pol(Pol::Failover),")],
     NODES),
    ("failover read as a strict majority",
     [("clients/scaas-tui/src/chain_profiles.rs", "Pol::Failover => Policy::Failover,",
       "Pol::Failover => Policy::StrictMajority,")],
     NODES),
    ("a chain switch never reads the balances again",
     [("clients/scaas-tui/src/vm/accounts.rs", "out.extend(self.balance_reads());", "let _ = self.balance_reads();")],
     NODES),
    # (a registration sent on the gateway path survived at 00ec53f0a: equivalent, a registry write is quoted as its payer's
    # own transaction whatever the form's path, `quote_registry_write` takes none; replaced by this one)
    ("a registration's first write dropped",
     # the anchor moved with the registration's flow (review first, dev's SDK of 2026-12-13)
     [("clients/scaas-tui/src/app/registration.rs", "self.registration_next(0)", "self.registration_next(1)")],
     REG),
    ("a registration held already not said",
     [("clients/scaas-tui/src/app/registration.rs", "f.note = Some(REGISTERED);", "f.note = None;")],
     REG),
]

if __name__ == "__main__":
    L.main("b3", MUTANTS)

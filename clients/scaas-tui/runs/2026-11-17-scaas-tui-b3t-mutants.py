# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""scaas-tui plan B3, the tokens slice (CLI-TUI-32 (9)), one mutant per check (the SDK plan's runner form:
clients/scaas-sdk/runs/mutants_lib.py). `creation_takes_a_whole_config` (tests/admin.rs, headless): a struct field held to a
scalar field's bound. `b3_tokens` (tests/group.rs, anvil, feature `admin`): the chain profile's router dropped; an admin form
refused at its prepare but the first. Modes `run` and `check`."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L  # noqa: E402

L.OUT = Path(__file__).parent
L.PREFIX = "2026-11-17-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]
C = "cd clients/scaas-tui && PATH=$HOME/.foundry/bin:$PATH ../../scripts/capped cargo test --locked --offline -j2 "
ADMIN = C + "--features admin --test admin creation_takes_a_whole_config"
TOKENS = C + "--features pqchat,dev-chain-profiles,test-hooks,admin --test group b3_tokens -- --ignored"
MUTANTS = [
    ("a struct field held to a scalar field's bound",
     [("clients/scaas-tui/src/vm/ops.rs", "_ if wide(op, n) => 16 * 1024,", "_ if wide(op, n) => 128,")],
     ADMIN),
    ("the chain profile's router dropped",
     [("clients/scaas-tui/src/chain_profiles.rs", "router: p.router,", "router: None,")],
     TOKENS),
    ("every admin form but the first refused at its prepare",
     [("clients/scaas-tui/src/vm/admin.rs", "let r: a::$req = serde_json::from_value(v).map_err(|_| scaas_sdk::SdkError::Argument)?;\n                    return admin.$f(r).await;",
       "let r: a::$req = serde_json::from_value(v).map_err(|_| scaas_sdk::SdkError::Argument)?;\n                    if n > 0 { return Err(scaas_sdk::SdkError::Argument); }\n                    return admin.$f(r).await;")],
     TOKENS),
]

if __name__ == "__main__":
    L.main("b3t", MUTANTS)

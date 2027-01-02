# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""`b3_topics` (scaas-tui plan S9; tests/group.rs, anvil): the grant a topic's owner types is the one signed, and a post is drawn under its author. `check` | `run [name...]`: clients/scaas-sdk/runs/mutants_lib.py."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L

L.OUT = Path(__file__).parent
L.PREFIX = "2027-01-01-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]

T = (
    "cd scaas-node && ../scripts/capped cargo build --locked --offline -j2 && cd ../clients/scaas-tui && "
    "SCAAS_NODE_BIN=$(realpath ../../scaas-node/target/debug/scaas-node) PATH=$HOME/.foundry/bin:$PATH "
    "../../scripts/capped cargo test --locked --offline -j2 --features pqchat,dev-chain-profiles,test-hooks "
    "--test group b3_topics -- --ignored"
)

MUTANTS = [
    (
        "a grant signed as a revocation",
        [
            (
                "clients/scaas-tui/src/app/topics.rs",
                '            granted: yes_no(f, "granted")?,\n',
                '            granted: !yes_no(f, "granted")?,\n',
            )
        ],
        T,
        "B is a writer, C is none",
    ),
    (
        "an entry drawn under its own id for its author",
        [
            (
                "clients/scaas-tui/src/ui/topics.rs",
                '            put(doc, format!("{}by ", " ".repeat(ind)), &e.author, look, w);\n',
                '            put(doc, format!("{}by ", " ".repeat(ind)), id, look, w);\n',
            )
        ],
        T,
        "not under its author: tomatoes-by-A",
    ),
]

if __name__ == "__main__":
    L.main("s9-topics", MUTANTS)

# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Plan S9b (scaas-tui; tests/dex.rs, render.rs, chat.rs, local; `b3_dex` of tests/group.rs, anvil and scaas-node): an open order by the venue's own names; what an action came to stays on the frame. `check` | `run [name...]`: clients/scaas-sdk/runs/mutants_lib.py."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L

L.OUT = Path(__file__).parent
L.PREFIX = "2027-01-02-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]

S = "clients/scaas-tui/src/"
T = (
    "cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j2 "
    "--features test-hooks --test dex "
)
HASH = T + "an_order_is_known_by_its_hash"

RENDER = T.replace("--test dex ", "--test render ")
LAYOUT = S + "ui/layout.rs"

CHAIN = (
    "cd scaas-node && ../scripts/capped cargo build --locked --offline -j2 && cd ../clients/scaas-tui && "
    "SCAAS_NODE_BIN=$(realpath ../../scaas-node/target/debug/scaas-node) PATH=$HOME/.foundry/bin:$PATH "
    "../../scripts/capped cargo test --locked --offline -j2 --features pqchat,dev-chain-profiles,test-hooks "
    "--test group b3_dex -- --ignored"
)

MUTANTS = [
    (
        "the sell token read by the signed order's spelling",
        [(S + "vm/dex.rs", '(SELL, "sell_token")', '(SELL, "sellToken")')],
        HASH,
        "every term is the order's own",
    ),
    (
        "the same at a real venue: the cancel's form refused",
        [(S + "vm/dex.rs", '(SELL, "sell_token")', '(SELL, "sellToken")')],
        CHAIN,
        '[u0] never shown: "Every line below is what you sign"',
    ),
    (
        "an order known by all it holds",
        [
            (
                S + "vm/dex.rs",
                'Some(format!("order {}", o.get("order_hash")?.as_str()?))',
                'o.get("order_hash").map(|_| format!("order {o}"))',
            )
        ],
        HASH,
        "the selection left the filled order",
    ),
    (
        "a cancel opened on an order of no hash",
        [(S + "app.rs", "Some(crate::vm::target::ORDER_UNNAMED)", "None")],
        HASH,
        "false: Some(Form",
    ),
    (
        "a wrap order's cancel filled from a trade order",
        [(S + "vm/dex.rs", ".filter(|_| op == Op::DexCancel)", ".filter(|_| op != Op::DexTrade)")],
        T + "a_wrap_cancel_takes_no_trade_terms",
        "a trade order's terms",
    ),
    (
        "an endpoint's plain http unsaid by the CLI",
        [("clients/scaas-cli/src/calls.rs", '"plain_http": http.contains(&r.id)', '"plain_http": (false && http.contains(&r.id))')],
        "cd clients/scaas-cli && ../../scripts/capped cargo test --locked --offline -j2 --test cli session_imports_beside_an_open_default",
        '"host":"a.example","label":"open","list":"rpc","plain_http":false',
    ),
    (
        "a note scrolled with the text",
        [
            (
                LAYOUT,
                "        head.extend(note);\n",
                "        keep = keep.start + note.len()..keep.end + note.len();\n        doc.splice(0..0, note);\n",
            )
        ],
        T + "a_dex_note_is_on_the_frame",
        "the note: ",
    ),
    (
        "a long note over the whole view",
        [(LAYOUT, "if head.len() + note.len() > half {", "if false && head.len() + note.len() > half {")],
        RENDER + "a_long_note_leaves_the_text_its_half",
        "said as cut: ",
    ),
    (
        "a cut note kept nowhere",
        [(LAYOUT, "        doc.splice(0..0, note);\n", "        drop(note);\n")],
        RENDER + "a_long_note_leaves_the_text_its_half",
        "the selection: ",
    ),
    (
        "a tall row shown by its end",
        [(LAYOUT, "(keep.end - h).min(keep.start)", "keep.end - h")],
        T + "a_long_order_starts_on_the_frame",
        "its start: ",
    ),
    (
        "a dialog's lines kept as the view's",
        [(S + "app.rs", "if !d.too_small && self.dialog.is_none() {\n            let top", "if !d.too_small {\n            let top")],
        T + "a_dialog_leaves_the_view_on_the_frame",
        "left == right",
    ),
    (
        "a page key clears a note",
        [(S + "app.rs", "matches!(a, Action::PageUp | Action::PageDown)\n", "a != a\n")],
        "cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j2 "
        "--features pqchat,test-hooks --test chat a_page_key_keeps_a_chat_note",
        "left == right",
    ),
]

if __name__ == "__main__":
    L.main("s9b", MUTANTS)

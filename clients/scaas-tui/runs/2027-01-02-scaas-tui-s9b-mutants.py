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
                "hashes.iter().map(|h| h.and_then(key)).collect()",
                'hashes.iter().zip(all).map(|(h, o)| h.and_then(key).map(|_| format!("order {o}"))).collect()',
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
    (
        "a cancel's review without the order it closes",
        [
            (
                "clients/scaas-sdk/src/op/prepared.rs",
                "            review.push(field(CANCELS_ORDER, &h, &h, Source::Derived));\n",
                "            let _ = &h;\n",
            )
        ],
        "cd clients/scaas-sdk && ../../scripts/capped cargo test --locked --offline -j2 --features dex --test dex "
        "cancel_and_wrap_rows_equal_the_vectors",
        "the order it closes",
    ),
    (
        "a cancel reviewed whatever order it closes",
        [(S + "app.rs", "if !crate::vm::dex::closes(k, &shown) {", "if false && !crate::vm::dex::closes(k, &shown) {")],
        T + "a_cancel_closes_the_order_listed",
        "moved by one and reviewed",
    ),
    (
        "a cancel's row without its order",
        [(S + "ui/activity.rs", "    more.extend(closed.map(", "    more.extend(closed.filter(|_| false).map(")],
        T + "a_cancels_row_names_its_order",
        "the row it is known of",
    ),
    (
        "a hash of two orders names one",
        [(S + "vm/dex.rs", "(times.get(&h) == Some(&1))", "(times.get(&h) >= Some(&1))")],
        T + "a_hash_listed_twice_is_no_orders_own",
        "the selection moved",
    ),
    (
        "the DEX's note kept for good",
        [(S + "app.rs", "        if !pages(a) {\n            d.note = None;", "        if false && !pages(a) {\n            d.note = None;")],
        T + "a_dex_note_ends_with_the_next_key",
        'Up: Some(Inert { utf8: "placed: order',
    ),
    (
        "a gateway's silence said as a refusal",
        [(S + "app/topics.rs", "_ => MAYBE_QUEUED,", "_ => NOT_QUEUED,")],
        "cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j2 "
        "--features pqchat,test-hooks --test topics topic_writes_confirmed",
        "a gateway gave no answer",
    ),
    (
        "a cut note the first row leaves behind",
        [(LAYOUT, "if keep.start == 0 {", "if false && keep.start == 0 {")],
        RENDER + "a_cut_note_opens_over_the_first_row",
        "above and in the text",
    ),
]

if __name__ == "__main__":
    L.main("s9b", MUTANTS)

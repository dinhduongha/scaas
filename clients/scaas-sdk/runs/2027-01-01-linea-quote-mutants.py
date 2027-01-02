# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""docs/clients/scaas-sdk.md#linea-local-quote: the mutants its text names, and five of the code's own, each killed by its test:
python3 clients/scaas-sdk/runs/2027-01-01-linea-quote-mutants.py check | run [name]"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import mutants_lib  # noqa: E402

mutants_lib.PREFIX = "2027-01-01-"

Q = "clients/scaas-sdk/src/op/quote.rs"
SU = "clients/scaas-sdk/src/op/submit.rs"
RPC = "clients/scaas-rpc/src/evm.rs"
RUN = "CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2"
# the lib tests at opt-level 0: their build is the largest of the crate
SDK = f"cd clients/scaas-sdk && {RUN} --config profile.dev.package.scaas-sdk.opt-level=0 --features "
CELL = "vault,account,wallet,pqz,pqz-set-n2304-kmax4096"
ZETHER = "vault,account,wallet,zether,zether-anon,dex,admin,classical-roots,test-hooks"
HEAD = f"cd clients/scaas-rpc && {RUN} --lib -- linea_costs_of_a_header"
PACKED = "    Ok((bits.div_ceil(254) as u128).saturating_mul(32))\n"
COMPARED = "map_or(true, |m| cost > m)"
READ = "if row.raised.is_some() {\n                            // confirmed"
MORE = "linea_priority(costs, size, whole).saturating_sub(priority);"


def lib(test):
    return f"{SDK}{CELL},vectors --lib -- {test}"


def pqz(test):
    return f"{SDK}{CELL} --test confidential_pqz -- {test}"


SIZE = lib("linea_size_is_the_chains")
COVERS = lib("linea_figure_covers_every_compressed_size")
WORD = lib("linea_raise_needs_the_persons_word")
PRICED = pqz("linea_debit_is_priced_from_the_header")
ABOVE = pqz("linea_debit_above_its_quote_waits_for_a_new_one")

MUTANTS = [
    (
        "a declined mtx reported as not sent",
        [
            (
                SU,
                "                            Err(SdkError::QuoteRaised(q)) => {\n"
                "                                raised = Some(json!(q));\n"
                "                                *q\n"
                "                            }\n",
                "",
            )
        ],
        WORD,
    ),
    ("the raise dropped", [(Q, MORE, "0u128;")], PRICED),
    ("the raise dropped in the payer's check", [(Q, MORE, "0u128;")], lib("a_payers_linea_raise_is_in_its_step_two")),
    ("the margin 1.0", [(Q, "all.saturating_mul(12)", "all.saturating_mul(10)")], COVERS),
    ("the signed length taken as C", [(Q, PACKED, "    let _ = bits;\n    Ok(n as u128 + 47)\n")], SIZE),
    ("the packing left out", [(Q, PACKED, "    Ok(bits as u128 / 8)\n")], SIZE),
    ("the header's 3 bytes left out", [(Q, "n.saturating_add(3).saturating_mul(8)", "n.saturating_mul(8)")], COVERS),
    (
        "the sender's 20 bytes left out",
        [(Q, "LINEA_ENVELOPE: usize = 20 + 1", "LINEA_ENVELOPE: usize = 1")],
        lib("linea_envelope_is_the_longest"),
    ),
    ("a non-zero rest accepted", [(RPC, "rest.iter().all(|b| *b == 0)", "(rest.len() == 19)")], HEAD),
    ("an unknown version read as 1", [(RPC, "let [1, f0,", "let [_, f0,")], HEAD),
    (
        "an input above 262,144 bytes quoted",
        [(Q, "    if n > LINEA_INPUT {\n", "    if n > 2 * LINEA_INPUT {\n")],
        SIZE,
    ),
    ("the comparison dropped", [(Q, COMPARED, "map_or(true, |_| false)")], WORD),
    ("the comparison dropped, a decrypting operation", [(Q, COMPARED, "map_or(true, |_| false)")], ABOVE),
    ("the comparison above or equal", [(Q, COMPARED, "map_or(true, |m| cost >= m)")], ABOVE),
    (
        "the chain's own fee taken where the local one is larger",
        [(Q, MORE, "linea_priority(costs, size, whole).min(priority).saturating_sub(priority);")],
        PRICED,
    ),
    (
        "the local fee taken where the chain's own is larger",
        [
            (
                Q,
                "            q.max_priority_fee_per_gas = priority.saturating_add(more).to_string();\n",
                "            q.max_priority_fee_per_gas = linea_priority(costs, size, whole).to_string();\n",
            )
        ],
        PRICED,
    ),
    (
        "an unread header priced at the chain's own fees",
        [
            (
                Q,
                "                q.max_cost = String::new();\n                return Ok(());\n",
                "                return Ok(());\n",
            )
        ],
        pqz("linea_debit_of_an_unread_header_is_asked_twice"),
    ),
    (
        "the confirmed quote's stale nonce signed",
        [(SU, READ, READ.replace("row.raised.is_some()", "false"))],
        WORD,
    ),
    (
        "the nonce of a gateway's row read when it was raised",
        [(SU, READ, READ.replace("row.raised.is_some()", "again"))],
        lib("linea_raise_of_a_gateways_row_is_signed_at_a_nonce_read_then"),
    ),
    (
        "a row with a transaction taken as one without",
        [(SU, "row.raised.is_some() && row.raw.is_none()", "row.raised.is_some()")],
        f"{SDK}{ZETHER} --lib -- a_raise_for_a_second_account_leaves_the_first_ones_transaction",
    ),
]

if __name__ == "__main__":
    mutants_lib.main("linea-quote", MUTANTS)

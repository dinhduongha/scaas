# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Mutants of the cost of a message before the consent (plan 2026-12-30-message-cost): M1 the gas table's bytes kept in state
(docs/clients/scaas-sdk.md, gas-bytes-kept), M2 the generator's row of storeMessage, M3 the cost with no session, M4 the consent that
records whether a figure was shown (docs/clients/pqchat-core.md, message-cost). One list per task, chosen by MSGC_TASK=<id>;
record runs/2026-12-30-message-cost-<id>-mutants.txt (full output in the git-ignored .log beside it). runs/mutants_lib.py on
scripts/mutant_guard.py. Each mutant names its killing test and that test's failure text. Usage: MSGC_TASK=<id> python3
runs/2026-12-30-message-cost-mutants.py check | run [name ...]. UNAUDITED tooling."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

FEATURES = (
    "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,dex,admin,classical-roots,app-core,"
    "pqchat-records,near,algorand,cosmos,aptos,solana,soroban,sui,ton"
)
SDK, CHAT = "clients/scaas-sdk/", "clients/pqchat-core/"
CONFIG, GAS, APP = SDK + "src/config.rs", SDK + "src/op/gas.rs", SDK + "src/app_core.rs"
GEN = SDK + "gas/generate.py"
COST, CONSENT, STORES = CHAT + "src/cost.rs", CHAT + "src/consent.rs", CHAT + "src/stores.rs"
CARGO = "CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline"


def sdk(name, target="--lib"):
    """One test of the SDK, by its name in one target."""
    return f"cd clients/scaas-sdk && {CARGO} --features {FEATURES} {target} -- --exact {name}"


def chat(target, name):
    """One test of the chat core, by its name in one target."""
    return f"cd clients/pqchat-core && {CARGO} --test {target} -- --exact {name}"


SPLIT = sdk("op::gas::tests::gas_kept_bytes_split_the_regular_bound")
PARSE = sdk("op::gas::tests::gas_table_kept_bytes_parse")
LENGTH = sdk("app_core::tests::an_app_rows_length_is_a_bytes_argument")
CLASS = sdk("a_class_call_is_quoted_without_its_contract", "--test app_core")
RAISED = sdk("a_class_quote_never_leaves_out_a_fee_the_send_pays", "--test app_core")
TABLE = "python3 -I clients/scaas-sdk/gas/test_generate.py"
PRICED = chat("message_cost", "a_message_is_priced_without_a_session")
NONE = chat("message_cost", "no_figure_is_none_with_its_code")
SEALED = chat("message_cost", "the_sizes_are_sealed_envelopes")
AGAIN = chat("recovery", "a_consent_without_a_figure_is_asked_again_once")

_PAIR = "                split && !own || GAS_KEPT_INPUTS.contains(&p.input.as_str()) && split != own\n"
_UNQUOTED = ".and_then(|f| f.filter(|_| !raised).ok_or(SdkError::GasUnquoted));"
_FIGURE = "crate::op::gas::Figure::whole({}, crate::op::gas::GasSources::both(crate::op::gas::GasFrom::Estimate))"
_CONF = "        let c = self.conf(chain)?;\n        let contract = contract.to_ascii_lowercase();\n"

TASKS = {}
TASKS["M1"] = [
    (
        "the-whole-slope-as-regular-gas",
        [(GAS, "let part = p.regular.filter(|_| b.regular.is_some()).unwrap_or(p.gas);", "let part = p.gas;")],
        SPLIT,
        "panicked",
    ),
    (
        "the-state-part-left-out-of-the-sum",
        [(GAS, "let mut total = b.gas.saturating_add(bytes.0);", "let mut total = b.gas.saturating_add(bytes.1);")],
        SPLIT,
        "panicked",
    ),
    (
        "the-measured-range-not-checked",
        [(GAS, "if p.measured_max.is_some_and(|m| n > m) {", "if p.measured_max.is_some_and(|m| n > m) && false {")],
        SPLIT,
        "above it",
    ),
    (
        "a-part-split-without-its-row",
        [(CONFIG, _PAIR, "                GAS_KEPT_INPUTS.contains(&p.input.as_str()) && !split && own\n")],
        PARSE,
        "the row's missing",
    ),
    (
        "a-row-split-without-its-part",
        [(CONFIG, _PAIR, "                split && !own\n")],
        PARSE,
        "the part's missing",
    ),
    (
        "the-regular-bound-on-the-whole-figure",
        [(CONFIG, "&& (1..=GAS_PER_ITEM_MAX).contains(&gas)", "&& (1..=GAS_PER_BYTE_MAX).contains(&gas)")],
        PARSE,
        "panicked",
    ),
    (
        "no-bound-on-the-regular-part",
        [(CONFIG, "            r <= GAS_PER_BYTE_MAX\n", "            r <= GAS_PER_ITEM_MAX\n")],
        PARSE,
        "1001",
    ),
    (
        "a-split-part-without-its-range",
        [(CONFIG, "                && measured_max.is_some()\n", "")],
        PARSE,
        "panicked",
    ),
    (
        "the-hex-digits-counted-as-bytes",
        [(APP, "then_some(n as u64 / 2)", "then_some(n as u64)")],
        LENGTH,
        "panicked",
    ),
]
TASKS["M2"] = [
    (
        "the-whole-slope-written-as-regular",
        [(GEN, 'line(""), line("_regular")', 'line(""), line("")')],
        TABLE,
        "AssertionError",
    ),
    (
        "a-row-with-one-of-the-two-figures",
        [(GEN, 'if split and not own or p["input"] in KEPT and split != own:', "if split and not own:")],
        TABLE,
        "the part's regular figure stripped",
    ),
    (
        "a-kept-body-priced-as-regular-gas",
        [(GEN, "if any(len(v) > 1 for v in state.values()):", "if False:")],
        TABLE,
        "AssertionError",
    ),
    (
        "a-kept-row-without-its-state-gas",
        [(GEN, "if any(b <= a for a, b in zip(state, state[1:])):", "if False:")],
        TABLE,
        "a kept length without its state gas",
    ),
    (
        "a-range-past-the-largest-length",
        [(GEN, '"measured_max": pts[-1][0],', '"measured_max": 2 * pts[-1][0],')],
        TABLE,
        "AssertionError",
    ),
    (
        "a-line-under-its-points",
        [(GEN, "max(1, *(g - slope * n for n, g in v))", "min(g - slope * n for n, g in v)")],
        TABLE,
        "AssertionError",
    ),
]
TASKS["M3"] = [
    (
        "a-session-required",
        [
            (
                COST,
                _CONF,
                _CONF
                + "        if self.known().await?.is_empty() {\n            return Err(PqChatError::SessionUnknown);\n        }\n",
            )
        ],
        PRICED,
        "SessionUnknown",
    ),
    (
        "the-short-text-for-both-sizes",
        [
            (
                COST,
                "sizes.iter().map(|(_, n)| args(*n)).collect();",
                "sizes.iter().map(|_| args(MessageSize::ShortText.bytes(signer_kind).unwrap_or(0))).collect();",
            )
        ],
        PRICED,
        "Largest",
    ),
    (
        "an-estimate-without-a-row",
        [(APP, _UNQUOTED, f".map(|f| f.unwrap_or_else(|| {_FIGURE.format('100_000')}));")],
        NONE,
        "GasUnquoted",
    ),
    (
        "none-as-a-figure-of-0",
        [(APP, _UNQUOTED, f".map(|f| f.unwrap_or_else(|| {_FIGURE.format('0')}));")],
        NONE,
        "GasUnquoted",
    ),
    (
        "a-request-that-names-the-store",
        [(COST, _CONF, _CONF + "        let _ = self.net.code_hash(&c.chain, &contract).await;\n")],
        PRICED,
        "names the store",
    ),
    (
        "a-size-left-out-of-the-answer",
        [(COST, "sizes.into_iter().zip(quotes).map(cost)", "sizes.into_iter().zip(quotes).take(1).map(cost)")],
        PRICED,
        "Largest",
    ),
    (
        "no-reason-beside-none",
        [(COST, "Err(e) => (None, Some(e.code())),", "Err(_) => (None, None),")],
        NONE,
        "GasUnquoted",
    ),
    (
        "the-largest-message-a-bucket-short",
        [(COST, "(16_384, crate::order::PARENTS_MAX)", "(4_096, crate::order::PARENTS_MAX)")],
        SEALED,
        "panicked",
    ),
    (
        "the-parents-left-out",
        [(COST, "(16_384, crate::order::PARENTS_MAX)", "(16_384, 0)")],
        SEALED,
        "panicked",
    ),
    (
        "a-row-above-its-range-read-as-none-measured",
        [(APP, _UNQUOTED, ".ok()\n            .flatten()\n            .ok_or(SdkError::GasUnquoted);")],
        CLASS,
        "GasCountUnknown",
    ),
]
TASKS["M3"].append(
    (
        "a-raised-fee-left-out-of-the-figure",
        [(APP, "f.filter(|_| !raised).ok_or(", "f.ok_or(")],
        RAISED,
        "Some(Linea)",
    )
)
TASKS["M4"] = [
    (
        "the-consent-taken-as-given",
        [(CONSENT, "let again = p.chain_spend && !p.figure_shown", "let again = false && !p.figure_shown")],
        AGAIN,
        "a figure exists",
    ),
    (
        "an-old-consent-read-as-shown",
        [
            (
                STORES,
                "    #[serde(default)]\n    pub figure_shown: bool,\n",
                '    #[serde(default = "shown")]\n    pub figure_shown: bool,\n',
            ),
            (
                STORES,
                "/// How one message goes on chain",
                "fn shown() -> bool {\n    true\n}\n\n/// How one message goes on chain",
            ),
        ],
        AGAIN,
        "shown true, old true: a figure exists",
    ),
    (
        "asked-at-every-open",
        [(CONSENT, "p.asked) = (false, true, true);", "p.asked) = (false, false, true);")],
        AGAIN,
        "not again",
    ),
    (
        "a-shown-figure-not-recorded",
        [(STORES, "p.figure_shown |= spend == ChainSpend::YesWithFigure;", "p.figure_shown |= false;")],
        AGAIN,
        "shown true, old false: a figure exists",
    ),
    (
        "the-consent-kept-while-asked-again",
        [
            (
                CONSENT,
                "(p.chain_spend, p.figure_shown, p.asked) = (false, true, true);",
                "(p.figure_shown, p.asked) = (true, true);",
            )
        ],
        AGAIN,
        "ChainCostUnconfirmed",
    ),
    (
        "asked-once-and-not-until-answered",
        [(CONSENT, "Ok(again || p.asked)", "Ok(again)")],
        AGAIN,
        "said until it is answered",
    ),
    (
        "asked-after-the-answer",
        [(STORES, "(spend != ChainSpend::No, false)", "(spend != ChainSpend::No, p.asked)")],
        AGAIN,
        "not again",
    ),
]

if __name__ == "__main__":
    task = os.environ.get("MSGC_TASK", "")
    if task not in TASKS:
        sys.exit(f"MSGC_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-30-message-cost")

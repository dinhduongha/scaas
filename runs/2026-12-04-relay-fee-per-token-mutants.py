# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""NODE-JOB-37 (owner rulings 2026-12-04) mutants: each refusal at load of the fee file and the per-token tables, the
resolution order, and the conversion read through the new table; then the Fable review's fixes (2026-12-04: N-1, N-2,
N-5, N-6, N-8, N-9, V-3, V-4). Each mutant removes one rule; its named test must fail.
python3 runs/2026-12-04-relay-fee-per-token-mutants.py check | run [name…]"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import mutants_lib as L

PREFIX = "2026-12-04-relay-fee-per-token"
C = "scaas-node/src/config.rs"


def t(*names):
    return "cd scaas-node && ../scripts/capped cargo test -j 2 --lib -- " + " ".join(names)


OLD = t("config::tests::relay_fee_old_keys_are_refused_by_name")
TAB = t("config::tests::relay_fee_token_tables_parse_or_refuse")
FN = t("config::tests::relay_fee_function_keys_are_checked")
RES = t("config::tests::relay_fee_rule_resolution_order")
FILE = t("config::tests::fee_file_load_and_refusals")
KEYS = t("config::tests::fee_file_keys_are_served_tokens_or_default")
G = "scaas-node/src/guard.rs"
CONV = t("submit::tests::ua_relay_fee_converts_through_the_fee_table", "submit::tests::rate_is_parsed_from_the_fee_table_or_refused")

MUTANTS = [
    ("old_key_accepted", [(C, "if OLD_RELAY_FEE_KEYS.contains(&k.as_str()) {", "if false {")], OLD,
     "relay_fee_old_keys_are_refused_by_name"),
    ("convert_without_rate", [(C, "if r.convert && r.rate.is_none() {", "if false {")], TAB,
     "relay_fee_token_tables_parse_or_refuse"),
    ("convert_without_charge", [(C, "if r.convert && !r.charge {", "if false {")], TAB,
     "relay_fee_token_tables_parse_or_refuse"),
    ("convert_on_any_family", [(C, "if r.convert && !CONVERT_FAMILIES", "if false && !CONVERT_FAMILIES")], TAB,
     "relay_fee_token_tables_parse_or_refuse"),
    ("bare_name_signature", [(C, "if !(sig(f) && f.ends_with(')')) {", "if false {")], FN,
     "relay_fee_function_keys_are_checked"),
    ("unknown_signature", [(C, ".any(|r| !r.entry.is_empty() && r.signature() == f)", ".any(|_| true)")], FN,
     "relay_fee_function_keys_are_checked"),
    ("default_is_a_token", [(C, "if k == \"default\" {\n                default = Some(fee);", "if false {\n                default = Some(fee);")],
     RES, "relay_fee_rule_resolution_order"),
    ("no_default_fallback", [(C, "fees.get(token).or(default).map_or(", "fees.get(token).or(None).map_or(")], RES,
     "relay_fee_rule_resolution_order"),
    ("function_entry_ignored", [(C, ".copied()\n            .unwrap_or(t.rule)", ".map(|_| t.rule)\n            .unwrap_or(t.rule)")],
     RES, "relay_fee_rule_resolution_order"),
    ("fee_tables_in_node_toml", [(C, "if !p.tokens.is_empty() || p.default.is_some() {", "if false {")], FILE,
     "fee_file_load_and_refusals"),
    ("missing_fee_file_ignored", [(C, ".with_context(|| format!(\"FEE_FILE_MISSING: fee_file {}\", path.display()))?;",
                                   ".unwrap_or_default();")], FILE, "fee_file_load_and_refusals"),
    ("unknown_chain_merged", [(C, ".find(|c| c.chain_key() == key)", ".find(|_| true)")], FILE,
     "fee_file_load_and_refusals"),
    ("fee_file_not_merged", [(C, "                .extend(fees);", "                .extend(toml::Table::new());")], FILE,
     "fee_file_load_and_refusals"),
    ("conversion_off", [(C, "    r.rate.filter(|_| r.convert)", "    r.rate.filter(|_| false)")], CONV,
     "ua_relay_fee_converts_through_the_fee_table"),
    ("derived_no_rate_accepted", [(G, "    if c.derived && rate.is_none() {", "    if false {")], CONV,
     "a derived payer, no rate"),
    # review fixes 2026-12-04
    ("derived_rate_without_convert_accepted",
     [(G, "    if c.derived && rate.is_none() {",
       "    if c.derived && crate::config::fee_rule(&rf.fees, default, &c.token, None).rate.is_none() {")], CONV,
     "a derived payer, convert = false"),
    ("hedera_cannot_convert", [(C, '["evm", "hedera", "ton", "solana", "near", "algorand"]', '["evm", "ton", "solana", "near", "algorand"]'),
                               (C, "const CONVERT_FAMILIES: [&str; 6]", "const CONVERT_FAMILIES: [&str; 5]")],
     t("submit::tests::ua_relay_fee_converts_through_the_fee_table", "config::tests::relay_fee_token_tables_parse_or_refuse"),
     "hedera"),
    ("fee_file_reserved_key_accepted", [(C, '"router" | "relay_bound_payee" | "executor" | "targets"\n                ) {',
                                         '"router" | "relay_bound_payee" | "executor" | "targets"\n                ) && false {')],
     KEYS, "fee_file_keys_are_served_tokens_or_default"),
    ("fee_file_unserved_token_accepted", [(C, "(Ok(id), Some(s)) if !s.contains(&id) =>", "(Ok(id), Some(s)) if false && !s.contains(&id) =>")],
     KEYS, "fee_file_keys_are_served_tokens_or_default"),
    ("fee_file_non_token_key_merged", [(C, "(Err(_), _) => Some(format!(", "(Err(_), _) if false => Some(format!(")],
     FILE, "fee_file_load_and_refusals"),
    ("fee_file_non_table_merged", [(C, "} else if !t.is_table() {", "} else if false {")], FILE,
     "fee_file_load_and_refusals"),
    ("fee_file_sibling_key_accepted", [(C, "Some((1, Some(toml::Value::Table(t)))) => t.clone(),", "Some((_, Some(toml::Value::Table(t)))) => t.clone(),")],
     FILE, "fee_file_load_and_refusals"),
    ("fee_file_parse_echoes_a_line", [(C, "                e.message()\n", "                e\n")], FILE,
     "fee_file_load_and_refusals"),
    ("fee_file_errors_unnamed", [(C, "            c.relay_params()\n                .with_context(|| format!(\"fee file {}: chain {key}\", path.display()))?;\n", "")],
     FILE, "fee_file_load_and_refusals"),
    ("function_entry_not_inherited", [(C, "let r = fee_rule_of(ft, &rule,", "let r = fee_rule_of(ft, &FeeRule::NONE,")], TAB,
     "relay_fee_token_tables_parse_or_refuse"),
    ("rate_strict", [(C, "U256::from(amount) * U256::from(self.units) >= U256::from(quote) * U256::from(self.per)",
                      "U256::from(amount) * U256::from(self.units) > U256::from(quote) * U256::from(self.per)")], CONV,
     "panicked"),
]

if __name__ == "__main__":
    L.main("node", MUTANTS, PREFIX)

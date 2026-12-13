# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task A7's mutants (plan 2026-12-04-public-wraps: the node row and lane, PWR-0014), loaded by
runs/2026-12-04-public-wraps-mutants.py. M17's guard forms (the row on another contract kind or another target, the target
check skipped for a relay inner call) and the row's bounds; the lane's forms (M17's pre-read and simulation, M35, M40's
estimate half) follow below them. Each runs one node test; its expected text is the killing test's failure header.
UNAUDITED tooling."""

GUARD = "scaas-node/src/guard.rs"
TYPED = "scaas-node/src/typed.rs"


def node(test):
    return f'cd scaas-node && CAPPED_MEM=6G "$CAPPED" cargo test --lib -- {test}'


def dies(test):
    return f"---- {test} stdout ----"


G_TEST = "guard::tests::a_public_wraps_job_runs_only_on_the_configured_token_factory"
T_TEST = "typed::tests::create_public_wraps_row_builds_the_vector_calldata"

MUTANTS = [
    ("PW-A7-M17-another-target",
     [(GUARD, "        return f.token_factory;\n", "        return true;\n")],
     node(G_TEST), dies(G_TEST)),
    ("PW-A7-M17-relay-inner-target-skipped",
     [(GUARD, "let rule = Rule::OpenFactory;\n                if allowed(rule, &self.facts(chain, target, rule).await?) {",
       "let rule = Rule::OpenFactory;\n                if true {")],
     node(G_TEST), dies(G_TEST)),
    ("PW-A7-M17-another-contract-kind",
     [(TYPED, 'const OF: &[&str] = &["open_factory"];', 'const OF: &[&str] = &["open_factory", "factory"];')],
     node(T_TEST), dies(T_TEST)),
    ("PW-A7-flag-default-on",
     [(GUARD, 'relay_unsigned_public_wraps: match cfg.params.get("relay_unsigned_public_wraps") {\n                None => false,',
       'relay_unsigned_public_wraps: match cfg.params.get("relay_unsigned_public_wraps") {\n                None => true,')],
     node(G_TEST), dies(G_TEST)),
    ("PW-A7-wrap-kind-token-kind-accepted",
     [(TYPED, ".is_none_or(|(k, _)| k > U256::from(1))", ".is_none_or(|(k, _)| k > U256::from(5))")],
     node(T_TEST), dies(T_TEST)),
]

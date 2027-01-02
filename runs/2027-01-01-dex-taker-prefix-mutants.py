#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""A match over one job's gas settles a prefix of its makers (NODE-DEX-0084):
`python3 -I runs/2027-01-01-dex-taker-prefix-mutants.py check | run [name...]`. Rules in mutants_lib.py."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mutants_lib as L  # noqa: E402

TESTS = " ".join(
    [
        "dex::venue::tests::a_match_over",
        "dex::venue::tests::a_prefix_",
        "dex::venue::tests::a_maker_rests",
        "dex::venue::tests::a_foreign_code",
        "dex::venue::tests::a_cap_no_kind",
        "dex::venue::tests::an_open_breaker",
        "dex::venue::tests::a_match_takes",
        "dex::venue::tests::a_refused_order_reads",
        "dex::venue::tests::the_blame_is",
        "dex::venue::tests::an_intake_simulates",
        "dex::venue::tests::heavy_orders",
        "dex::venue::tests::a_check_over",
        "dex::venue::tests::a_revert_of_the_whole",
        "guard::tests::a_dex_lanes",
    ]
)
CMD = f"cd scaas-node && ../scripts/capped cargo test --lib -- {TESTS}"
G, B, V, W = (f"scaas-node/src/{f}.rs" for f in ("guard", "dex", "dex/venue", "gateway"))
PREFIX, BOUND, MIN = "a_match_over", "a_prefix_search", "a_prefix_keeps"
CAUSE, LEAST, START = "a_prefix_refusal", "a_prefix_at_the_minimum", "a_prefix_starts"
MOST, READS, BLAME = "a_match_takes", "a_refused_order_reads", "the_blame_is"
ROOM, CANCEL, LINE = "a_maker_rests", "a_foreign_code", "a_dex_lanes"

MUTANTS = [
    (
        "a-later-maker-first",
        [
            (
                V,
                "            let placed = trial.place_up_to(",
                "            trial.remove(whole.makers[0].0.hash);\n            let placed = trial.place_up_to(",
            )
        ],
        CMD,
        PREFIX,
    ),
    (
        "a-length-never-simulated",
        [
            (
                V,
                "            match self.settles(s).await? {\n",
                "            match if n < first { Sim::Clean } else { self.settles(s).await? } {\n",
            )
        ],
        CMD,
        PREFIX,
    ),
    (
        "the-search-unbounded",
        [(V, "for n in lengths {", "for n in (least..=first).rev() {")],
        CMD,
        BOUND,
    ),
    (
        "a-maker-dropped-for-gas",
        [
            (
                V,
                "                    break self.settle_prefix(&base, &s, sim).await;\n",
                "                    base.remove(s.makers[0].0.hash);\n                    break self.settle_prefix(&base, &s, sim).await;\n",
            )
        ],
        CMD,
        PREFIX,
    ),
    (
        "the-remainder-rests-crossed",
        [(B, "FLAG_IOC != 0 || crossed {", "FLAG_IOC != 0 || (crossed && !out.cut) {")],
        CMD,
        PREFIX,
    ),
    ("no-reason", [(V, '(true, _) => Some("MATCH_SPLIT")', "(true, _) => None")], CMD, PREFIX),
    ("no-remainder-told", [(V, "reason.map(|_| placed.dropped.to_string())", "None")], CMD, PREFIX),
    (
        "a-prefix-under-the-minimum",
        [
            (V, "let least = whole.fewest_makers();", "let least = 1;"),
            (B, "&& (taken >= min_fill(&t.order)", "&& (out.cut || taken >= min_fill(&t.order)"),
        ],
        CMD,
        MIN,
    ),
    (
        "a-starved-check-is-the-takers",
        [(V, 'Err(SimError::Revert(r)) if r.starts_with("UAVerifyGas") => Ok(Sim::Gas),', "")],
        CMD,
        PREFIX,
    ),
    (
        "a-burnt-call-is-the-nodes",
        [(V, "Err(SimError::Transport(r)) if crate::chain::halted(&r) => Ok(Sim::Gas),", "")],
        CMD,
        PREFIX,
    ),
    (
        "no-room-check",
        [(V, "if o.flags & FLAG_IOC == 0 {\n            self.maker_fits", "if false {\n            self.maker_fits")],
        CMD,
        ROOM,
    ),
    (
        "the-room-check-of-a-taker-too",
        [(V, "if o.flags & FLAG_IOC == 0 {\n            self.maker_fits", "if true {\n            self.maker_fits")],
        CMD,
        ROOM,
    ),
    ("the-room-off-by-one", [(V, "Ok(gas) if gas <= room => Ok(()),", "Ok(gas) if gas < room => Ok(()),")], CMD, ROOM),
    ("a-heavy-taker-not-named", [(V, "(least > 1 || own > ordinary)", "least > 1")], CMD, ROOM),
    ("foreign-cancels-batched", [(V, ".partition(|p| p.4)", ".partition(|_| false)")], CMD, CANCEL),
    (
        "every-wallets-cancel-alone",
        [(V, "is_contract(&code) && sig_cap(&code, self.clone_codehash) == ERC1271_GAS", "is_contract(&code)")],
        CMD,
        CANCEL,
    ),
    (
        "a-7702-account-is-foreign",
        [
            (
                V,
                "is_contract(&code) && sig_cap(&code, self.clone_codehash) == ERC1271_GAS",
                "sig_cap(&code, self.clone_codehash) == ERC1271_GAS",
            )
        ],
        CMD,
        CANCEL,
    ),
    ("the-line-at-every-cap", [(G, "(!rest.is_empty()).then(||", "true.then(||")], CMD, LINE),
    ("the-dearest-taker-at-every-cap", [(G, "caps.find(|c| 2 * c <= free)", "caps.next()")], CMD, LINE),
    ("two-of-a-kind-off-by-one", [(G, "2 * c <= free", "2 * c < free")], CMD, LINE),
    (
        "no-kind-fits-and-all-rest",
        [(G, "taker.or(verify_cap(0)).unwrap_or_default()", "taker.unwrap_or_default()")],
        CMD,
        LINE,
    ),
    (
        "the-room-under-no-kind",
        [(G, "(taker, free.saturating_sub(taker))", "(taker, free.saturating_sub(taker).max(50_000))")],
        CMD,
        "a_cap_no_kind",
    ),
    (
        "orders-under-an-open-breaker",
        [
            (
                W,
                "if let Err(e) = open_chain(&s, r.chain) {",
                "if let (true, Err(e)) = (false, open_chain(&s, r.chain)) {",
            )
        ],
        CMD,
        "an_open_breaker",
    ),
    (
        "every-dex-door-under-the-breaker",
        [
            (
                W,
                "fn venue(s: &AppState, chain: u64) -> Result<Arc<Venue>, Reply> {\n",
                "fn venue(s: &AppState, chain: u64) -> Result<Arc<Venue>, Reply> {\n    open_chain(s, chain)?;\n",
            )
        ],
        CMD,
        "an_open_breaker",
    ),
    (
        "gas-is-always-the-cause",
        [(V, "        if sim == Sim::Gas {\n", "        if sim != Sim::Clean {\n")],
        CMD,
        CAUSE,
    ),
    ("no-settlement-asked-why", [(V, "matches!(asked.await, Ok((true, 0)))", "asked.await.is_err()")], CMD, CAUSE),
    (
        "any-revert-is-gas",
        [(V, "Some(d) => d.is_empty() ||", "Some(d) => !d.is_empty() ||")],
        CMD,
        CAUSE,
    ),
    (
        "the-minimum-never-simulated",
        [(V, "lengths.retain(|n| *n <= shorter);", "lengths.retain(|n| *n <= shorter && *n > least);")],
        CMD,
        LEAST,
    ),
    (
        "refused-before-the-minimum-was-tried",
        [
            (V, "if s.makers.len() == least", "if s.makers.len() >= least"),
            (V, "lengths.dedup();", "lengths.truncate(1);"),
        ],
        CMD,
        LEAST,
    ),
    (
        "every-maker-in-one-match",
        [(B, "self.place_up_to(MAX_MAKERS, hash", "self.place_up_to(usize::MAX, hash")],
        CMD,
        MOST,
    ),
    (
        "the-limit-not-named",
        [(V, "                    if placed.cut {\n", "                    if false {\n")],
        CMD,
        MOST,
    ),
    ("a-cut-without-a-further-maker", [(B, "if makers.len() == most {", "if makers.len() + 1 == most {")], CMD, MOST),
    ("answers-as-they-come", [(V, ".buffered(READS_AT_ONCE)", ".buffer_unordered(READS_AT_ONCE)")], CMD, BLAME),
    ("one-read-at-a-time", [(V, ".buffered(READS_AT_ONCE)", ".buffered(1)")], CMD, READS),
    ("more-reads-at-once", [(V, "const READS_AT_ONCE: usize = 16;", "const READS_AT_ONCE: usize = 17;")], CMD, READS),
    (
        "a-fourth-round",
        [(V, "const MAX_ROUNDS: usize = 3;", "const MAX_ROUNDS: usize = 4;")],
        CMD,
        "an_intake_simulates",
    ),
    (
        "no-guess-of-the-first-length",
        [(V, "let first = guess.clamp", "let first = (shorter + 0 * guess).clamp")],
        CMD,
        START,
    ),
    (
        "the-room-over-2-24",
        [(V, "Ok(self.settle_cap().await?.min(crate::guard::MAX_TX_GAS))", "self.settle_cap().await")],
        CMD,
        START,
    ),
    (
        "an-estimate-is-the-endpoints",
        [(V, "gas.await.map_err(|e| classify_sim(&e))", "gas.await.map_err(|e| classify(&e))")],
        CMD,
        "a_check_over",
    ),
    (
        "any-revert-of-the-call-is-the-takers",
        [
            (
                V,
                "Err(if named { bad(text) } else { down(text) })",
                "Err(if true || named { bad(text) } else { down(text) })",
            )
        ],
        CMD,
        "a_revert_of_the_whole",
    ),
    ("an-unmined-fill-unsaid", [(V, '(_, true) => Some("EARLIER_FILL_NOT_MINED"),', "(_, true) => None,")], CMD, MIN),
    ("heavy-at-rest-off-by-one", [(V, ".filter(|g| *g > room)", ".filter(|g| *g + 1 > room)")], CMD, "heavy_orders"),
]

if __name__ == "__main__":
    L.main("venue", MUTANTS, prefix="2027-01-01-dex-taker-prefix")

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
        "guard::tests::a_dex_lanes",
    ]
)
CMD = f"cd scaas-node && ../scripts/capped cargo test --lib -- {TESTS}"
G, B, V, W = (f"scaas-node/src/{f}.rs" for f in ("guard", "dex", "dex/venue", "gateway"))
PREFIX, BOUND, MIN = "a_match_over", "a_prefix_search", "a_prefix_keeps"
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
                "            if self.settles(s).await? {\n                return",
                "            if n < first || self.settles(s).await? {\n                return",
            )
        ],
        CMD,
        PREFIX,
    ),
    (
        "the-search-unbounded",
        [(V, "for n in [first, first / 2, first / 4, first / 8, 1] {", "for n in (1..=first).rev() {")],
        CMD,
        BOUND,
    ),
    (
        "a-maker-dropped-for-gas",
        [
            (
                V,
                "                    split = true;\n",
                "                    base.remove(s.makers[0].0.hash);\n                    split = true;\n",
            )
        ],
        CMD,
        PREFIX,
    ),
    (
        "the-remainder-rests-crossed",
        [(B, "FLAG_IOC != 0 || crossed {", "FLAG_IOC != 0 || (crossed && most == usize::MAX) {")],
        CMD,
        PREFIX,
    ),
    ("no-reason", [(V, 'split.then_some("MATCH_SPLIT_FOR_GAS")', "None")], CMD, PREFIX),
    ("no-remainder-told", [(V, "split.then(|| placed.dropped.to_string())", "None")], CMD, PREFIX),
    (
        "a-prefix-under-the-minimum",
        [(B, "&& (taken >= min_fill(&t.order) ||", "&& (most < usize::MAX || taken >= min_fill(&t.order) ||")],
        CMD,
        MIN,
    ),
    (
        "a-starved-check-is-the-takers",
        [(V, 'Err(SimError::Revert(r)) if r.starts_with("UAVerifyGas") => Ok(false),', "")],
        CMD,
        PREFIX,
    ),
    (
        "a-burnt-call-is-the-nodes",
        [(V, "Err(SimError::Transport(r)) if crate::chain::halted(&r) => Ok(false),", "")],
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
    ("a-heavy-taker-not-named", [(V, "        if own > ordinary {\n", "        if false {\n")], CMD, ROOM),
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
]

if __name__ == "__main__":
    L.main("venue", MUTANTS, prefix="2027-01-01-dex-taker-prefix")

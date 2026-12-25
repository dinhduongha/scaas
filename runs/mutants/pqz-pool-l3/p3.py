# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Pre-merge review of f95a4f13d (Tasks 14-26), its P3 rows LA-6 (the seed of a hidden line through a pass, a kept change) and LR-4
# (a pass to one's own request).
_WP3 = f"{UA}/src/facade/pqz_pool/withdraw.rs"
_RP3 = f"{UA}/src/facade/pqz_pool/recover.rs"
_SEED_P3 = ua_test("--features vectors --test pqz_pool_opening -- --exact change_of_a_hidden_line_keeps_its_seed")

TASKS["p3"] = [
    (
        "pass-hides-that-the-payee-learns-the-deposit",
        [(_WP3, "                if rules.opening && has != p.hidden_line {\n", "                if rules.opening && !has && p.hidden_line {\n")],
        _SEED_P3,
        "the line not told",
    ),
    (
        "pass-hands-no-seed-on",
        [(_WP3, "                        seed_leg: Zeroizing::new(if rules.opening {\n", "                        seed_leg: Zeroizing::new(if false {\n")],
        _SEED_P3,
        "the next payee's scan",
    ),
    (
        "followed-change-loses-its-seed",
        [(_RP3, "                k: if other.is_some() { 0 } else { e.k },\n                ..e.clone()\n", "                k: if other.is_some() { 0 } else { e.k },\n                seed_leg: Zeroizing::new([0; 32]),\n                ..e.clone()\n")],
        _SEED_P3,
        "the recovered change",
    ),
    (
        "own-request-shown-as-another-owners",
        [(_RP3, "                        if n.e.other && self.address(", "                        if false && self.address(")],
        ua_test("--features vectors --test pqz_pool_recover -- --exact lines::pass_to_ones_own_request_is_no_other_owners"),
        "own true: whose",
    ),
    (
        "any-owner-taken-for-this-handle",
        [(_RP3, "self.address(h.set, h.m, version, k)? == *n.e.word {", "self.address(h.set, h.m, version, k)? != [0; 8] {")],
        ua_test("--features vectors --test pqz_pool_recover -- --exact lines::pass_to_ones_own_request_is_no_other_owners"),
        "own false: whose",
    ),
]

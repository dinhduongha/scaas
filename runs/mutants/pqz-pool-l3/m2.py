# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Pre-merge review of f95a4f13d (Tasks 14-26), its verified P2 rows LS-1, LR-1 (L2-1), LR-2, L2-2, L1-1, L1-2 and L1-3: each
# mutant puts the reviewed behaviour back and is killed by its named test, run alone, with that test's own failure text.
_FM2 = f"{UA}/src/facade/pqz.rs"
_RM2 = f"{UA}/src/facade/pqz_pool/read.rs"
_CM2 = f"{UA}/src/facade/pqz_pool/recover.rs"
_DM2 = "clients/ua-dart/lib/src/pqz_pool.dart"


def _tm2(test, name):
    return ua_test(f"--features vectors --test {test} -- --exact {name}")


def _dm2(name):
    return (
        "cd clients/ua-dart && ../../scripts/capped dart test test/pqz_pool_test.dart --reporter expanded"
        f" --plain-name '{name}'"
    )


_PAYOUT_M2 = _tm2("pqz_pool_link", "offchain_payout_never_reaches_the_registry_key")

TASKS["m2"] = [
    (
        "payout-of-an-offchain-token-read-by-its-mode",
        [(_FM2, "if offchain(f)? || lo_u64(&mode, 22, 1)? != 0 {", "if lo_u64(&mode, 22, 1)? != 0 {")],
        _PAYOUT_M2,
        "auditRead, the mode",
    ),
    (
        "payout-of-an-offchain-token-read-by-its-slot0",
        [(_FM2, "if offchain(f)? || lo_u64(&mode, 22, 1)? != 0 {", "if offchain(f)? {")],
        _PAYOUT_M2,
        "auditRead, slot 0",
    ),
    (
        "pending-deposit-told-by-its-leaf-index",
        [(_RM2, "(self.status == 2).then_some(self.leaf_index)", "(self.leaf_index != PENDING).then_some(self.leaf_index)")],
        _tm2("pqz_pool_scan", "two_pending_deposits_kept_apart"),
        "both pending",
    ),
    (
        "locked-scan-answers-nothing-found",
        [
            (_RM2, "        self.with(|_| Ok(()))?;\n", ""),
            (_RM2, "                Err(e) => return Err(e),\n            }\n        }\n", "                Err(_) => {}\n            }\n        }\n"),
        ],
        _tm2("pqz_pool_scan", "scan_of_a_locked_wallet_is_key_revoked"),
        "incoming, creator false",
    ),
    (
        "unknown-value-creator-line-returns-no-entry",
        [(_CM2, "        let mut e = n.e;\n        if !n.known {\n", "        let mut e = n.e;\n        if !n.known && r.p.creator {\n            return Ok(None);\n        }\n        if !n.known {\n")],
        _tm2("pqz_pool_recover", "lines::unknown_value_line_under_creator"),
        "an entry",
    ),
    (
        "dart-digest-lane-of-q-hashed",
        [(_DM2, "  _canonical(d, ty, m);\n  final sh", "  final sh")],
        _dm2("pqz_digest_lane_of_q_refused"),
        "root w0 0",
    ),
    (
        "dart-custody-over-a-family-1-record",
        [(_DM2, " || _uint(r['family'], 8) != BigInt.two", "")],
        _dm2("pqz_custody_rows"),
        "A/kem: family 1",
    ),
    (
        "dart-custody-over-another-uas-record",
        [(_DM2, "!_same(_sized(r['ua'], 32), msig) || ", "")],
        _dm2("pqz_custody_rows"),
        "A/kem: another UA",
    ),
    (
        "dart-custody-record-not-compared",
        [(_DM2, "      _fieldsShown(attested, {'fields': record}) &&\n", "")],
        _dm2("pqz_display_rows"),
        "custody: denomination",
    ),
]

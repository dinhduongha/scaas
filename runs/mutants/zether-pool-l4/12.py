# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 12 (dedications: ZAP-0087, ZAP-0077's dedication row): each mutant drops one refusal, one direction or one fact of the
# notice, and is killed by the assertion that names it.
_D = "clients/scaas-sdk/src/confidential/pool_dedications.rs"
_T = "--lib confidential::pool_dedications::tests"
_BAD = sdk_test(f"{_T}::dedication_lists_refused", POOL)
_ISS = sdk_test(f"{_T}::dedication_decides_the_issuance", POOL)
_KEPT = sdk_test(f"{_T}::dedications_confirmed_and_kept", POOL)
_NOTE = sdk_test(f"{_T}::payment_notice_follows_the_count", POOL)
_POINT = sdk_test(f"{_T}::dedication_point_is_display_data", POOL)
TASKS["12"] = [
    ("ded-contradiction-accepted", [(_D, "if !ok || broken {", "if !ok || (broken && false) {")], _BAD, "the held token under another version"),
    ("ded-held-rows-ignored", [(_D, "held.rows.iter().chain(&out).any(", "out.iter().any(")], _BAD, "the held token under another version"),
    ("ded-own-rows-ignored", [(_D, "held.rows.iter().chain(&out).any(", "held.rows.iter().any(")], _BAD, "two versions of one token"),
    ("ded-1025-accepted", [(_D, "entries.len() > POOL_DEDICATIONS_MAX", "entries.len() > POOL_DEDICATIONS_MAX + 1")], _BAD, "1,025 entries"),
    ("ded-unlisted-version-accepted", [(_D, "on.versions.contains(&e.version) &&", "(on.versions.contains(&e.version) || true) &&")], _BAD, "an unlisted version"),
    ("ded-other-version-on-per-version-handle", [(_D, "only.is_none_or(|v| v == e.version)", "only.is_none_or(|_| true)")], _BAD, "another version on a per-version handle"),
    ("ded-unconfirmed-issues", [(_D, "if !self.confirmed || !self.known.contains(&version) {", "if false {")], _KEPT, "dedications_confirmed_and_kept"),
    ("ded-new-version-issues", [(_D, "if !self.confirmed || !self.known.contains(&version) {", "if !self.confirmed {")], _ISS, "dedication_decides_the_issuance"),
    ("ded-token-under-shared-version", [(_D, "if other_version || (", "if (other_version && false) || (")], _ISS, "the token under a shared version"),
    ("ded-version-for-another-token", [(_D, "(its.peek().is_some() && !its.any(here))", "false")], _ISS, "another token under its version"),
    ("ded-version-per-chain", [(_D, "self.rows.iter().filter(|r| r.version == version).peekable();", "self.rows.iter().filter(|r| r.version == version && r.chain_uid == *chain_uid).peekable();")], _ISS, "another chain under its version"),
    ("ded-shared-version-dedicated-later", [(_D, "if !shared && !out.rows", "if (!shared || true) && !out.rows")], _ISS, "dedication_decides_the_issuance"),
    ("ded-confirmation-replaces-the-list", [(_D, "held(sdk, seed, h, ua).await?.confirm(entries, listed)?", "Held::default().confirm(entries, listed)?")], _KEPT, "dedications_confirmed_and_kept"),
    ("ded-point-always-named", [(_D, "on.points.get(&e.version).copied()", "Some(on.points.get(&e.version).copied().unwrap_or_default())")], _POINT, "dedication_point_is_display_data"),
    ("notice-pending-shown-as-published", [(_D, "latest.filter(|_| count > 0)", "latest.or(pending.first().copied())")], _NOTE, "signed, not landed"),
    ("notice-pending-after-landing", [(_D, "|seq| *seq >= count", "|seq| *seq + 1 >= count")], _NOTE, "landed"),
]

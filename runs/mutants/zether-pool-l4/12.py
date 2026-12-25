# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 12 (dedications: ZAP-0087, ZAP-0077's dedication row): each mutant drops one refusal, one direction or one fact of the
# notice, and is killed by the assertion that names it.
_SHELF = "clients/scaas-sdk/src/confidential/pool_shelf.rs"
_D = "clients/scaas-sdk/src/confidential/pool_dedications.rs"
_E = "clients/scaas-sdk/src/confidential/receive.rs"
_PR = "clients/scaas-sdk/src/confidential/pool_receive.rs"
_T = "--lib confidential::pool_dedications::tests"
_BAD = sdk_test(f"{_T}::dedication_lists_refused", POOL)
_ISS = sdk_test(f"{_T}::dedication_decides_the_issuance", POOL)
_KEPT = sdk_test(f"{_T}::dedications_confirmed_and_kept", POOL)
_NOTE = sdk_test("--lib confidential::pool_receive::tests::payment_notice_follows_the_count", POOL)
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
    ("ded-confirmation-replaces-the-list", [(_D, "|l: Held| l.confirm(entries, listed)", "|_: Held| Held::default().confirm(entries, listed)")], _KEPT, "dedications_confirmed_and_kept"),
    ("ded-point-always-named", [(_D, "on.points.get(&e.version).copied()", "Some(on.points.get(&e.version).copied().unwrap_or_default())")], _POINT, "dedication_point_is_display_data"),
    ("notice-pending-shown-as-published", [(_E, "published: f.latest(),", "published: f.latest().or(pending.first().map(|p| p.version)),")], _NOTE, "signed, not landed"),
    ("notice-pending-after-landing", [(_E, "u64::from(p.seq) < count {", "u64::from(p.seq) + 1 < count {")], _NOTE, "landed"),
    # each half of the one-to-one rule of a chain
    ("ded-one-token-two-versions", [(_D, "(r.token == token) != (r.version == e.version)", "r.token != token && r.version == e.version")], _BAD, "the held token under another version"),
    ("ded-one-version-two-tokens", [(_D, "(r.token == token) != (r.version == e.version)", "r.token == token && r.version != e.version")], _BAD, "the held version for another token"),
    ("ded-chain-not-read-accepted", [(_D, "let on = listed.get(&chain_uid).ok_or(SdkError::Argument)?;", "let any = Listed { versions: vec![e.version], ..Default::default() };\n        let on = listed.get(&chain_uid).unwrap_or(&any);")], _BAD, "a chain with no list read"),
    ("ded-entry-kept-twice", [(_D, "if !shared && !out.rows.iter().any(same) {", "if !shared && !(out.rows.iter().any(same) && false) {")], _BAD, "an entry held already is kept once"),
    # the confirmation itself
    ("ded-known-taken-as-confirmed", [(_D, "if !self.confirmed || !self.known.contains(&version) {", "if !self.known.contains(&version) {")], _ISS, "known, not confirmed"),
    ("ded-confirmation-not-marked", [(_D, "        out.confirmed = true;\n", "")], _KEPT, "dedications_confirmed_and_kept"),
    ("ded-listed-versions-not-known", [(_D, "            out.known.extend(&l.versions);", "            let _ = l;")], _KEPT, "dedications_confirmed_and_kept"),
    # what is shown
    ("ded-elsewhere-shown-as-shared", [(_D, "None if any => ZetherAnonVersionUse::DedicatedElsewhere,", "None if any && false => ZetherAnonVersionUse::DedicatedElsewhere,")], _ISS, "dedication_decides_the_issuance"),
    ("ded-unconfirmed-shown-as-shared", [(_D, "None if self.confirmed && self.known.contains(v) => {", "None if self.confirmed => {")], _ISS, "dedication_decides_the_issuance"),
    ("ded-earlier-names-a-dedicated-version", [(_D, ".filter(|v| !dedicated.contains(v))", ".filter(|_| true)")], _POINT, "dedication_point_is_display_data"),
    ("ded-earlier-names-later-versions", [(_D, ".take_while(|v| *v != version)", ".filter(|v| *v != version)")], _POINT, "dedication_point_is_display_data"),
    ("notice-published-at-count-zero", [(_E, "published: f.latest(),", "published: f.latest().or(Some(0)),")], _NOTE, "nothing"),
    # the list in clear in the store
    ("ded-list-kept-in-clear", [(_PR, "        let body = json!({\"recordType\": kind, \"uaScope\": of_the_ua(kind), \"plaintext\": hex(plain)});", "        if kind == Self::LIST.0 {\n            return Ok(hex(plain));\n        }\n        let body = json!({\"recordType\": kind, \"uaScope\": of_the_ua(kind), \"plaintext\": hex(plain)});"), (_PR, "        let body = json!({\"recordType\": kind, \"uaScope\": of_the_ua(kind), \"record\": sealed});", "        if kind == Self::LIST.0 {\n            return Ok(Zeroizing::new(unhex(sealed)?));\n        }\n        let body = json!({\"recordType\": kind, \"uaScope\": of_the_ua(kind), \"record\": sealed});")], _KEPT, "the list sealed"),
    # a store lock taken around the store's own: `MemoryStore` has one for every name
    ("ded-confirmation-under-a-second-lock", [(_SHELF, "    fn session_index(&self) -> String {", "    pub(crate) fn sdk(&self) -> &Sdk {\n        self.sdk\n    }\n\n    fn session_index(&self) -> String {"), (_D, "    listed: &BTreeMap<W, Listed>,\n) -> Result<Held, SdkError> {\n    begin_again(at).await?;\n", "    listed: &BTreeMap<W, Listed>,\n) -> Result<Held, SdkError> {\n    let _one = at.sdk().store.lock(\"dedications\".into()).await.map_err(crate::vault::io)?;\n    begin_again(at).await?;\n")], _KEPT, "a lock taken twice"),
]

# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The round-end review's fixes in ua-rs (scratchpad STATUS rows; ARCH-POS-0037): each mutant undoes one fix and is killed
# by the test that was red before it, with that test's own failure text.
_DEP = f"{UA}/src/wallet/pool/deposit.rs"
_HID = f"{UA}/src/wallet/pool/hidden.rs"
_SCAN = f"{UA}/src/wallet/pool/scan.rs"
_CUS = f"{UA}/src/wallet/pool/custody.rs"
_DEL = f"{UA}/src/wallet/pool/delivery.rs"
_RQ = f"{UA}/src/wallet/pool/ragequit.rs"
_EXIT = ua_test("--features zether,vectors,fam-evm --test zether_pool_ragequit_exit creator_line")
_HIDT = ua_test("--features zether,vectors,fam-evm --test zether_pool_deposit_hidden creator_deposit")
_DEPT = ua_test("--features zether,fam-evm --test zether_pool_deposit msig_slots")
_POL = f"{UA}/src/wallet/policy.rs"
_KEM = f"{UA}/src/wallet/kem.rs"
_POOL = f"{UA}/src/wallet/pool.rs"
_ROUT = ua_test("--features zether,vectors,fam-evm --test zether_pool_routes generic_route_refuses_the_pool_structs")
_PKT = ua_test("--features zether,vectors,fam-evm --test zether_pool_payment_kem payment_kem_record_signed")
_SEED = ua_test("--features zether,fam-evm --test zether_pool_deposit wallet_key_of_another_wallet")
_UAS = f"{UA}/src/wallet/uasig.rs"
_E3T = ua_test("--features zether,vectors,fam-evm --test zether_pool_routes digest_routes_refuse_the_pool_purpose")
_E6T = ua_test("--features zether,vectors,fam-evm --test zether_pool_ragequit_exit msig_depositor_ragequit")
_REC = f"{UA}/src/wallet/pool/recover.rs"
_RECT = ua_test("--features zether,vectors,fam-evm --test zether_pool_recover change_index_not_above")
_NONT = ua_test("--features zether,vectors,fam-evm --test zether_pool_recover public_nonce_window")
_SCT = ua_test("--features zether,vectors,fam-evm --test zether_pool_scan scan_after_lock")
_F8T = ua_test("--features zether,vectors,fam-evm --test zether_pool_scan display_shows_the_validated")
_CMD = f"{UA}/src/facade/zether_pool/cmd.rs"
_B10T = ua_test("--features zether,vectors,fam-evm --test zether_pool_cmd pool_commands_json")
_WD = f"{UA}/src/wallet/pool/withdraw.rs"
_F6T = ua_test("--features zether,vectors,fam-evm --test zether_pool_ragequit_exit lock_waits_for_the_pools")
_F7T = ua_test("--features zether,vectors,fam-evm --test zether_pool_cmd view_key_bytes_leave")
_KEYS = f"{UA}/src/facade/zether_pool/keys.rs"
_A9D = ua_test("--features zether,vectors,fam-evm --test zether_pool_keys release_digest_without_a_build")
_A9L = ua_test("--features zether,vectors,fam-evm --test zether_pool_keys one_build_per_key")
_E9T = ua_test("--features zether,vectors,fam-evm --test zether_pool_scan resend_rebuild_refused")
_F4T = ua_test("--features zether,vectors,fam-evm --test zether_pool_delivery delivered_own_note_address_refused")
_WIRE = f"{UA}/src/facade/zether_pool/wire.rs"
_A7R = ua_test("--features zether,vectors,fam-evm --test zether_pool_recover recover_repeats_the_scan_bounds")
_A7C = ua_test("--features zether,vectors,fam-evm --test zether_pool_cmd the_largest_command_fits_the_cap")
_A6T = ua_test("--features zether,vectors,fam-evm --test zether_pool_delivery open_stores_a_key")
_UAC = "clients/ua-c/src/lib.rs"
_F7C = ("cd clients/ua-c && CARGO_INCREMENTAL=0 ../../scripts/capped cargo build --locked --offline && "
        "python3 -m unittest tests.test_vectors -k test_view_key_rows")
_HSEED = ua_test("--features zether,vectors,fam-evm --test zether_pool_deposit_hidden zether_key_of_another")

TASKS["rv"] = [
    # cx-F-3 (ZAP-0033, ZAP-0059): a CREATOR deposit for another owner carries passed = 1, in every builder and rebuild
    (
        "cxF3-public-deposit-unpassed",
        [(_DEP, "            passed: deposit_passed(args.creator, args.payee.is_some()),", "            passed: false,")],
        _EXIT,
        "CREATOR for another owner: PASSED",
    ),
    (
        "cxF3-hidden-deposit-unpassed",
        [(_HID, "            passed: deposit_passed(args.creator, args.payee.is_some()),", "            passed: false,")],
        _HIDT,
        "creator true",
    ),
    (
        "cxF3-passed-under-lineage",
        [(_DEL, "    creator && payee\n", "    creator || payee\n")],
        _EXIT,
        "LINEAGE: PAIR",
    ),
    (
        "cxF3-resend-rebuilds-unpassed",
        [(_SCAN, "                    passed: deposit_passed(creator, true),", "                    passed: false,")],
        _EXIT,
        "the resend rebuilds the passed deposit",
    ),
    (
        "cxF3-custody-rebuilds-pair",
        [(_CUS, "        let tag = right_tag(deposit_passed(creator, payee.is_some()));", "        let tag = right_tag(false);")],
        _DEPT,
        "CREATOR: PASSED rebuilt",
    ),
    # cx-F-4 (ARCH-POS-0031 ruling 11): the depositor's own CREATOR ragequit of a note it made for another owner
    (
        "cxF4-creator-opening-unused",
        [(_RQ, "        let (note, a, d) = if args.creator {", "        let (note, a, d) = if false {")],
        _EXIT,
        "the depositor's ragequit of the root",
    ),
    (
        "cxF4-foreign-head-refused",
        [(_RQ, "                if e.mark != POOL_MARK_HEAD || e.position != u64::from(index) {", "                if true {")],
        _EXIT,
        "the depositor's ragequit of the payee's change",
    ),
    # A-4 (plan call 13 (a), ZAP-0075): the generic typed route refuses a pool struct unless Expect::Any
    (
        "A4-typed-by-signs-pool-struct",
        [(_POL, "    if pool_struct(td) && !matches!(expect, Expect::Any(_)) {", "    if false {")],
        _ROUT,
        "sign_typed_by, native key",
    ),
    # cx-F-2 (ZAP-0054, CLI-UAL-0014): a payment KEM record signs only this seed's key
    (
        "cxF2-foreign-kem-key-signed",
        [(_KEM, "?.kem_pk_hash() != key.kem_pk_hash() {", "?.kem_pk_hash() != key.kem_pk_hash() && false {")],
        _PKT,
        "another seed's key for the same UA",
    ),
    # E-5 (ZAP-0053): the cosigner's member is the msig structure's, never the caller's list alone
    (
        "E5-member-from-callers-list",
        [(_DEP, "            if !msig_ids(&depositor, first, *current)?.contains(&member) {", "            if false {")],
        _DEPT,
        "an outsider in the members as read",
    ),
    # cx-F-1 (ZAP-0053, ZAP-0074): a wallet key signs only for a spend handle of its own wallet
    (
        "cxF1-deposit-key-of-another-wallet",
        [(_POOL, "            Some(s) if s != self.secret.store_id() => Err(Error::Argument),", "            Some(s) if s != self.secret.store_id() && false => Err(Error::Argument),")],
        _SEED,
        "UA key: another wallet's handle",
    ),
    (
        "cxF1-hidden-key-of-another-wallet",
        [(_HID, "        if zkey.store_id() != self.secret.store_id() {", "        if false {")],
        _HSEED,
        "another wallet's handle",
    ),
    (
        "cxF1-custody-key-of-another-wallet",
        [(_CUS, "        self.same_wallet(key)?;\n", "")],
        _SEED,
        "custody: another wallet's handle",
    ),
    # E-3 (owner ruling 2026-12-16; ZAP-0053, ZAP-0075): both msig builders refuse PURPOSE_PAYMENT_KEM on the digest route
    (
        "E3-msig-signs-payment-kem-digest",
        [(_UAS, "    if *purpose == crate::ua_portable::purpose_payment_kem() {", "    if false {")],
        _E3T,
        "msig_sig, native false",
    ),
    # E-6 (owner ruling 2026-12-16; ZAP-0053): the msig arm of sign_ragequit, after the shown terms are compared
    (
        "E6-msig-arm-refused",
        [(_RQ, "            crate::derive_ua(MSIG, first, false).ok()", "            None")],
        _E6T,
        "the msig slot not signed",
    ),
    (
        "E6-depositor-compare-dropped",
        [(_RQ, "    if shown.depositor != record.depositor {", "    if false {")],
        _E6T,
        "another depositor shown",
    ),
    (
        "E6-value-compare-dropped",
        [(_RQ, "    if small(shown.value) != word_of(\"uint64\", get(\"amount\")?)? {", "    if false {")],
        _E6T,
        "another value shown",
    ),
    # A-1 (ZAP-0053 (2)): a change at or below the spent index refused (the turn bound past it is unreachable: no mutant)
    (
        "A1-change-index-unchecked",
        [(_REC, "            if ci <= n.at {", "            if false {")],
        _RECT,
        "lineage_bundle: a change at the spent index refused",
    ),
    # A-2 (ZAP-0076): the public nonce window bounded and read from its first nonce
    (
        "A2-nonce-window-unbounded",
        [(_REC, "        if input.public_nonces > crate::facade::zether_pool::cmd::POOL_RUN_RECORDS as u64", "        if false")],
        _NONT,
        "past the bound",
    ),
    (
        "A2-nonce-window-from-zero",
        [(_REC, "= (input.public_nonce_first\n", "= (0\n")],
        _NONT,
        "a window past it",
    ),
    # A-3 (ZAP-0053): a locked handle's scan is KeyRevoked, never "no note" (the open's own KeyRevoked arm needs a lock
    # between two opens to be told apart from the check before the records: no mutant for it)
    (
        "A3-lock-unchecked-before-records",
        [(_SCAN, "        self.with_branch(|_| Ok(()))?;\n", "")],
        _SCT,
        "a locked handle's scan of no record",
    ),
    # cx-F-8 (ZAP-0074): the display reads the entry kept_read validated
    (
        "cxF8-first-entry-of-its-position",
        [(_SCAN, "            let e = opened.get(n.entry).ok_or(Error::Argument)?;", "            let e = opened.iter().find(|e| e.position == n.position && e.mark == n.mark).ok_or(Error::Argument)?;")],
        _F8T,
        "the validated entry shown",
    ),
    # B-10: one command list text for every binding
    (
        "B10-fields-dropped",
        [(_CMD, "                f.join(\",\")\n", "                String::new()\n")],
        _B10T,
        "the row of",
    ),
    # cx-F-6 (T21 L82, CLI-UAL-0009): the pool's secret copies are leased until their last use
    (
        "cxF6-ragequit-unleased",
        [(_RQ, "        let _lease = self.secret.lease();\n", "")],
        _F6T,
        "lock() returned while the operation used its copy",
    ),
    (
        "cxF6-withdraw-unleased",
        [(_WD, "        let _lease = self.secret.lease();\n", "")],
        _F6T,
        "lock() returned while the operation used its copy",
    ),
    (
        "cxF6-delivery-open-unleased",
        [(_DEL, "        let _lease = self.secret.lease();\n        let (note, owner) = self.open_raw(", "        let (note, owner) = self.open_raw(")],
        _F6T,
        "lock() returned while the operation used its copy",
    ),
    # cx-F-7 (CLI-UAL-0005, ZAP-0076 Change 2026-12-14): a view key's bytes never cross a JSON answer or field
    (
        "cxF7-export-bytes-in-json",
        [(_CMD, '        "pointAndVersionsKnown": t.point_and_versions_known}})', '        "pointAndVersionsKnown": t.point_and_versions_known}, "bytes": e.bytes.as_ref().map(|b| hx(b))})')],
        _F7T,
        "cx-F-7: the JSON door answers the terms only",
    ),
    (
        "cxF7-import-reads-json-bytes",
        [(_CMD, 'c("poolViewKeyImport", FREE, &["named", "kemRecords"]),', 'c("poolViewKeyImport", FREE, &["bytes", "named", "kemRecords"]),')],
        _F7T,
        "poolViewKeyImport: bytes in the JSON",
    ),
    (
        "cxF7-ua-c-capacity-after-export",
        [(_UAC, "    need(out_len, SCAAS_UA_POOL_VIEW_KEY_MAX)?;\n", "")],
        _F7C,
        "FAIL: test_view_key_rows",
    ),
    # A-6 (ZAP-0076: a version another party names): a payment KEM key is stored only once its note rebuilt the leaf
    (
        "A6-open-stores-every-version",
        [(_KEM, "    if h.holds(KeyId::PaymentKem(ua, family, version))? {", "    if true {")],
        _A6T,
        "A-6: a version that opened no note left its key in the store",
    ),
    (
        "A6-opened-key-not-stored",
        [(_DEL, "        if !stored {\n", "        if false && !stored {\n")],
        _A6T,
        "the opening key is stored",
    ),
    # A-9: the release digest answered without a build; one build per key across threads
    (
        "A9-digest-builds-the-key",
        [(_KEYS, "        if self.release {\n            return Ok(POOL_KEY_DIGESTS[Self::built(id)?]);\n        }\n", "")],
        _A9D,
        "A-9: a digest built its key",
    ),
    (
        "A9-build-unlocked",
        [(_KEYS, "        let _one = self.locks[i].lock().unwrap_or_else(|p| p.into_inner());\n", "")],
        _A9L,
        "A-9: one key built more than once",
    ),
    # E-9 (ZAP-0076): the resend's request carries the key the payer kept
    (
        "E9-kept-hash-unchecked",
        [(_SCAN, "        if req.kem_pk_hash != *kept_kem_pk_hash {\n", "        if false && req.kem_pk_hash != *kept_kem_pk_hash {\n")],
        _E9T,
        "E-9: a resend sealed to another key than the kept request's",
    ),
    # F-4 (ZAP-0053: receiving addresses are k >= 1): a delivered k = 0 refused by the open, a request of k = 0 by the check
    (
        "F4-open-accepts-k0",
        [(_DEL, "    if note.k == 0 {\n        return Err(Error::LeafMismatch);\n    }\n", "")],
        _F4T,
        "F-4: a delivered k = 0",
    ),
    (
        "F4-request-accepts-k0",
        [(_WIRE, " || k == [0; 4] {", " {")],
        _F4T,
        "F-4: a request of k = 0",
    ),
    # A-7 (plan call 12): recover repeats scan's bounds; the measured largest poolRecover holds 16 + 16 words requests
    (
        "A7-recover-scan-bounds-dropped",
        [(_REC, "        run_bounds(input.versions, &input.pages)?;\n", "")],
        _A7R,
        "A-7: versions past the bound",
    ),
    (
        "A7-recover-record-counts-dropped",
        [(_REC, "        if input.deposits.len() > RUN_MAX_PAGES * PAGE_MAX\n", "        if false && input.deposits.len() > RUN_MAX_PAGES * PAGE_MAX\n")],
        _A7R,
        "A-7: deposit records past the bound",
    ),
    (
        "A7-words-count-past-the-cap",
        [(_CMD, "pub const POOL_RUN_WORDS: usize = 16;", "pub const POOL_RUN_WORDS: usize = 64;")],
        _A7C,
        "poolRecover: 1",
    ),
]

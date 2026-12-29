# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The round-end review's fixes in ua-rs (scratchpad STATUS rows; ARCH-POS-0037): each mutant undoes one fix and is killed
# by the test that was red before it, with that test's own failure text.
_DEP = f"{UA}/src/wallet/pool/deposit.rs"
_HID = f"{UA}/src/wallet/pool/hidden.rs"
_SCAN = f"{UA}/src/wallet/pool/scan.rs"
_CUS = f"{UA}/src/wallet/pool/custody.rs"
# the check of both pool families (pqz-pool L3 Task 9)
_CUSR = f"{UA}/src/wallet/pool/custody_rule.rs"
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
_DOOR = f"{UA}/src/facade/pool_door.rs"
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
        # the check moved into custody_check (review E-5's free door), which the signing path calls
        [(_CUSR, "    if !msig_ids(msig, of.first, of.current)?.contains(&m.id) {", "    if false {")],
        _DEPT,
        "an outsider in the members as read",
    ),
    # cx-F-1 (ZAP-0053, ZAP-0074): a wallet key signs only for a spend handle of its own wallet
    (
        "cxF1-deposit-key-of-another-wallet",
        [(_POOL, "        super::one_store(self.secret.store_id(), key.wallet_store())\n", "        super::one_store(self.secret.store_id(), key.wallet_store().filter(|_| false))\n")],
        _SEED,
        "UA key: another wallet's handle",
    ),
    (
        "cxF1-hidden-key-of-another-wallet",
        [(_HID, "        crate::wallet::one_store(self.secret.store_id(), Some(zkey.store_id()))?;\n", "")],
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
        [(_REC, "matches!(kind, 1 | 3 | 4) || ci <= n.at {", "matches!(kind, 1 | 3 | 4) {")],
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
        [(_CMD, '        "pointAndVersionsKnown": t.point_and_versions_known, "issues": t.issues}})', '        "pointAndVersionsKnown": t.point_and_versions_known, "issues": t.issues}, "bytes": e.bytes.as_ref().map(|b| hx(b))})')],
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
        [(_UAC, "    need(out_len, max)?;\n", "")],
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


# The round-end review's fixes (scratchpad STATUS rows, branch zether-pool-l3-fix-vectors): each check a fix added or a
# shared row now holds, removed or weakened, killed by the named reader with that row's name in its failure text.
_ZP = "clients/clientkeys/src/zether-pool.js"
_DLV = "cd clients/clientkeys && ../../scripts/capped node --test test/zether-pool-delivery.test.js"
_DRV = "cd clients/clientkeys && ../../scripts/capped node --test test/zether-pool-derive.test.js"
_RSD = "clients/ua-rs/src/wallet/pool/delivery.rs"
_DART = "clients/ua-dart/lib/src/pool.dart"
_DV = "smartcontracts/vectors/zether-pool/derivations.json"
_IMPORT_ROW = '"error": "Argument"\n    },\n    {\n      "name": "substituted/seed-key"'


def _dart(name):
    return (
        f"cd clients/ua-dart && ../../scripts/capped dart test test/pool_test.dart --reporter expanded"
        f" --plain-name '{name}'"
    )


TASKS["rv"] += [
    # C-1: the JS reference refuses what ua-rs refuses
    (
        "c1-js-passed-byte-kept",
        [(_ZP, '  if (p[72] > 1) fail("LeafMismatch", "a passed byte other than 0 or 1");\n', "")],
        _DLV,
        "passed/2",
    ),
    (
        "c1-js-hash2-reduces",
        [(_ZP, '  if (x < 0n || x >= R || y < 0n || y >= R) fail("Argument", "a word >= r");\n', "")],
        _DLV,
        "label/+r",
    ),
    (
        "c1-js-leaf-unchecked",
        [(_ZP, '  if (typeof leaf !== "bigint" || leaf < 0n || leaf >= R) fail("Argument", "leaf >= r");\n', "")],
        _DLV,
        "leaf/r",
    ),
    (
        "c1-js-memo-passed-kept",
        [(_ZP, '  if (p[32] > 1) fail("Aead", "a passed byte other than 0 or 1");', "")],
        _DLV,
        "memo/passed2",
    ),
    (
        "c1-rs-passed-byte-kept",
        [(_RSD, "        if passed > 1 {\n            return Err(Error::LeafMismatch);\n        }\n", "")],
        ua_test("--features zether,vectors --test zether_pool_delivery opening_rows"),
        "passed/2",
    ),
    # C-3: family 1 only
    (
        "c3-js-family-2",
        [
            (
                _ZP,
                'if (fields.family[0] !== 1) fail("Argument", "family");',
                'if (fields.family[0] > 2) fail("Argument", "family");',
            )
        ],
        _DLV,
        "family/2",
    ),
    (
        "c3-rs-family-2",
        [
            (
                "clients/ua-rs/src/facade/zether_pool/wire.rs",
                "if family[0] != 1 || arr::<32>(&a) >= R || k == [0; 4] {",
                "if family[0] > 2 || arr::<32>(&a) >= R || k == [0; 4] {",
            )
        ],
        ua_test("--features zether --test zether_pool_wire request_rows"),
        "family/2",
    ),
    # C-4: tier and scope
    (
        "c4-js-tier-scope",
        [
            (
                _ZP,
                "if (!((k.tier === 1 && (k.scope === 0 || k.scope === 1)) || (k.tier === 2 && k.scope === 0)))",
                "if (!(k.tier >= 0 && (k.scope === 0 || k.scope === 1)))",
            )
        ],
        _DRV,
        "tier/0",
    ),
    (
        "c4-rs-tier-scope",
        [
            (
                "clients/ua-rs/src/wallet/pool/view.rs",
                "matches!((tier, scope), (1, 0) | (1, 1) | (2, 0))",
                "matches!((tier, scope), (_, 0) | (_, 1))",
            )
        ],
        ua_test("--features zether,vectors --test zether_pool_view malformed_rows"),
        "tier/0",
    ),
    # cx-F-9: a built struct is a snapshot
    (
        "cxf9-dart-not-frozen",
        [
            (
                _DART,
                "  Uint8List b => Uint8List.fromList(b).asUnmodifiableView(),\n  Map m => Map.unmodifiable({for (final e in m.entries) e.key: _frozen(e.value)}),\n",
                "",
            )
        ],
        _dart("built_structs_are_snapshots"),
        "built_structs_are_snapshots [E]",
    ),
    # C-2: the key data hashed whole against the payee's id (11b), held by a shared row now
    (
        "c2-rs-key-data-not-hashed",
        [
            (
                "clients/ua-rs/src/ua_portable.rs",
                "    if !is_record_of(kind, key_data, ua)? || *purpose == pop_v2_tag() || !sig.key_data.is_empty() {",
                "    if false && !is_record_of(kind, key_data, ua)? || *purpose == pop_v2_tag() || !sig.key_data.is_empty() {",
            )
        ],
        ua_test("--features zether --test zether_pool_published every_row_with_its_outcome"),
        "secp256k1/another-key-signs-for-the-payee",
    ),
    # D-1: every reader of a path starts
    (
        "d1-ua-dart-not-a-reader",
        [
            (
                ".github/ci_changes.py",
                '        "ua-rs-fndsa-wasm",\n        "ua-dart",\n        # zether-pool L4 Task 3',
                '        "ua-rs-fndsa-wasm",\n        # zether-pool L4 Task 3',
            )
        ],
        "EVENT=workflow_dispatch FULL= python3 .github/ci_changes.py",
        "AssertionError",
    ),
    # D-2: ua-qt's build runs the spend/view lists through ua-cxx's C++ test
    (
        "d2-qt-cxx-test-dropped",
        [
            (
                "clients/ua-qt/CMakeLists.txt",
                "foreach(t derivation_secret_rows view_key_rows delivery_secret_rows custody_attest_rows state_read",
                "foreach(t derivation_secret_rows view_key_rows delivery_secret_rows state_read",
            )
        ],
        "python3 scripts/vector_refusals.py --check",
        "ua-qt: reader 'custody_attest_rows' does not occur",
    ),
    # C-7: point 4 matches a definition, word lists are closed
    (
        "c7-reader-by-substring",
        [
            (
                "scripts/vector_refusals.py",
                "            elif not defined(test, src.read_text(), src.suffix):",
                "            elif test not in src.read_text():",
            )
        ],
        "python3 scripts/test_vector_refusals.py",
        "test_reader_named_only_in_passing",
    ),
    (
        "c7-words-open",
        [
            (
                "scripts/vector_refusals.py",
                '"fields": {"outcome": vocab(codes=False, words=("verified", "notVerified", "Argument"))},',
                '"fields": {"outcome": vocab(words=("verified", "notVerified"))},',
            )
        ],
        "python3 scripts/test_vector_refusals.py",
        "test_closed_words_are_closed",
    ),
    # B-6 / B-7: the Python door, one call and typed slots
    (
        "b6-py-door-retries",
        [
            (
                "clients/ua-py/scaas_ua/wallet.py",
                "        _ok(fn(*lead, _text(cmd), _text(request), C.byref(hc), buf, C.byref(n)))\n"
                "        return buf.raw[: n.value - 1].decode()  # *out_len counts the NUL",
                "        return _str(fn, *lead, _text(cmd), _text(request), C.byref(hc), cap=POOL_OUT)",
            )
        ],
        "cd clients/ua-c && CARGO_INCREMENTAL=0 ../../scripts/capped cargo build --locked --offline"
        " && CARGO_INCREMENTAL=0 ../../scripts/capped cargo build --locked --offline --features vectors"
        " --target-dir target/vectors && cd ../ua-py && SCAAS_UA_C_LIB=$PWD/../ua-c/target/debug/libscaas_ua_c.so"
        " ../../scripts/capped python3 -m unittest tests.test_pool.WalletPool.test_door_one_call_and_typed_slots",
        "('UABuffer', 2) != ('UABuffer', 1)",
    ),
    (
        "b7-py-slot-untyped",
        [
            (
                "clients/ua-py/scaas_ua/wallet.py",
                "    if v is not None and not isinstance(v, kind):",
                "    if False:",
            )
        ],
        "cd clients/ua-c && CARGO_INCREMENTAL=0 ../../scripts/capped cargo build --locked --offline"
        " && CARGO_INCREMENTAL=0 ../../scripts/capped cargo build --locked --offline --features vectors"
        " --target-dir target/vectors && cd ../ua-py && SCAAS_UA_C_LIB=$PWD/../ua-c/target/debug/libscaas_ua_c.so"
        " ../../scripts/capped python3 -m unittest tests.test_pool.WalletPool.test_door_one_call_and_typed_slots",
        "test_door_one_call_and_typed_slots",
    ),
    (
        "b7-go-nil-signer",
        [
            (
                "clients/ua-go/wallet/wallet.go",
                "\t\tif k == nil { // review B-7",
                "\t\tif k == nil && false { // review B-7",
            )
        ],
        "cd clients/ua-c && CARGO_INCREMENTAL=0 ../../scripts/capped cargo build --locked --offline"
        " && CARGO_INCREMENTAL=0 ../../scripts/capped cargo build --locked --offline --features vectors"
        " --target-dir target/vectors && cd ../ua-go && UC=$PWD/../ua-c/target/debug"
        " && CGO_LDFLAGS=-L$UC LD_LIBRARY_PATH=$UC ../../scripts/capped go test -count=1 -run TestPoolNilSignerRefused ./wallet/",
        "--- FAIL: TestPoolNilSignerRefused",
    ),
    # B-4: the test feature builds a debug library only
    (
        "b4-release-with-vectors",
        [
            (
                "clients/ua-c/src/lib.rs",
                '#[cfg(all(feature = "vectors", not(debug_assertions)))]\ncompile_error!',
                '#[cfg(all(feature = "vectors", not(debug_assertions), any()))]\ncompile_error!',
            )
        ],
        "cd clients/ua-c && ../../scripts/capped cargo test --locked --test refuse_vectors release_build_refuses_the_test_feature",
        "a release build with the test feature `vectors` compiled",
    ),
    # F-5: the bytes entries refuse an evaluation word >= r
    (
        "f5-proof-reduced",
        [
            (
                "clients/zether-prover/pool/src/strict.rs",
                "        .any(|w| fr_from_be32(w).is_none())\n    {\n        return Err(Check::Scalar);\n    }\n    proof_from(proof)",
                "        .any(|w| fr_from_be32(w).is_none() && false)\n    {\n        return Err(Check::Scalar);\n    }\n    proof_from(proof)",
            )
        ],
        ua_test("--features zether,vectors --test zether_pool_deposit_hidden signed_after_proving"),
        "proof: a scalar",
    ),
    # C-6: trees.json asp.rows through the door (the duplicate-position refusal, the label's path)
    (
        "c6-duplicate-position-kept",
        [
            (
                "clients/zether-prover/pool/src/tree.rs",
                "        if level.windows(2).any(|w| w[0].0 == w[1].0) {",
                "        if level.windows(2).any(|w| w[0].0 == w[1].0 && false) {",
            )
        ],
        ua_test("--features zether --test zether_pool_cmd asp_rows_through_the_door"),
        "duplicate",
    ),
    (
        "c6-door-path-position",
        [
            (
                "clients/ua-rs/src/facade/zether_pool/cmd.rs",
                'json!({"position": p.position,',
                'json!({"position": p.position & 0xffff,',
            )
        ],
        ua_test("--features zether --test zether_pool_cmd asp_rows_through_the_door"),
        "lastPosition",
    ),
    # D-4: the histories by name; CREATOR on both layouts through recovery
    (
        "d4-history-renamed",
        [(f"smartcontracts/vectors/zether-pool/state.json", '"name":"creator_compact"', '"name":"creator_compacted"')],
        ua_test("--features zether,vectors --test zether_pool_recover state_histories_and_page_sets"),
        "creator_compacted",
    ),
    (
        "d4-ragequit-end-dropped",
        [
            (
                "clients/ua-rs/src/wallet/pool/recover.rs",
                "                line.end = LineEnd::Ragequit;",
                "                line.end = LineEnd::NotFollowed;",
            )
        ],
        ua_test("--features zether,vectors --test zether_pool_recover creator_lines_on_bundle_and_compact"),
        "creator_bundle",
    ),
    # zether_pool_view.rs isolation: import_rows unlocks the test door itself (run alone and in the whole file)
    (
        "view-import-outcome-alone",
        [(_DV, _IMPORT_ROW, _IMPORT_ROW.replace('"Argument"', '"Aead"'))],
        ua_test("--features zether,vectors --test zether_pool_view -- --exact import_rows"),
        "kemRecords/version-missing",
    ),
    (
        "view-import-outcome-whole",
        [(_DV, _IMPORT_ROW, _IMPORT_ROW.replace('"Argument"', '"Aead"'))],
        ua_test("--features zether,vectors --test zether_pool_view"),
        "kemRecords/version-missing",
    ),
]

# C-10: state.json's `expect` read by every signer (each reader red, with the history's name, when one note's field, one
# published nullifier, or one handle of a page set is changed); the wrappers' commands are 25.py's
_ST = "smartcontracts/vectors/zether-pool/state.json"
_C10_READERS = [
    ("rs", ua_test("--features zether,vectors --test zether_pool_scan every_page_set_answers_its_expect")),
    ("c", uac_test("PoolStateRead")),
    ("py", uapy_test("PoolStateRead")),
    ("go", uago_test("TestPoolStateRead$")),
    ("cs", uacs_test("StateRead")),
    ("cxx", uacxx_test("state_read")),
    (
        "qt",
        f"cd {_QT} && export QMAKE=\"$QT_ROOT_DIR/bin/qmake6\" && cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release"
        " -DCMAKE_PREFIX_PATH=\"$QT_ROOT_DIR\" >/dev/null && ../../scripts/capped cmake --build build"
        " && cd build && ctest -R pool_cxx_state_read --output-on-failure",
    ),
    ("frb", uafrb_test("state_read")),
]
_C10_NOTE = (
    '{"position":5,"v":800,"label":"0x40fd5badec3a26a1f5c8dce6cb77c5955082d30beebbe68f998b6a6450b79471","k":3,'
    '"kemVersion":1,"passed":true,"nullifier":null}'
)
_C10_NF = '"passed":true,"nullifier":"0x0d5e967845d105651db93d499772d2315c32a07c3aac04b87a7ae48f628fd156"'
_C10_HANDLE = (
    '"deliveryEnd":1025,"expect":[{"seed":"pq_kat",'
    '"ua":"0x6b2c3a205a304e7d0e102bcfcf8c44bbc144ac4af9fb025303e7af50bdfaec06","notes":[]},'
)
for _r, _cmd in _C10_READERS:
    TASKS["rv"] += [
        (f"c10-{_r}-passed-flipped", [(_ST, _C10_NOTE, _C10_NOTE.replace('"passed":true', '"passed":false'))], _cmd,
         "memo_unopened"),
        (f"c10-{_r}-nullifier-moved", [(_ST, _C10_NF, _C10_NF[:-2] + '7"')], _cmd, "creator_bundle"),
        (f"c10-{_r}-handle-dropped", [(_ST, _C10_HANDLE, '"deliveryEnd":1025,"expect":[')], _cmd,
         "1061" if _r != "rs" else "118"),
    ]

# Review A-8 (ZAP-0074): a note no given own version opens has no kemVersion (API and door); a second keys load checked
_A8S = ua_test("--features zether,vectors,fam-evm --test zether_pool_scan scan_returns_the_opening_version")
TASKS["rv"] += [
    (
        "A8-kem-version-zero-when-absent",
        [(_SCAN, ".find(|v| self.owner(*v, k).ok() == Some(e.owner)),",
          ".find(|v| self.owner(*v, k).ok() == Some(e.owner)).or(Some(0)),")],
        _A8S,
        "A-8: a kept note's version not among those given",
    ),
    (
        "A8-door-kem-version-always",
        [(_CMD, "if let (Some(v), Some(o)) = (n.kem_version, j.as_object_mut()) {",
          "if let (v, Some(o)) = (n.kem_version.or(Some(0)), j.as_object_mut()) {")],
        _A8S,
        "A-8: the door's kept note",
    ),
    (
        "A8-second-load-unchecked",
        [(_CMD, "        return PoolKeys::check(transcript);", "        return Ok(());")],
        ua_test("--features zether,vectors,fam-evm --test zether_pool_keys second_load_checks_its_bytes"),
        "A-8: a second load of other bytes",
    ),
]

# Review cx-F-5 (ZAP-0053 role 1): the deposit's domain is the handle's token
TASKS["rv"] += [
    (
        "cxf5-contract-unchecked",
        [(_CUS, " || d.contract != self.token || ", " || ")],
        ua_test("--features zether,vectors,fam-evm --test zether_pool_custody attesting_rows"),
        "role1/another-contract",
    ),
]

# Review E-5's free door (ZAP-0053): custody_check reads the member from the msig's own structure; the door takes
# `first` and the structures as read
_CUST = "--features zether,vectors,fam-evm --test zether_pool_custody"
TASKS["rv"] += [
    (
        "E5-check-member-from-callers-list",
        [(_CUSR, "    if !msig_ids(msig, of.first, of.current)?.contains(&m.id) {", "    if false {")],
        ua_test(f"{_CUST} cosigner_check_rows"),
        "outsider-in-the-members-read",
    ),
    (
        "E5-door-structures-ignored",
        [(_CMD, "            let at = at_of(&structures);", "            let at = at_of(&[]);")],
        ua_test(f"{_CUST} door_check_rows"),
        "role1/C-not-in-the-current-structure",
    ),
    (
        "E5-current-structure-ignored",
        [(_CUSR, "        Some((s, en, v)) if v != 0 => (s, en),", "        Some((s, en, v)) if v != 0 && false => (s, en),")],
        ua_test(f"{_CUST} cosigner_check_rows"),
        "role1/C-not-in-the-current-structure",
    ),
]

# Review B-8 (controller call 2026-12-16 2): the ragequit's signing row in ua-dart-frb's signing_path: a signature over
# another proof's hash does not verify over ua-dart's digest of the same named fields
TASKS["rv"] += [
    (
        "B8-ragequit-signs-another-proof",
        [(_RQ, "    let td = typed::ragequit(domain, ragequit)?\n",
          '    let mut other = ragequit.clone();\n    other["proof"] = serde_json::json!("0x00");\n'
          "    let td = typed::ragequit(domain, &other)?\n")],
        uafrb_test("signing_path"),
        "ragequit: over ua-dart's digest",
    ),
]

# Re-review 1 (scratchpad STATUS "Re-review 1"): each mutant undoes one fix, killed by the test that was red before it.
# RR1-1 (a cfg gate) has no runner mutant: its undoing does not compile (`not loaded`); its red is in 8b1ca8b18.
_CK6 = "cd clients/clientkeys && ../../scripts/capped node --test test/zether-pool-delivery.test.js"
_CKT = "cd clients/clientkeys && ../../scripts/capped node --test test/zether-pool-typed.test.js"
_ZPJS = "clients/clientkeys/src/zether-pool.js"
_TYJS = "clients/clientkeys/test/zether-pool-typed.test.js"
_RRL = "--features zether,vectors,fam-evm --test zether_pool_ragequit_exit"
_VIEW = f"{UA}/src/wallet/pool/view.rs"


def _lk(test, what):
    return ua_test(f"{_RRL} {test}"), f"lock() returned while the operation used its copy: {what}"


def _lease(name, f, old, test, what):
    cmd, ex = _lk(test, what)
    return (name, [(f, old, old.split("\n", 1)[1])], cmd, ex)


TASKS["rv"] += [
    # RR1-2 (= FR1-2; ZAP-0076): a sealed or requested k = 0 refused, in clientkeys and in ua-rs
    ("RR1-2-js-open-k0", [(_ZPJS, '  if (note.k === 0) fail("LeafMismatch", "a sealed k = 0");\n', "")], _CK6, "k/0"),
    ("RR1-2-js-request-k0", [(_ZPJS, '  if (int(fields.k) === 0n) fail("Argument", "k = 0");\n', "")], _CK6, "k/0"),
    (
        "RR1-2-rs-request-k0",
        [(_WIRE, " || k == [0; 4] {", " {")],
        ua_test("--features zether,vectors,fam-evm --test zether_pool_wire request_rows"),
        "k/0",
    ),
    (
        "RR1-2-rs-open-k0",
        [(_DEL, "    if note.k == 0 {", "    if false {")],
        ua_test("--features zether,vectors,fam-evm --test zether_pool_delivery opening_rows"),
        "k/0",
    ),
    # RR1-4 (= FR1-5; CTR-UA-0074): `version` null is the current structure; a duplicate or a numbered one with no
    # current one refused, at the door and in clientkeys' model
    (
        "RR1-4-door-duplicate",
        [(_DOOR, "        if ss.iter().take(i).any(", "        if false && ss.iter().take(i).any(")],
        ua_test(f"{_CUST} door_check_rows"),
        "structures/two-current",
    ),
    (
        "RR1-4-door-numbered-without-current",
        [(_DOOR, "            || (s.1.is_some() && !ss", "            || (false && s.1.is_some() && !ss")],
        ua_test(f"{_CUST} door_check_rows"),
        "structures/numbered-without-current",
    ),
    (
        "RR1-4-js-duplicate",
        [(_TYJS, "  if (ss.some((x, i) => ss.slice(0, i).some((y) => same(x, y)))) return null;\n", "")],
        _CKT,
        "structures/two-current",
    ),
    (
        "RR1-4-js-numbered-without-current",
        [(_TYJS, "  if (ss.some((x) => x.version !== null && !ss.some((y) => y.id === x.id && y.version === null))) return null;\n", "")],
        _CKT,
        "structures/numbered-without-current",
    ),
    # RR1-5 (CTR-UA-0044): a member disabled in the current structure is no member, in clientkeys' model and in ua-rs
    (
        "RR1-5-js-enabled-ignored",
        [(_TYJS, "    .members.filter((_, i) => ((en >> BigInt(i)) & 1n) === 1n)\n", "    .members\n")],
        _CKT,
        "role1/C-disabled-in-the-current-structure",
    ),
    (
        "RR1-5-rs-enabled-ignored",
        [(_CUSR, "        .filter(|(_, i)| slot_enabled(&enabled, *i))", "        .filter(|(_, i)| true || slot_enabled(&enabled, *i))")],
        ua_test(f"{_CUST} door_check_rows"),
        "role1/C-disabled-in-the-current-structure",
    ),
    # FR1-1 (= RR1-3; T21 L82): each call that uses a store secret's copy after its guard holds the lease to its end
    _lease("FR1-1-deposit-public-unleased", _DEP,
           "            let _lease = self.secret.lease();\n            self.deposit_public_built(args, draws)?",
           "lock_waits_deposit_public", "deposit_public"),
    (
        "FR1-1-deposit-hidden-unleased",
        [(_HID, "        let _lease = self.secret.lease();\n        let d = args.domain;", "        let d = args.domain;")],
        ua_test("--features zether,vectors,fam-evm --test zether_pool_deposit_hidden lock_waits_deposit_hidden"),
        "lock() returned while the operation used its copy: deposit_hidden",
    ),
    _lease("FR1-1-seal-delivery-unleased", _DEL, "        let _lease = self.secret.lease();\n        self.paid_by(req)?;\n        canonical(label)?;",
           "lock_waits_seal_delivery", "seal_delivery"),
    _lease("FR1-1-creator-memo-unleased", _DEL,
           "        let _lease = self.secret.lease();\n        let key = self.with_seed(|ps| self.creator_memo_key(ps, leaf))?;",
           "lock_waits_creator_memo", "creator memo"),
    _lease("FR1-1-resend-unleased", _SCAN,
           "        let _lease = self.secret.lease();\n        let req = request_check(request, &self.chain_uid, &self.token)?;",
           "lock_waits_resend", "resend"),
    _lease("FR1-1-scan-unleased", _SCAN, "        let _lease = self.lease();\n        run_bounds(versions, p)?;",
           "lock_waits_pool_scan", "poolScan"),
    _lease("FR1-1-import-unleased", _SCAN, "        let _lease = self.lease();\n        let r = resend_check(resend)?;",
           "lock_waits_pool_import", "poolImport"),
    _lease("FR1-1-recover-unleased", _REC, "        let _lease = self.lease();\n        pages_ok(&input.pages)?;",
           "lock_waits_pool_recover", "poolRecover"),
    _lease("FR1-1-export-unleased", _VIEW,
           "        let _lease = self.secret.lease();\n        let scope = u8::from(version.is_some());\n        tier_scope_ok",
           "lock_waits_view_key_export", "view-key export"),
    # FR1-4 (ZAP-0076, A-6): a version's key built once per call, stored once its note rebuilt the leaf
    (
        "FR1-4-key-per-record",
        [(_SCAN, "            let slot = match keys.entry(version) {", "            let slot = match { keys.clear(); keys.entry(version) } {")],
        ua_test("--features zether,vectors,fam-evm --test zether_pool_scan scan_builds_each_versions_key_once"),
        "FR1-4: one key built per version and call",
    ),
    (
        "FR1-4-recover-own-keys",
        [(_REC, "Reader::open_first(self, &mut keys, input.versions", "Reader::open_first(self, {\n                    keys.clear();\n                    &mut keys\n                }, input.versions")],
        ua_test("--features zether,vectors,fam-evm --test zether_pool_scan scan_builds_each_versions_key_once"),
        "FR1-4: the recovery builds one key per version and call",
    ),
    (
        "FR1-4-scan-key-not-stored",
        [(_SCAN, "                    if !*held {", "                    if false && !*held {")],
        ua_test("--features zether,vectors,fam-evm --test zether_pool_delivery scan_stores_a_key_only_after"),
        "the scan stores the opening key",
    ),
    # FR1-3 (ZAP-0053, E-6): an msig ragequit's `by` needs no attestation; the created opening through the door
    (
        "FR1-3-attestation-required",
        [(_CMD, '    let attestation = match m.opt("attestation") {', '    let attestation = match Some(m.v("attestation")?) {')],
        ua_test(f"{_RRL} msig_depositor_ragequit_by_threshold"),
        "the door's msig ragequit signature",
    ),
    (
        "FR1-3-created-memo-dropped",
        [(_CMD, "            creator_memo: &b.0,", "            creator_memo: &b.1,")],
        ua_test(f"{_RRL} creator_line_passed_and_the_depositors_ragequit"),
        "the door's created opening",
    ),
    # RR1-6 (RFP-0008 point 4): a commented-out definition is no reader
    (
        "RR1-6-comments-read",
        [("scripts/vector_refusals.py",
          '    text = "\\n".join(x for x in text.splitlines() if not x.lstrip().startswith(("//", "#", "/*", "*")))\n', "")],
        "python3 scripts/test_vector_refusals.py",
        "test_commented_definition_is_no_reader",
    ),
    # FR1-6 (ARCH-POS-0023): a run of named mutants adds its batch to the record
    (
        "FR1-6-subset-replaces",
        # anchored to `run`'s write, the one the test drives (the parallel runner's line has the same text; review D-3)
        [("runs/mutants_lib.py", '(out.read_text() if only and out.exists() else "") + batch)\n    print(summary)\n    return 0 if counts["killed"] == total and not', '"" + batch)\n    print(summary)\n    return 0 if counts["killed"] == total and not')],
        "python3 -I runs/test_mutants_lib.py",
        "a subset run replaced the record",
    ),
]

_KEPT = f"{UA}/src/wallet/pool/kept.rs"
TASKS["rv"] += [
    # RR2-1 (CLI-UAL-0009, T21 L82): the depositor's signer, caller code, runs outside the lease
    (
        "RR2-1-sign-under-lease",
        [(_DEP, "        let (td, fields, lbl, leaf, outgoing) = {\n            let _lease = self.secret.lease();\n",
          "        let _lease = self.secret.lease();\n        let (td, fields, lbl, leaf, outgoing) = {\n")],
        ua_test(f"{_RRL} a_signer_that_locks_the_wallet_does_not_deadlock"),
        "lock in key_ref: false",
    ),
    (
        "RR2-1-identity-under-lease",
        [(_DEP, "        match by {\n            None => {}\n            Some(DepositSigner::Ua(key)) => {\n                self.same_wallet",
          "        let l = self.secret.lease();\n        match by {\n            None => {}\n            Some(DepositSigner::Ua(key)) => {\n                self.same_wallet"),
         (_DEP, "        if let Some(req) = args.payee {\n            self.paid_by(req)?;\n        }\n        // re-review FR1-1",
          "        drop(l);\n        if let Some(req) = args.payee {\n            self.paid_by(req)?;\n        }\n        // re-review FR1-1")],
        ua_test(f"{_RRL} a_signer_that_locks_the_wallet_does_not_deadlock"),
        "lock in key_ref: true",
    ),
    # RR2-2 (T21 L82): the kept entries' and the outgoing name's opened `ρ` leased to their last use
    _lease("RR2-2-kept-read-unleased", _KEPT,
           "        let _lease = self.lease();\n        key_used();\n        let opened =\n            self.with_branch(|ps| open_all(",
           "lock_waits_kept_read", "poolKeptRead"),
    _lease("RR2-2-outgoing-name-unleased", _KEPT,
           "        let _lease = self.secret.lease();\n        let e = self.open_entry(entry)?;",
           "lock_waits_outgoing_name", "poolOutgoingName"),
    # RR2-4 (CTR-UA-0044, UAMsigSlots): a structure's enabled word with a bit above its slot count
    (
        "RR2-4-enabled-above-the-slots",
        [("smartcontracts/vectors/zether-pool/typed.json",
          '"enabled": "0x0000000000000000000000000000000000000000000000000000000000000003"',
          '"enabled": "0x0000000000000000000000000000000000000000000000000000000000000007"')],
        _CKT,
        "enabled 0x0000000000000000000000000000000000000000000000000000000000000007 over 2 slots",
    ),
    # RR2-5 (= FR2-2; RFP-0008 point 4): a definition inside a comment region is no reader
    (
        "RR2-5-comment-regions-read",
        [("scripts/vector_refusals.py",
          "        if text.startswith(line, i):\n", "        if False:\n")],
        "python3 scripts/test_vector_refusals.py",
        "test_comment_regions_are_no_reader",
    ),
    # RR3-1 (RFP-0008 point 4): custody.checks' ua-rs reader is the one running every row
    (
        "RR3-1-partial-reader-named",
        [("scripts/vector_refusals.py",
          '"tests/zether_pool_custody.rs::door_check_rows"', '"tests/zether_pool_custody.rs::cosigner_check_rows"')],
        "python3 scripts/test_vector_refusals.py",
        "test_full_custody_reader_removed",
    ),
    # RR3-2 (= FR3-2; RFP-0008 point 4): strings, and Rust's nested block comments, define nothing
    (
        "RR3-2-strings-read",
        [("scripts/vector_refusals.py",
          "            out.append(f'\"{len(strs)}\"')\n", "            out.append(text[i - len(body) - 2 : i])\n")],
        "python3 scripts/test_vector_refusals.py",
        "test_strings_and_language_comments_are_no_reader",
    ),
    (
        "RR3-2-block-comments-not-nested",
        [("scripts/vector_refusals.py", "    \".rs\": (\"//\", True, ('\"',)),", "    \".rs\": (\"//\", False, ('\"',)),")],
        "python3 scripts/test_vector_refusals.py",
        "test_strings_and_language_comments_are_no_reader",
    ),
    # RR3-4 (ZAP-0076): the per-call keys indexed by version
    (
        "RR3-4-keys-indexed-by-the-first-version",
        [(_SCAN, "            let slot = match keys.entry(version) {", "            let slot = match keys.entry(versions[0]) {")],
        ua_test("--features zether,vectors,fam-evm --test zether_pool_scan scan_builds_each_versions_key_once"),
        "FR1-4: one key built per version and call",
    ),
]

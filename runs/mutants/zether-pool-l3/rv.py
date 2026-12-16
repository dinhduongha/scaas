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
]

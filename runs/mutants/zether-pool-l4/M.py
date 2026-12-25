# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ZAP-0078's Change of 2026-12-14 (3): no count limit. The index in ranges, each a sealed item written once under its own random
# name before the index that names it; a range that is lost or not the one named is the index refused.
_SHELF = "clients/scaas-sdk/src/confidential/pool_shelf.rs"
_MS = "clients/scaas-sdk/src/confidential/pool_store.rs"
_MT = "--lib confidential::pool_store::tests"
_MN = sdk_test(f"{_MT}::names_have_no_count_limit", POOL)
_MW = sdk_test(f"{_MT}::index_in_ranges_survives_a_stop_at_every_write", POOL)
_MR = sdk_test(f"{_MT}::range_that_is_not_the_indexs_is_refused", POOL)
_WRITTEN = "        for (item, i) in &n.fresh {\n            write(at.sdk, item, None, i).await?;\n        }\n"
_GONE = "    discard(at.sdk, &n.gone).await;\n"
TASKS["M"] = [
    ("index-in-one-record", [(_SHELF, "const RANGE: usize = 4_096;", "const RANGE: usize = usize::MAX;")], _MN, "Ua(Argument)"),
    ("changed-range-not-written", [(_SHELF, "                self.gone.extend(r.item.take());\n                &mut r.names\n", "                &mut r.names\n")], _MN, "again"),
    ("replaced-range-left-in-the-store", [(_SHELF, _GONE, "")], _MN, "no old range left"),
    ("range-lost-read-as-no-names", [(_SHELF, "                let names = r.ok_or(SdkError::PoolIndexRefused)?.0.v;", "                let Some(r) = r else { continue };\n                let names = r.0.v;")], _MR, "lost"),
    ("range-of-another-name-taken", [(_SHELF, "        match b.of == name && b.rev == i.rev {", "        match b.rev == i.rev {")], _MR, "an earlier one"),
    ("ranges-written-after-the-index", [(_SHELF, _WRITTEN, ""), (_SHELF, "    r?;\n    let _ = write(at.sdk, &at.head,", "    r?;\n    for (item, i) in &n.fresh {\n        write(at.sdk, item, None, i).await?;\n    }\n    let _ = write(at.sdk, &at.head,")], _MW, "PoolIndexRefused"),
    ("old-ranges-deleted-first", [(_SHELF, "    let fresh = async {\n", "    discard(at.sdk, &n.gone).await;\n    let fresh = async {\n")], _MW, "PoolIndexRefused"),
]

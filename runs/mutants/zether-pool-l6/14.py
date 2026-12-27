# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 14 (the pool's commands by name): one mutant per command whose decoding of a valid body only
# clients/ua-rs/tests/zether_pool_cmd.rs and zether_pool_link_read.rs read (tests/support/pool_body.rs).
_CMD = "clients/ua-rs/src/facade/zether_pool/cmd.rs"


def _by_name(test, target="zether_pool_cmd"):
    return cargo_test("clients/ua-rs", f"--test {target} {test} -- --exact", "vectors")


_TREE = _by_name("association_tree_by_name")
_NOTES = _by_name("deliveries_and_kept_entries_by_name")
_GROUP = _by_name("group_signatures_and_the_outgoing_name_by_name")
_AUDIT = _by_name("auditor_reads_by_name", "zether_pool_link_read")
TASKS["14"] = [
    (
        "association-exclusion-dropped",
        [(_CMD, 'excluded: d.bool("excluded")?,', "excluded: false,")],
        _TREE,
        "poolAssociationTree: /pages/0/0/excluded left out",
    ),
    (
        "seal-passed-dropped",
        [(_CMD, '                    f.bool("passed")?,', "                    true,")],
        _NOTES,
        "poolSealDelivery: /passed left out",
    ),
    (
        "dummy-creator-dropped",
        [(_CMD, 'self.dummy_delivery(&f.word("leaf")?, f.bool("creator")?)?', 'self.dummy_delivery(&f.word("leaf")?, true)?')],
        _NOTES,
        "poolDummyDelivery: /creator left out",
    ),
    (
        "kept-start-dropped",
        [(_CMD, '                f.u64("start")?,\n                &words_of(&pages),', "                2,\n                &words_of(&pages),")],
        _NOTES,
        "poolKeptRead: /start left out",
    ),
    (
        "outgoing-label-and-leaf-swapped",
        [(_CMD, "let (label, leaf) =\n                    self.outgoing_name(", "let (leaf, label) =\n                    self.outgoing_name(")],
        _GROUP,
        "the outgoing entry's names",
    ),
    (
        "cosign-deposit-under-another-name",
        [(_CMD, 'let dep = f.v("deposit")?;', 'let dep = f.v("ragequit")?;')],
        _GROUP,
        "poolCosignDepositPublic: a valid body refused",
    ),
    (
        "group-kem-record-from-the-shown-terms",
        [(_CMD, 'let record = kem_record(f.v("record")?)?;', 'let record = kem_record(f.v("shown")?)?;')],
        _GROUP,
        "poolSignGroupKemRecord: a valid body refused",
    ),
    (
        "link-labels-dropped",
        [(_CMD, 'key.pool_link_read(f.v("words")?, &f.words("labels", RUN_MAX_PAGES * PAGE_MAX)?)?', 'key.pool_link_read(f.v("words")?, &[])?')],
        _AUDIT,
        "zetherPoolLinkRead: /labels left out",
    ),
    (
        "deposit-copy-answered-absent",
        [(_CMD, '"amount": copy_json(copy)})', '"amount": copy_json(match copy { _ => super::link::LinkCredit::Absent })})')],
        _AUDIT,
        '"amount": String("absent")',
    ),
]

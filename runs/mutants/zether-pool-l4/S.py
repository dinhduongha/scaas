# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# An exclusion signed by the members of an `msig` (CTR-GOV-0034, CTR-GOV-0038): each of its checks, before any member signs.
_SS = "clients/ua-rs/src/wallet/pool/signed.rs"
_SX = "clients/ua-rs/src/wallet/pool/exclusion.rs"
_SM = "clients/scaas-sdk/src/account/msig.rs"
_SA = "--lib admin::zether_anon::tests::"
_SG = sdk_test("--lib account::msig::tests::msig_members_apart", POOL)
_ST = sdk_test(_SA + "exclusion_terms_are_checked_before_a_member_signs", POOL)
_S2 = sdk_test(_SA + "exclusion_by_an_msig_on_two_devices", POOL)


def _su(args):
    """A `scaas-ua` test of both pool families' files."""
    return f"cd clients/ua-rs && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline --features vectors {args}"


TASKS["S"] = [
    # the family's checks, by the call no key is given to
    ("label-not-held-to-the-review", [(_SS, "!= shown.label {", "!= shown.label && shown.label == [0; 32] {")], _ST, ": label"),
    ("ref-not-held-to-the-review", [(_SS, "if reference != shown.reference {", "if reference != shown.reference && shown.reference == [0; 32] {")], _ST, ": ref"),
    ("chain-word-not-held-to-the-review", [(_SS, "!= shown.chain_uid {", "!= shown.chain_uid && shown.chain_uid == [0; 32] {")], _ST, ": chainUid"),
    ("zero-ref-is-signed", [(_SS, "if reference == [0; 32] {", "if reference == [0xff; 32] {")], _su("--test zether_pool_display exclusion_row"), "exclusion: ref zero"),
    ("fee-is-signed", [(_SS, "\"fee\")?)? != [0; 32] {", "\"fee\")?)? == [0xff; 32] {")], _su("--test zether_pool_display exclusion_row"), "exclusion: a fee"),
    # the shared part
    ("from-another-id-is-signed", [(_SX, "if derive_ua(MSIG, first, false)? != self.from {", "if derive_ua(MSIG, first, false)? == [0; 32] {")], _su("--test zether_pool_display exclusion_by_an_msigs_members"), "another id"),
    ("any-struct-is-an-exclusion", [(_SX, "\"UAZetherPoolExclude\" | \"UAPqzPoolExclude\"\n        ) {", "\"UAZetherPoolExclude\" | \"UAPqzPoolExclude\" | \"UACancelNonce\"\n        ) {")], _su("--lib wallet::exclusion::tests::only_the_two_exclusions"), "another struct"),
    ("members-sign-under-another-purpose", [(_SX, "&purpose_tag(\"metatx\")?,", "&purpose_tag(\"trade\")?,")], _su("--test zether_pool_display exclusion_by_an_msigs_members"), "the registry's rule"),
    # the order: the checks before a member's key is opened
    ("member-key-opened-before-the-checks", [(_SM, "                let check = Check::of(&sdk, &prepared)?;\n", "                has_native(&sdk, slot).await?;\n                let check = Check::of(&sdk, &prepared)?;\n")], _ST, "WalletLocked"),
    ("member-key-opened-before-the-checks-at-submit", [("clients/scaas-sdk/src/op/submit.rs", "    let check = crate::account::msig::Check::of(sdk, p)?;\n", "    if let Some(super::MsigSlot::Member { key, .. }) = slots.first() {\n        super::key_opened(sdk, key).await?;\n    }\n    let check = crate::account::msig::Check::of(sdk, p)?;\n")], _ST, "WalletLocked"),
    ("exclusion-by-the-generic-route", [(_SM, "if p.t.name == crate::admin::zether_anon::EXCLUDE {", "if p.t.name == crate::admin::zether_anon::EXCLUDE && p.t.ids {")], sdk_test(_SA + "exclusion_by_an_msig_holder", POOL), "signed and sent"),
    ("slot-of-another-exclusion-is-combined", [(_SM, "|| got(\"digest\")? != *digest {", "|| got(\"digest\")? == [0; 32] {")], _S2, "another exclusion's"),
    ("set-judged-after-the-keys-sign", [(_SM, "    slots_minimal(v, slots)?;\n", "")], _SG, "UAPoP"),
]

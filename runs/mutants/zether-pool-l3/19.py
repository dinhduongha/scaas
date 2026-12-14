# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 19: the remaining signatures of ZAP-0074's table and ZAP-0075's display check; each row's mutant killed by that
# row's negative in tests/zether_pool_display.rs, each generic-route mutant by Task 16's routes test (its row of the
# struct).
_S = f"{UA}/src/wallet/pool/signed.rs"
_POL = f"{UA}/src/wallet/policy.rs"
_ASP = ua_test("--test zether_pool_display asp_root_row")
_EXC = ua_test("--test zether_pool_display exclusion_row")
_GEN = ua_test("--test zether_pool_routes generic_route_refuses_the_pool_structs")


def _off(cond):
    """`if <cond> {` made `if false {`."""
    return f"    if {cond} {{", "    if false {"


TASKS["19"] = [
    # (1/3) the ASP root's row
    (
        "disp-asproot-root-unchecked",
        [(_S, *_off('word_of("bytes32", field(fields, "root")?)? != shown.root'))],
        _ASP,
        "asp root: root",
    ),
    (
        "disp-asproot-seq-unchecked",
        [(_S, *_off('word_of("uint64", field(fields, "seq")?)? != word_of("uint64", &shown.seq.into())?'))],
        _ASP,
        "asp root: seq",
    ),
    ("disp-asproot-token-unchecked", [(_S, *_off("domain.contract != shown.token"))], _ASP, "asp root: token"),
    (
        "asp-native-signer",
        [(_S, *_off("!matches!(by, DepositSigner::Ua(_) | DepositSigner::Group { .. })"))],
        _ASP,
        "asp root: a native id",
    ),
    # the exclusion's row
    (
        "disp-exclude-label-unchecked",
        [(_S, *_off('word_of("bytes32", field(message, "label")?)? != shown.label'))],
        _EXC,
        "exclusion: label",
    ),
    ("disp-exclude-ref-unchecked", [(_S, *_off("reference != shown.reference"))], _EXC, "exclusion: ref"),
    (
        "disp-exclude-chain-unchecked",
        [(_S, *_off('word_of("bytes32", field(message, "chainUid")?)? != shown.chain_uid'))],
        _EXC,
        "exclusion: chain word",
    ),
    ("excl-ref-zero-accepted", [(_S, *_off("reference == [0; 32]"))], _EXC, "exclusion: ref zero"),
    (
        "excl-fee-accepted",
        [(_S, *_off('word_of("uint256", field(message, "fee")?)? != [0; 32]'))],
        _EXC,
        "exclusion: a fee (fee mode NONE)",
    ),
    # the router op signed under the pool's purpose (the crate's pool route, which no told-purpose check refuses)
    (
        "excl-purpose-zether-pool",
        [
            (
                _S,
                '        KeyRef::Ua { .. } => ua_sig(key, None, &crate::purpose_tag("metatx")?, &digest),',
                "        KeyRef::Ua { .. } => crate::wallet::uasig::ua_sig_pool(key, None, &digest),",
            )
        ],
        _EXC,
        "exclusion under metatx over the vector digest",
    ),
    # the generic route (U-6): each remaining struct left signing by sign_scaas / sign_scaas_bls_multi
    (
        "generic-route-signs-asp-root",
        [(_POL, '            | "ZetherPoolAspRoot"\n            | "UAZetherPoolExclude"\n', '            | "UAZetherPoolExclude"\n')],
        _GEN,
        "ZetherPoolAspRoot: sign_scaas, native key",
    ),
    (
        "generic-route-signs-exclude",
        [(_POL, '            | "ZetherPoolAspRoot"\n            | "UAZetherPoolExclude"\n', '            | "ZetherPoolAspRoot"\n')],
        _GEN,
        "UAZetherPoolExclude: sign_scaas, UA key",
    ),
]

# (2/3) the payment KEM version rows: the UA's own version, the registration's entries, a group UA's version (each
# killed by its row of tests/zether_pool_display.rs)
_K = f"{UA}/src/wallet/kem.rs"
_KV = ua_test("--test zether_pool_display kem_version_row")
_REG = ua_test("--test zether_pool_display registration_row")
_GK = ua_test("--test zether_pool_display group_kem_version_row")

TASKS["19"] += [
    ("disp-kem-family-unchecked", [(_K, *_off("shown.family != family"))], _KV, "kem version: family"),
    ("disp-kem-version-unchecked", [(_K, *_off("shown.version != version"))], _KV, "kem version: version"),
    ("disp-kem-hash-unchecked", [(_K, *_off("shown.kem_pk_hash != *kem_pk_hash"))], _KV, "kem version: kemPkHash"),
    (
        "disp-kemversion-unchecked",
        [(_K, "        kem_shown(shown, key.family, key.version, &key.kem_pk_hash())?;\n", "")],
        _KV,
        "kem version: family",
    ),
    (
        "disp-registration-unchecked",
        [(_K, "                kem_shown(s, r.family, r.version, &r.kem_pk_hash)?;\n", "")],
        _REG,
        "registration: family",
    ),
    (
        "disp-registration-count-unchecked",
        [(_K, "        if shown.len() != records.len() {", "        if false {")],
        _REG,
        "registration: one entry shown for two",
    ),
    (
        "disp-kemgroup-terms-unrequired",
        [(_S, "    if !shown.custody_terms || group_of(by) != Some(record.ua) {", "    if group_of(by) != Some(record.ua) {")],
        _GK,
        "group kem: custody terms, native true",
    ),
    (
        "disp-kemgroup-unchecked",
        [(_S, "    kem_shown(shown, record.family, record.version, &record.kem_pk_hash)?;\n", "")],
        _GK,
        "group kem: family, native true",
    ),
    (
        "kemgroup-ua-unbound",
        [(_S, " || group_of(by) != Some(record.ua)", "")],
        _GK,
        "group kem: another UA's record, native true",
    ),
    # the record's kemPkHash bound to its key by the typed record's digest (the registry's form, rebuilt from the key);
    # an explicit hash check beside it was equivalent (survived at 6095293ca) and is gone
    (
        "kemgroup-hash-unbound",
        [(_S, *_off("td.digest()? != *digest"))],
        _GK,
        "group kem: a kemPkHash not its key's, native true",
    ),
]

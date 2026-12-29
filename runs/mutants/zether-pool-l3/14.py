# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 14 (ZAP-0087's view keys: tiers, export, import, the box per handle): each killed by its test of
# tests/zether_pool_view.rs (feature vectors: the malformed rows' parse, the box known answers per handle).
_V = f"{UA}/src/wallet/pool/view.rs"
_T14 = ua_test("--features vectors --test zether_pool_view")


def _named(field, old):
    return (f"vk-import-named-field-unchecked-{field}", [(_V, old, "    if false {")], _T14, f"named/{field}")


_BOX_KEY = "            BOX,\n            branch,\n            self.tier,\n            self.scope,\n"
_BOX_KEY_V = "            &self.token,\n            self.version,\n        )\n    }\n\n    fn box_aad"
_BOX_AAD = (
    "            BOX,\n            &self.ua,\n            &self.chain_uid,\n            &self.token,\n"
    "            self.tier,\n            self.scope,\n            self.version,\n"
)
TASKS["14"] = [
    (
        "vk-export-without-confirm",
        [
            (
                _V,
                "        None => None,\n        Some(c) if *c == check => {",
                "        None => {\n            b.extend_from_slice(&check);\n            Some(b)\n        }\n"
                "        Some(c) if *c == check => {",
            )
        ],
        _T14,
        "bytes before the confirmation",
    ),
    (
        "vk-export-above-tier",
        [(_V, "        if self.scope != 0 {\n            return Err(Error::Argument);\n        }\n", "")],
        _T14,
        "per-version exports",
    ),
    (
        "vk-incoming-carries-fvkseed",
        [
            (
                _V,
                "incoming_secret(&self.ivk_seed(ps)?, &*self.o(ps)?, &root, version)",
                "incoming_secret(&self.fvk(ps)?, &*self.o(ps)?, &root, version)",
            )
        ],
        _T14,
        "incoming/shared",
    ),
    (
        "vk-import-kem-unchecked",
        [(_V, "Some(s) => crate::keccak256(&kem_pk_of(&s)?) == r.kem_pk_hash,", "Some(_) => true,")],
        _T14,
        "genuine/shared rebuilt",
    ),
    (
        "vk-count-unbounded",
        [(_V, "pub const POOL_DEDICATIONS_MAX: usize = 1_024;", "pub const POOL_DEDICATIONS_MAX: usize = 65_535;")],
        _T14,
        "dedications/1025",
    ),
    (
        "vk-scope1-other-version-accepted",
        [
            (
                _V,
                "    if scope == 1 && entries.iter().any(|e| e.version != version) {\n"
                "        return Err(Error::Argument);\n    }\n",
                "",
            )
        ],
        _T14,
        "scope1/entry-other-version",
    ),
    ("vk-import-check-unchecked", [(_V, "    if check_of(body) != check {", "    if false {")], _T14, "changed/seed"),
    _named("ua", "    if named.ua != k.ua {"),
    _named("chainUid", "    if named.chain_uid != k.chain_uid {"),
    _named("token", "    if named.token != k.token {"),
    _named("tier", "    if named.tier != k.tier {"),
    _named("scope", "    if named.scope != k.scope {"),
    _named("version", "    if k.scope == 1 && named.version != Some(k.version) {"),
    (
        "vk-import-empty-kemrecords-accepted",
        [(_V, "        !rebuilt.is_empty()", "        true")],
        _T14,
        "kemRecords/none",
    ),
    (
        "box-key-without-tier",
        [(_V, _BOX_KEY, _BOX_KEY.replace("self.tier", "0"))],
        _T14,
        '"full" box key',
    ),
    (
        "box-key-without-scope",
        [(_V, _BOX_KEY, _BOX_KEY.replace("self.scope", "0"))],
        _T14,
        '"incoming/version" box key',
    ),
    (
        "box-key-without-version",
        [(_V, _BOX_KEY_V, _BOX_KEY_V.replace("self.version", "0"))],
        _T14,
        '"incoming/version" box key',
    ),
    ("box-aad-without-tier", [(_V, _BOX_AAD, _BOX_AAD.replace("self.tier", "0"))], _T14, '"full" box AAD'),
    (
        "box-aad-without-scope",
        [(_V, _BOX_AAD, _BOX_AAD.replace("self.scope", "0"))],
        _T14,
        '"incoming/version" box AAD',
    ),
    (
        "box-aad-without-version",
        [(_V, _BOX_AAD, _BOX_AAD.replace("self.version", "0"))],
        _T14,
        '"incoming/version" box AAD',
    ),
    (
        "known-versions-order-unchecked",
        [(_V, " && kv.is_sorted_by(|a, b| a < b)", "")],
        _T14,
        "out of order",
    ),
    (
        "known-versions-outside-check",
        [
            (
                _V,
                "    let check = check_of(&b);",
                "    let check = check_of(&b[..b.len() - known.map_or(0, |kv| 2 + 8 * kv.len())]);",
            )
        ],
        _T14,
        "the export's check",
    ),
    (
        # the export's terms say a watching device issues (L3 plan, "per_version_export_terms_say_issues_or_watch_only")
        "vk-terms-watch-only-unsaid",
        [(_V, "issues: k.scope == 0\n", "issues: k.scope <= 1\n")],
        _T14,
        "the spend handle: no entry",
    ),
]

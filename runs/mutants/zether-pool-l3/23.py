# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 23 (ZAP-0074's zetherPoolLinkRead; ZAP-0013, ZAP-0040, ZAP-0065): zether-prover `state`'s `poolLink` and ua-rs's
# auditor-handle read (tests/zether_pool_link_read.rs over state.json, the writer's auditor keys).
_ZS = "clients/zether-prover/src/state.rs"
_L = f"{UA}/src/facade/zether_pool/link.rs"
_T23 = ua_test("--features vectors --test zether_pool_link_read")
_PREP = '        let p = state::prepare("poolLink", &v, &y).map_err(|_| Error::Argument)?;'
TASKS["23"] = [
    (
        "link-epoch-unchecked",
        [(_ZS, "        if auditor_key_at(v, u64::from(e), current)? != *y {", "        if auditor_key_at(v, u64::from(e), current).is_err() {")],
        _T23,
        "epoch 1 records, X_AUD, epoch 1's key",
    ),
    (
        # the key touched before the words are checked
        "link-epoch-checked-after-key",
        [(_L, _PREP, "        self.with_key(|_| Ok(()))?;\n" + _PREP)],
        _T23,
        "the key unused",
    ),
    (
        "link-absent-as-zero",
        [(_L, "            credit: LinkCredit::Absent,\n        };", "            credit: LinkCredit::Value(0),\n        };")],
        _T23,
        "spend 1",
    ),
    (
        "link-second-refusal-code",
        [
            (
                _L,
                _PREP,
                '        let p = state::prepare("poolLink", &v, &y)\n'
                '            .map_err(|e| if e.contains("epoch") { Error::KeyRevoked } else { Error::Argument })?;',
            )
        ],
        _T23,
        "epoch 1 records, X_AUD, epoch 1's key",
    ),
    (
        # the absent link's zero epoch put under the epoch rule
        "link-absent-link-epoch-checked",
        [
            (
                _ZS,
                "    let mut epochs = link.iter().chain(copy.iter()).map(|r| r.key_epoch);",
                "    let zero = AuditorRecord { key_epoch: 0, ct: Ciphertext { c: G::<B>::default(), d: G::<B>::default() } };\n"
                "    let mut epochs = link.iter().chain(link.is_none().then_some(&zero)).chain(copy.iter()).map(|r| r.key_epoch);",
            )
        ],
        _T23,
        "credit_without_link_read_under_its_own_epoch",
    ),
    (
        # the credit's copy read under the link's epoch (0 when the link is absent)
        "link-credit-epoch-from-link",
        [
            (
                _ZS,
                "            (ct.c != o || ct.d != o).then_some(AuditorRecord { key_epoch, ct })",
                "            let _ = key_epoch;\n"
                "            (ct.c != o || ct.d != o).then_some(AuditorRecord { key_epoch: link.as_ref().map_or(0, |l| l.key_epoch), ct })",
            )
        ],
        _T23,
        "the epoch-1 copy, X_AUD, its own key",
    ),
    (
        "link-above-bound-as-absent",
        [(_ZS, '                    json!({"keyEpoch": r.key_epoch, "aboveBound": true})', "                    Value::Null")],
        _T23,
        "copy_above_the_bound",
    ),
    (
        # ARCH-POS-0013: a caller's link record taken in place of the slots' SSTORE2 code
        "link-caller-bytes-path",
        [
            (_ZS, '                    "linkBlob",\n', '                    "linkBlob",\n                    "linkRecord",\n'),
            (
                _ZS,
                '        let r = sstore2(link_blob.ok_or("missing `linkBlob`")?, &lw[12..])?;',
                '        let r = match v.get("linkRecord") {\n'
                "            Some(x) => hexb(x)?,\n"
                '            None => sstore2(link_blob.ok_or("missing `linkBlob`")?, &lw[12..])?,\n'
                "        };",
            ),
        ],
        _T23,
        "linkRecord",
    ),
]

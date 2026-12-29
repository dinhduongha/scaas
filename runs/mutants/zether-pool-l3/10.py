# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 10 (ZAP-0055's seal and open, the creator memo, ZAP-0074's kept entries, the SDK's records, the dummy): each killed
# by its test of tests/zether_pool_delivery.rs (feature vectors: the rows, the known answers, the dummy's draws, the
# parse counter). The plan's `box-key-from-account-secret` has no target (controller call 10a in the record).
_D = f"{UA}/src/wallet/pool/delivery.rs"
_K = f"{UA}/src/wallet/pool/kept.rs"
_T10 = ua_test("--features vectors --test zether_pool_delivery")
_KEY_INFO = """        chain_uid,
        token,
        &version.to_be_bytes(),
    ]
    .concat();
    let k = hkdf_sha256"""
_AAD = """        label,
        ua,
        chain_uid,
        token,
        &[tier, scope],"""
_KA_KEY = "the spend handle's box key"
_KA_AAD = "the spend handle's box AAD"
_MEMO_SEAL = """    let plain = Zeroizing::new([&a[..], &[u8::from(passed)]].concat());
    aead_seal(
        Alg::Aes256GcmSiv,
        key,
        &NONCE,"""
TASKS["10"] = [
    (
        "box-unsealed",
        [
            (
                f"{UA}/src/wallet/store_seal.rs",
                "    let ct = aead_seal(Alg::Aes256Gcm, key, iv, aad, plain)?;",
                "    let ct = [plain, &[0u8; 16][..]].concat();",
            )
        ],
        _T10,
        "holds rho in clear",
    ),
    (
        "box-key-not-of-handle",
        [
            (
                _K,
                "        key_of(BOX, ps, 0, 0, &self.chain_uid, &self.token, 0)",
                "        key_of(BOX, &[0u8; 32], 0, 0, &self.chain_uid, &self.token, 0)",
            )
        ],
        _T10,
        "another seed",
    ),
    (
        "open-skip-leaf-rebuild",
        [(_D, "    if note.leaf(&owner).ok() != Some(*leaf) {", "    if false {")],
        _T10,
        "leaf/other",
    ),
    (
        "open-returns-rho",
        [
            (
                _D,
                "    pub k: u32,\n    pub entry: String,",
                "    pub k: u32,\n    pub entry: String,\n    pub rho: Word,",
            ),
            (_D, "            entry,\n        })", "            entry,\n            rho: *note.rho,\n        })"),
            # the view key's open (Task 14, 36e16ca91) builds an `Opened` too: the field filled there, the mutant compiles
            (
                f"{UA}/src/wallet/pool/view.rs",
                "            k: note.k,\n            entry,\n        })",
                "            k: note.k,\n            entry,\n            rho: *note.rho,\n        })",
            ),
        ],
        _T10,
        "the open returned rho",
    ),
    (
        # the product seal's encapsulation randomness not drawn inside (a fixed, caller-side value)
        "seal-nonce-from-caller",
        [
            (
                _D,
                "        OsRng.try_fill_bytes(&mut m[..]).map_err(|_| Error::Rng)?;\n"
                "        OsRng.try_fill_bytes(&mut e[..]).map_err(|_| Error::Rng)?;\n",
                "",
            )
        ],
        _T10,
        "mlkemCt",
    ),
    (
        "memo-aad-without-leaf",
        [(_D, "    [&chain_uid[..], token, leaf].concat()", "    [&chain_uid[..], token].concat()")],
        _T10,
        "creator/passed",
    ),
    (
        "dummy-sealed-to-own-version",
        [
            (
                _D,
                "        let kem_pk = kem_pk_of(&*seed)?;",
                "        let kem_pk = crate::wallet::kem::payment_kem_key_of(&self.secret, self.ua, 1, 1)?.kem_pk();",
            )
        ],
        _T10,
        "sealed to own version 1",
    ),
    (
        "dummy-fixed-bytes",
        [
            (
                _D,
                "        let plain = Zeroizing::new(r.take::<NOTE>()?.to_vec());",
                "        let plain = Zeroizing::new(vec![0u8; NOTE + 0 * r.take::<NOTE>()?.len()]);",
            )
        ],
        _T10,
        "two draws, two plaintexts",
    ),
    (
        "dummy-fixed-key",
        [(_D, "        let kem_pk = kem_pk_of(&*seed)?;", "        let kem_pk = kem_pk_of(&[7u8; 96])?;")],
        _T10,
        "two draws, two key pairs",
    ),
    (
        "memo-fresh-nonce",
        [
            (
                _D,
                _MEMO_SEAL,
                _MEMO_SEAL.replace(
                    "&NONCE,",
                    "&{\n            let mut n = [0u8; 12];\n            OsRng.fill_bytes(&mut n);\n            n\n        },",
                ),
            )
        ],
        _T10,
        "one leaf's creator memo, two builds",
    ),
    ("box-key-without-token", [(_K, _KEY_INFO, _KEY_INFO.replace("        token,\n", "", 1))], _T10, _KA_KEY),
    ("box-key-without-chainuid", [(_K, _KEY_INFO, _KEY_INFO.replace("        chain_uid,\n", "", 1))], _T10, _KA_KEY),
    ("box-aad-without-ua", [(_K, _AAD, _AAD.replace("        ua,\n", "", 1))], _T10, _KA_AAD),
    ("box-aad-without-chainuid", [(_K, _AAD, _AAD.replace("        chain_uid,\n", "", 1))], _T10, _KA_AAD),
    ("box-aad-without-token", [(_K, _AAD, _AAD.replace("        token,\n", "", 1))], _T10, _KA_AAD),
    (
        # an entry's length and the entries' count checked only after the parse
        "box-bound-after-parse",
        [
            (
                _K,
                "        if entries.len() > POOL_KEPT_MAX\n            || positions.len() > POOL_KEPT_MAX",
                "        if positions.len() > POOL_KEPT_MAX",
            ),
            (_K, "            || entries.iter().any(|e| e.len() != POOL_ENTRY_LEN)\n", ""),
            (
                _K,
                # re-anchored: the parse is `open_all`'s since the box fixes of 2026-12-22
                "&self.box_aad(), entries))?;\n",
                "&self.box_aad(), entries))?;\n"
                "        if entries.len() > POOL_KEPT_MAX || entries.iter().any(|e| e.len() != POOL_ENTRY_LEN) {\n"
                "            return Err(Error::Argument);\n        }\n",
            ),
        ],
        _T10,
        "an entry parsed before its bound",
    ),
    (
        "box-entry-position-from-name",
        [
            (
                _K,
                # re-anchored (controller call 2026-12-16 1): the loop is enumerated since the review fixes
                "        for (i, (e, s)) in opened.iter().zip(entries).enumerate() {\n            let at = e.position;",
                "        for (i, (e, s)) in opened.iter().zip(entries).enumerate() {\n"
                "            let at = positions.get(i).copied().unwrap_or(e.position);",
            )
        ],
        _T10,
        "an entry used at a position it was not sealed for",
    ),
    (
        "box-stale-entry-used",
        [(_K, "            if e.note.leaf(&e.owner).ok() != Some(*word) {", "            if false {")],
        _T10,
        "the replaced leaf's entry used",
    ),
    (
        # a position at or above the leaf count read as a word not given
        "box-entry-past-tree-end-kept",
        [(_K, "            if at >= next {", "            if false {")],
        _T10,
        "count 3",
    ),
    (
        "record-aad-without-type",
        [(_K, "        vec![record_type, record_scope],", "        vec![record_scope],")],
        _T10,
        "another type",
    ),
    (
        "record-aad-without-scope",
        [(_K, "        vec![record_type, record_scope],", "        vec![record_type],")],
        _T10,
        "record AAD spend/pool",
    ),
    (
        "record-key-is-the-box-key",
        [(_K, "        key_of(RECORD, ps, 0, 0, &c, &t, 0)", "        key_of(BOX, ps, 0, 0, &c, &t, 0)")],
        _T10,
        "record key spend/pool",
    ),
]

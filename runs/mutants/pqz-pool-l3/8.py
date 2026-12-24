# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 8 (PQP-0081, ZAP-0054 with family 2; P-26, P-10): each mutant killed by its named test of
# tests/pqz_pool_delivery.rs, run alone (feature vectors: the fixed-randomness seal and the KEM use counter), with that
# test's own failure text. The KDF and AAD are wallet/pool/delivery_kdf.rs, one for both families (controller call 6).
_KDF = f"{UA}/src/wallet/pool/delivery_kdf.rs"
_DEL = f"{UA}/src/facade/pqz_pool/delivery.rs"
_DER = f"{UA}/src/facade/pqz_pool/derive.rs"


def _t8(name):
    return ua_test(f"--features vectors --test pqz_pool_delivery -- --exact {name}")


TASKS["8"] = [
    (
        "delivery-aad-omits-anchor",
        [
            (
                _KDF,
                "    [&[family][..], chain_uid, token, anchor].concat()\n",
                "    let _ = anchor;\n    [&[family][..], chain_uid, token].concat()\n",
            )
        ],
        _t8("aad_binds_anchor_under_a_fixed_key"),
        "the control opens",
    ),
    (
        "delivery-anchor-always-leaf",
        [(_DEL, "        let a = if self.deposit_no != POOL_NO_DEPOSIT {", "        let a = if false {")],
        _t8("delivery_rows"),
        "deposit: opened",
    ),
    (
        "creator-memo-id-omits-salt",
        [(_DER, "                b.extend(salt);\n", "                let _ = (&mut b, salt);\n")],
        _t8("creator_memo_id_single_use"),
        "another salt takes another key",
    ),
    (
        "open-returns-rho",
        [(_DEL, "Ok(PqzPoolOpened {\n                v: note.v,", "Ok(PqzPoolOpened {\n                v: note.rho[0],")],
        _t8("open_returns_no_rho_no_seedleg"),
        # B0 item 9: `Debug` prints no field since A7, so the answer's own fields catch it
        "deposit: its public outputs",
    ),
    (
        "open-two-codes",
        [(_DEL, "        .map_err(one_code)?;\n        Note::of(&p)", "        ?;\n        Note::of(&p)")],
        _t8("open_refusal_one_code"),
        "one code",
    ),
    (
        "open-accepts-k-zero",
        [(_DEL, "        if beta > 1 || k == 0 {", "        if beta > 1 {")],
        _t8("delivery_refusals"),
        "k/0",
    ),
    (
        "open-anchor-words-unchecked",
        [(_DEL, "        canonical(&a)?;\n        Ok(a)", "        Ok(a)")],
        _t8("open_refusal_one_code"),
        "anchor/word-q: the key's uses",
    ),
    # review fix round 1: I1 (the small-order part), I2 (one per draw), I3 (the payer's checks), M1 (the memo's β)
    (
        "open-kemcheck-through",
        [(_DEL, "        Error::KeyRevoked => e,", "        Error::KeyRevoked | Error::KemCheck => e,")],
        _t8("open_refusal_one_code"),
        "kemCt/small-order-eph: one code",
    ),
    (
        "seal-draws-no-m",
        [(_DEL, "        OsRng.try_fill_bytes(&mut m[..]).map_err(|_| Error::Rng)?;\n", "")],
        _t8("seal_draws_fresh_randomness"),
        "mlkemCt",
    ),
    (
        "seal-draws-no-e",
        [(_DEL, "        OsRng.try_fill_bytes(&mut e[..]).map_err(|_| Error::Rng)?;\n", "")],
        _t8("seal_draws_fresh_randomness"),
        "x25519Eph",
    ),
    (
        "seal-skips-payer-check",
        [
            (
                _DEL,
                "        req.payer_check(t, &PqzPoolPayout::Note)?;\n",
                "        let _ = req.payer_check(t, &PqzPoolPayout::Note);\n",
            )
        ],
        _t8("seal_refusals"),
        "another chain",
    ),
    (
        "seal-anchor-unchecked",
        [(_DEL, "        canonical(anchor)?;\n", "")],
        _t8("seal_refusals"),
        "an anchor word = q",
    ),
    (
        "memo-beta-unchecked",
        [
            (
                _DEL,
                "        let (a, [beta]) = (r.elem()?, r.take()?);\n        if beta > 1 {",
                "        let (a, [beta]) = (r.elem()?, r.take()?);\n        if false {",
            )
        ],
        _t8("delivery_refusals"),
        "memo beta/2",
    ),
]

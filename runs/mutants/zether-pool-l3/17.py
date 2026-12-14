# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 17: the withdraws' proving, each mutant killed by its test of tests/zether_pool_withdraw.rs (vectors); (1/2) the
# proving path, (2/2) the spend handle's call.
_PS = "clients/zether-prover/pool/src/sigma.rs"
_PN = "clients/zether-prover/pool/src/note.rs"
_PC = "clients/zether-prover/pool/src/circuit/withdraw.rs"
_W = "clients/ua-rs/src/wallet/pool/withdraw.rs"
_DP = "clients/ua-rs/src/wallet/pool/deposit.rs"
_SHOWN = "        payee_shown(shown.map(|s| &s.payee), args.payee)?;\n"


def _wd(name):
    return ua_test(f"--features vectors --test zether_pool_withdraw {name}")


TASKS["17"] = [
    # the mask keyed to the note, not the attempt (R-1): the relation and the builder both, so the proof still verifies
    (
        "wd-wmemo-mask-constant",
        [
            (
                _PN,
                "    Fr::from(w) + hash2(tag::WMEMO, nsec, change_leaf)\n",
                "    Fr::from(w) + hash2(tag::WMEMO, nsec, Fr::zero())\n",
            ),
            (
                _PC,
                "        let mask = h.hash2(&mut c, tag::WMEMO, nsec, change_leaf)?;\n",
                "        let z = c.zero();\n        let mask = h.hash2(&mut c, tag::WMEMO, nsec, z)?;\n",
            ),
        ],
        _wd("hidden_masks_differ_by_amount"),
        "the hidden withdraw's mask is keyed to the attempt",
    ),
    # one coordinate of a Σ nonce fixed (ZAP-0068): the proofs still verify, the draw log shows the shared value
    (
        "wd-credit-nonce-coordinate-reused",
        [
            (
                _PS,
                "            let (kw, ks, k0, k1) = (\n                Fr::rand(&mut rng),\n                Fr::rand(&mut rng),\n",
                "            let (kw, ks, k0, k1) = (\n                Fr::rand(&mut rng),\n                Fr::from(7u64),\n",
            )
        ],
        _wd("sigma_nonces_fresh_per_proof"),
        "a nonce coordinate shared by two proofs",
    ),
    (
        "wd-link-nonce-coordinate-reused",
        [
            (
                _PS,
                "            let (kl, kt, k0, k1) = (\n                Fr::rand(&mut rng),\n                Fr::rand(&mut rng),\n",
                "            let (kl, kt, k0, k1) = (\n                Fr::rand(&mut rng),\n                Fr::from(7u64),\n",
            )
        ],
        _wd("sigma_nonces_fresh_per_proof"),
        "a nonce coordinate shared by two proofs",
    ),
    # (2/2) the spend handle's call
    (
        "wd-change-rho-reused",
        [
            (
                _W,
                "                (false, _) => (self.rho_change(ps, &nf, None)?, Zeroizing::new([0; 32])),\n",
                "                (false, _) => (Zeroizing::new(*note.rho), Zeroizing::new([0; 32])),\n",
            )
        ],
        _wd("own_deposit_withdrawn_change_from_the_derived_rho"),
        "the change's ρ′ is the derived one",
    ),
    (
        "wd-opening-leaf-unchecked",
        [(_W, "        if note.leaf(&owner)? != *leaf {\n", "        if false && note.leaf(&owner)? != *leaf {\n")],
        _wd("own_deposit_withdrawn_change_from_the_derived_rho"),
        "a change note without its head entry",
    ),
    (
        "wd-copy-always",
        [
            (
                _W,
                "            (WithdrawPayout::Hidden { auditor_copy, .. }, Some(au)) => au.full || auditor_copy,\n",
                "            (WithdrawPayout::Hidden { .. }, Some(_)) => true,\n",
            )
        ],
        _wd("hidden_copy_follows_auditor_copy"),
        "full false, auditorCopy false",
    ),
    (
        "wd-payee-kemhash-unchecked",
        [(_DP, "                && s.kem_pk_hash == r.kem_pk_hash\n", "")],
        _wd("withdraw_refused_on_replaced_kem_key"),
        "left: None",
    ),
    (
        "wd-payee-k-unchecked",
        [(_DP, "                && s.k == r.k\n", "")],
        _wd("withdraw_refused_on_replaced_k"),
        "left: None",
    ),
    (
        "wd-hidden-payee-uncompared",
        [
            (
                _W,
                _SHOWN,
                "        if !matches!(args.payout, WithdrawPayout::Hidden { .. }) {\n    " + _SHOWN + "        }\n",
            )
        ],
        _wd("withdraw_refused_on_replaced_kem_key"),
        "hidden true",
    ),
    (
        "wd-payee-amount-unchecked",
        [
            (
                _W,
                "        if shown.is_some_and(|s| s.amount != change) {\n",
                "        if false && shown.is_some_and(|s| s.amount != change) {\n",
            )
        ],
        _wd("withdraw_refused_on_another_payee_amount"),
        "left: None",
    ),
]

# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 17 (1/2): the withdraws' proving path, each mutant killed by its test of tests/zether_pool_withdraw.rs (vectors).
_PS = "clients/zether-prover/pool/src/sigma.rs"
_PN = "clients/zether-prover/pool/src/note.rs"
_PC = "clients/zether-prover/pool/src/circuit/withdraw.rs"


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
]

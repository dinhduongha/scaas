# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 18: the ragequit and the cooperative exit's owner proof; (1/2) the pool crate's byte entry, each mutant killed by
# clients/zether-prover/pool tests/ragequit.rs byte_entry (test-hooks); (2/2) the spend handle's proof and the
# depositor's signature.
_RS = "clients/zether-prover/pool/src/sigma.rs"
_RQB = (
    "cd clients/zether-prover/pool && CARGO_INCREMENTAL=0 ../../../scripts/capped cargo test --locked --offline "
    "--release -j2 --features test-hooks --test ragequit byte_entry"
)

TASKS["18"] = [
    # (1/2) the byte entry: a key not pinned to the circuitId asked, or another circuitId, let through (a witness the
    # relation refuses is the prover's own quotient check, no gate of the entry: controller call 18a)
    (
        "rqb-key-unbound",
        [(_RS, "    if !matches!(id, 16 | 17) || pk.vk().circuit_id() != Some(id) {", "    if false {")],
        _RQB,
        "a key of this circuit pinned to no circuitId",
    ),
    # the product entry on a fixed seed (ZAP-0068: its blinding drawn inside, from the operating system)
    (
        "rqb-product-seeded",
        [
            (
                _RS,
                "        let (mut rng, _) = rngs(&mut seed)?;\n        plonk::prove_blinded(&mut rng, pk, &c, &[], &[], None)\n",
                "        *seed = [7; 32];\n        let (mut rng, _) = rngs(&mut seed)?;\n"
                "        plonk::prove_blinded(&mut rng, pk, &c, &[], &[], None)\n",
            )
        ],
        _RQB,
        "the product proof draws its own seed",
    ),
]

# (2/2) the spend handle's proof and the depositor's signature, each killed by its test of
# tests/zether_pool_ragequit_exit.rs (vectors); the generic route by Task 16's routes test (its ZetherPoolRagequit row)
_RQ = "clients/ua-rs/src/wallet/pool/ragequit.rs"
_POL = "clients/ua-rs/src/wallet/policy.rs"


def _rq(name):
    return ua_test(f"--features vectors --test zether_pool_ragequit_exit {name}")


_COOP = _rq("cooperative_owner_proof_takes_the_shown_terms")

TASKS["18"] += [
    (
        "rq-shown-depositor-unchecked",
        [(_RQ, "        if shown.depositor != args.record.depositor {", "        if false {")],
        _COOP,
        "depositor",
    ),
    ("rq-shown-value-unchecked", [(_RQ, "        if shown.value != note.v {", "        if false {")], _COOP, "value"),
    (
        "rq-label-unchecked",
        [
            (
                _RQ,
                "        if label_of(&self.chain_uid, &self.token, &args.record)? != note.label {",
                "        if false {",
            )
        ],
        _COOP,
        "label",
    ),
    # the owner's key signs where only the label's depositor may
    (
        "rq-sign-by-owner-not-depositor",
        [(_RQ, "    if signer != Some(record.depositor) {", "    if false {")],
        _COOP,
        "the owner",
    ),
    (
        "rq-sign-shown-depositor-unchecked",
        [(_RQ, "    if shown.depositor != record.depositor {", "    if false {")],
        _COOP,
        "sign: depositor",
    ),
    (
        "rq-sign-value-unchecked",
        [(_RQ, '    if small(shown.value) != word_of("uint64", get("amount")?)? {', "    if false {")],
        _COOP,
        "sign: value",
    ),
    (
        "rq-sign-label-unchecked",
        [
            (
                _RQ,
                '    if label_of(&domain.chain_uid, &domain.contract, record)? != word_of("bytes32", get("label")?)?\n    {',
                "    if false {",
            )
        ],
        _COOP,
        "sign: label",
    ),
    (
        "rq-native-registry-unchecked",
        [(_RQ, "            registry_of(registry, &domain.chain_uid)?;\n", "")],
        _rq("native_id_ragequit_under_the_registry_domain"),
        "a registry domain of another chain word",
    ),
    # CREATOR's nullifier from the key chain's nk: the circuit's nf is hash2(NF, rho, position)
    (
        "rq-creator-nf-from-nk",
        [
            (
                _RQ,
                "                return Ok((wit, h2(tag::NF, &note.rho, &pos)?));",
                "                return Ok((wit, h2(tag::NF, &*self.nk(ps)?, &pos)?));",
            )
        ],
        _rq("creator_proof_from_an_incoming_key_opening"),
        "the spend handle's CREATOR ragequit",
    ),
    # the generic route (U-6; controller call 16b): ZetherPoolRagequit left signing by sign_scaas / sign_scaas_bls_multi
    (
        "rq-generic-route-signs",
        [
            (
                _POL,
                '            | "ZetherPoolRagequit"\n            | "ZetherPoolAspRoot"\n',
                '            | "ZetherPoolAspRoot"\n',
            )
        ],
        ua_test("--test zether_pool_routes generic_route_refuses_the_pool_structs"),
        "ZetherPoolRagequit: sign_scaas",
    ),
]

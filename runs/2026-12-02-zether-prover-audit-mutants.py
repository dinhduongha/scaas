# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Early audit, unit zether-prover (Fable, CZT-1, CZT-2, CZT-4, CZT-5; CZT-3 has none): one mutant per fix, each undoing it,
python3 runs/2026-12-02-zether-prover-audit-mutants.py check | run"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

ZP = "clients/zether-prover"
Z, S, E, A, N = (f"{ZP}/src/{f}.rs" for f in ("zether", "schnorr", "elgamal", "api", "nonce"))
DOC = f"cd {ZP} && ../../scripts/capped cargo test --doc api::HAZMAT"
LIB = f"cd {ZP} && ../../scripts/capped cargo test --lib"
RNG = f"cd {ZP} && ../../scripts/capped cargo test --test zether_proofs rng_failure_is_an_error"
CF = "compiled successfully, but it's marked `compile_fail`"
MUTANTS = [
    (
        "CZT-1: auditor_pop_with_k pub outside hazmat",
        [
            (S, "hazmat_pub! {\n/// The proof with an explicit nonce", "/// The proof with an explicit nonce"),
            (S, "#[doc(hidden)]\nfn auditor_pop_with_k", "#[doc(hidden)]\npub fn auditor_pop_with_k"),
            (S, "    pop.extend(encode_scalar::<C>(&(*k + c * x)));\n    pop\n}\n}\n", "    pop.extend(encode_scalar::<C>(&(*k + c * x)));\n    pop\n}\n"),
        ],
        DOC,
        CF,
    ),
    (
        "CZT-2: the salt is the raw RNG output again",
        [(Z, "        salt.copy_from_slice(&d.finalize()[..16]);\n", "        salt.copy_from_slice(&r[..]);\n")],
        f"cd {ZP} && ../../scripts/capped cargo test --test zether_proofs salt_hedged_against_a_stuck_rng",
        "CZT-2: one salt for two amounts",
    ),
    (
        "CZT-4: the signer gas added with wrapping_add",
        [(Z, "        .and_then(|g| g.checked_add(if relayed { signer_gas } else { 0 }))\n", "        .map(|g| g.wrapping_add(if relayed { signer_gas } else { 0 }))\n")],
        f"cd {ZP} && ../../scripts/capped cargo test --test zether_proofs ua_execute_adds_the_signer_kinds_verify_cap",
        "CZT-4: uaSignerGas 2^64 - 1 not refused",
    ),
    (
        "CZT-5 (nonces): Nonces::new with fill_bytes",
        [(N, "        rng.try_fill_bytes(&mut r).map_err(|_| ZError::Rng)?;\n", "        rng.fill_bytes(&mut r);\n")],
        RNG,
        "fill_bytes on a failed RNG",
    ),
    (
        "CZT-5 (salt): draw_salt with fill_bytes",
        [(Z, "        rng.try_fill_bytes(&mut r[..]).map_err(|_| ZError::Rng)?;\n", "        rng.fill_bytes(&mut r[..]);\n")],
        RNG,
        "fill_bytes on a failed RNG",
    ),
    (
        "CZT-5 (encrypt): Fr::rand for r",
        [(A, "            rng.try_fill_bytes(&mut b[..])\n                .map_err(|_| e(crate::ZError::Rng))?;\n            let r = Fr::<C>::from_be_bytes_mod_order(&b[..]);\n", "            let r = <Fr<C> as ark_ff::UniformRand>::rand(&mut *rng);\n")],
        RNG,
        "on a failed RNG",
    ),
    (
        "CZT-5 (BSGS table): from_bytes samples with fill_bytes",
        [(E, "        rng.try_fill_bytes(&mut rnd).map_err(|_| ZError::Rng)?;\n", "        rng.fill_bytes(&mut rnd);\n")],
        f"{LIB} table_save_load_verify",
        "fill_bytes on a failed RNG",
    ),
]

if __name__ == "__main__":
    main("zether-prover-audit", MUTANTS, prefix="2026-12-02")

# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Core L0 review, work order item 4 (the Zether batch: M10, M11, D-8, M22, M23, M24): one mutant per fix, each undoing it,
python3 runs/2026-12-02-core-l0-zether-mutants.py check | run"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

ZP = "clients/zether-prover"
Z, S, E, A = (f"{ZP}/src/{f}.rs" for f in ("zether", "schnorr", "elgamal", "api"))
DOC = f"cd {ZP} && ../../scripts/capped cargo test --doc api::HAZMAT"
LIB = f"cd {ZP} && ../../scripts/capped cargo test --lib"
WASM = f"cd {ZP} && ../../scripts/capped ./wasm-smoke.sh"
CF = "compiled successfully, but it's marked `compile_fail`"
MUTANTS = [
    (
        "M10: open_memo pub outside hazmat",
        [
            (Z, "hazmat_pub! {\n/// [`seal_memo`] backwards", "/// [`seal_memo`] backwards"),
            (Z, "\nfn open_memo<C: ZCurve>(", "\npub fn open_memo<C: ZCurve>("),
            (Z, "    Ok((salt, plain[0] & 1 == 1, legs))\n}\n}\n", "    Ok((salt, plain[0] & 1 == 1, legs))\n}\n"),
        ],
        DOC,
        CF,
    ),
    (
        "M24: sign_with_k pub outside hazmat",
        [
            (S, "hazmat_pub! {\n/// Schnorr with an explicit nonce", "/// Schnorr with an explicit nonce"),
            (S, "#[doc(hidden)]\nfn sign_with_k", "#[doc(hidden)]\npub fn sign_with_k"),
            (S, "    (r, e, *k + e * x)\n}\n}\n", "    (r, e, *k + e * x)\n}\n"),
        ],
        DOC,
        CF,
    ),
    (
        "M11: the nonce input without G, K, B, M (the 205-byte prefix before them)",
        [(S, "secret.extend_from_slice(&cp_prefix(e, amount, kind));", "secret.extend_from_slice(&cp_prefix(e, amount, kind)[..205]);")],
        f"{LIB} cp_nonce_covers_statement_points",
        "not in the nonce",
    ),
    (
        "D-8: c = 0 accepted",
        [(S, "    !c.is_zero()\n        && g * z", "    g * z")],
        f"{LIB} cp_zero_challenge_refused",
        "c = 0 opens any amount",
    ),
    (
        "M22: the endpoint 2^bound_bits refused",
        [(E, "        if g * Fr::<C>::from(bound) == *target {", "        if false && g * Fr::<C>::from(bound) == *target {")],
        f"{LIB} dlog_endpoint",
        "Ok(1024)",
    ),
    (
        "M23 (api): the payload's M used before its bound",
        [(A, "    if m == 0 || m > zether::MAX_RECIPIENTS as u64 {\n", "    if m == 0 {\n")],
        f"{LIB} payload_m_bounded_before_use",
        "payload_m_bounded_before_use",
    ),
    (
        "M23 (statement): M cast to usize before its bound",
        [(Z, "        let m = u64_of(&b[at_m..at_m + 32])?;\n", "        let m = u64_of(&b[at_m..at_m + 32])? as usize as u64;\n")],
        WASM,
        "multi transfer statement length",
    ),
]

if __name__ == "__main__":
    main("zether", MUTANTS, prefix="2026-12-02-core-l0")

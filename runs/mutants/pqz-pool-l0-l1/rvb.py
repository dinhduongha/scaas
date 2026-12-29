# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task rvb (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import CKV, FXC, T18, T20C, TJS, VBIN

FIX = "pqz-core/pqzh/ligero/src/pool/fixture.rs"
KAT = "smartcontracts/vectors/pqz/pqz_kat.py"
T_CHECK = T18 + " proofs_check"
T_KAT = "python3 -I smartcontracts/vectors/pqz/pqz_kat.py --check --pool n2304-kmax4096"
T_JS = "cd clients/clientkeys && node scripts/pqz-pool-vectors.mjs --check"


def drop_row(name):
    """the generator's named negative `name` not pushed"""
    return [(VBIN, f'            "{name}",\n', f'            "{name} (dropped)",\n')]


# L0 review vector batch (groups 10, 12, 13; V-4, V-5; E-13, E-14), after the regeneration. Equivalent on the
# regenerated inputs, so not run here: a guard alone removed (the generator's NOTE-IN step-1 check, the step-1 m1 check,
# the forced control's bound check, pqz_kat's fold m1 compare); each refusal is its commit's red line.
MUTANTS = [
    (
        "rv10-fixture-wrong-chain",
        [(FIX, "    let pk = sink_key(&[7; 32]);", "    let pk = sink_key(&[8; 32]);")],
        T_CHECK,
        "is not the step-1 row's",
    ),
    (
        "rv12c-drop-token",
        [(VBIN, '        "the token word\'s byte 0 = 1",\n', '        "the token word\'s byte 0 = 1 (dropped)",\n')],
        T_CHECK,
        "proofs_check",
    ),
    ("rv12c-drop-idx", drop_row("idx = 2^32"), T_CHECK, "proofs_check"),
    ("rv12c-drop-coefficient", drop_row("the first coefficient = q"), T_CHECK, "proofs_check"),
    ("rv12c-drop-salt", drop_row("the salt's first word = q"), T_CHECK, "proofs_check"),
    (
        "rvx1-salt-unreduced",
        [(FIX, "[be64(&SALT16, 0) % Q, be64(&SALT16, 8) % Q]", "[be64(&SALT16, 0), be64(&SALT16, 8)]")],
        T_CHECK,
        "proofs_check",
    ),
    (
        "rvx1-kat-typed-unreduced",
        [
            (
                KAT,
                '                    [x % Q for x in be64s(bytes.fromhex(c["value"]["salt"][2:]))],',
                '                    be64s(bytes.fromhex(c["value"]["salt"][2:])),',
            )
        ],
        T_KAT,
        "salt = typed.json's mod q",
    ),
    (
        "rvx1-kat-fixture-unreduced",
        [(KAT, '    if k == "salt":  # the struct', "    if False:  # the struct")],
        T_KAT,
        "salt = notes.json's salt",
    ),
    ("rvv5-js-m1", [(CKV, "fill(32, 0xd1)", "fill(32, 0xd2)")], T_JS, "typed.json differs"),
    (
        "rvv4-js-proof-hash",
        [(CKV, "proofHash: hex(keccak_256(pf))", "proofHash: hex(keccak_256(pf.slice(1)))")],
        T_JS,
        "auth.json differs",
    ),
    (
        "rvv4-js-chain-id",
        [(CKV, "s.stmt.slice(2 + 128, 2 + 192)", "s.stmt.slice(2 + 192, 2 + 256)")],
        T_JS,
        "auth.json differs",
    ),
    (
        "rvv4-js-auth-optional",
        [(CKV, "      bad.push(`missing ${set}/auth.json`);\n", "")],
        TJS,
        "a full check refuses a missing set or stage",
    ),
    (
        "rve13-op11-dropped",
        [(FXC, '[(OP_H, "op 10"), (OP_O, "op 11")]', '[(OP_H, "op 10")]')],
        T20C,
        "cheats_refused",
    ),
    (
        "rve14-control-same-tag",
        [
            (
                VBIN,
                "        s_t[..32].copy_from_slice(&op_tag(PoolName::Withdraw, a1));",
                "        s_t[..32].copy_from_slice(&op_tag(PoolName::WithdrawCommit, z));",
            )
        ],
        T_CHECK,
        "the forced control does not reach the verification, or is accepted",
    ),
]

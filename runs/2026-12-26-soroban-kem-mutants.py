# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the KEM public key check on Soroban (CTR-UA-0079, branch soroban-kem-check): each half and each bound of
`kem_admissible`, each write path without its call, its place among the refusals, and the node's name for the refusal, one at a
time. runs/mutants_lib.py on scripts/mutant_guard.py; record runs/2026-12-26-soroban-kem-mutants.txt (full output in the
git-ignored .log). Usage: python3 runs/2026-12-26-soroban-kem-mutants.py check | run [name ...]. UNAUDITED tooling."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

REG = "smartcontracts/soroban/contracts/ua-registry/src/lib.rs"
NODE = "scaas-node/src/adapters/soroban.rs"
SOR = "cd smartcontracts/soroban && ../../scripts/capped cargo test --locked -p scaas-ua-registry -- "
ROWS = SOR + "ua_portable_kem_admission_rows_on_every_write"
ORDER = SOR + "ua_portable_kem_check_order"
NODE_RUN = "cd scaas-node && ../scripts/capped cargo test --locked --lib -- adapters::soroban::tests::registry_"
Q = "register: a coefficient at 3,329"
LOW = "(b0 | (b1 & 15) << 8) < ML_KEM_Q"
HIGH = "(b1 >> 4 | b2 << 4) < ML_KEM_Q"
RESULT = "coefficients && u < X25519_P_MINUS_1 && !small"
IN_REGISTER = "            check_kem_pk(env, attrs.kem.scheme, &pk);\n"
IN_SET = "        check_kem_pk(&env, kem.scheme, &pk);\n"
EARLY = "    if !pk.is_empty() {\n        check_kem_pk(env, attrs.kem.scheme, &pk);\n    }\n"
HOLDER = "    if (commit || !pk.is_empty()) && !kem_holder(kind) {\n"
PROOF = "    if pqz != (attrs.pqz_pop_hash != none) || attrs.pqz_pop_hash.to_array() == EMPTY_HASH {\n"
SKIPPED = "        if {} {{\n            check_kem_pk(&env, kem.scheme, &pk);\n        }}\n"


def row(name, old, new, reason):
    """A mutant of the contract that the named row on the named write must catch."""
    return (name, [(REG, old, new)], ROWS, reason)


def order(name, *edits):
    return (name, [(REG, *e) for e in edits], ORDER, "ua_portable_kem_check_order' (")


MUTANTS = [
    row("modulus-half-removed", RESULT, "u < X25519_P_MINUS_1 && !small", Q),
    row("x25519-half-removed", RESULT, "coefficients", "register: small-order pk_X 0"),
    row("low-coefficient-q-admitted", LOW, LOW.replace(") < ", ") <= "), Q),
    row("high-coefficient-q-admitted", HIGH, HIGH.replace(") < ", ") <= "), "register: a high coefficient at 3,329"),
    row("low-coefficient-unchecked", f"{LOW} && ", "", Q),
    row("high-coefficient-unchecked", f" && {HIGH}", "", "register: a high coefficient at 3,329"),
    row("coefficient-only-not-q", LOW, LOW.replace(") < ", ") != "), "register: a coefficient at 4,095"),
    row("only-first-and-last-pair", "chunks_exact(3).all", "chunks_exact(3).step_by(511).all", "register: a middle pair's"),
    row("last-pair-left-out", "pk[1..1_537]", "pk[1..1_534]", "register: the last pair's high coefficient at 3,329"),
    row("first-pair-left-out", "pk[1..1_537]", "pk[4..1_537]", Q),
    # the base key's own seed holds a word at or above 3,329, so it falls before the all-0xff row
    row("seed-read-as-coefficients", "pk[1..1_537]", "pk[1..1_569]", "register: base"),
    row("p-minus-1-admitted", "u < X25519_P_MINUS_1", "u <= X25519_P_MINUS_1", "register: small-order pk_X p - 1"),
    row("canonical-bound-removed", " && u < X25519_P_MINUS_1", "", "register: small-order pk_X p - 1"),
    row("u-2-refused", "u[31] < 2", "u[31] < 3", "register: pk_X = 2"),
    row("p-minus-2-refused", "ffffffffec\")", "ffffffffeb\")", "register: pk_X = p - 2"),
    row("u-0-admitted", "u[31] < 2", "u[31] == 1", "register: small-order pk_X 0"),
    row("u-1-admitted", "u[31] < 2", "u[31] < 1", "register: small-order pk_X 1"),
    row(
        "order-8-a-admitted",
        "X25519_ORDER_8.contains",
        "X25519_ORDER_8[1..].contains",
        "register: small-order pk_X of order 8",
    ),
    row(
        "order-8-b-admitted",
        "X25519_ORDER_8.contains",
        "X25519_ORDER_8[..1].contains",
        "register: small-order pk_X of order 8",
    ),
    row("u-read-big-endian", "    u.reverse();\n", "", "register: "),
    row("key-never-checked", "if !kem_admissible(&b)", "if false", Q),
    row("register-without-its-call", IN_REGISTER, "", Q),
    row("set-kem-key-without-its-call", IN_SET, "", "set_kem_key 1: a coefficient at 3,329"),
    row("version-above-0-unchecked", IN_SET, SKIPPED.format("version == 0"), "set_kem_key 1: a coefficient at 3,329"),
    row("version-0-fill-unchecked", IN_SET, SKIPPED.format("version != 0"), "set_kem_key 0: a coefficient at 3,329"),
    row(
        "relayer-register-unchecked",
        IN_REGISTER,
        "            if !relayer_checked(kind) {\n                check_kem_pk(env, attrs.kem.scheme, &pk);\n            }\n",
        "relayer register: a coefficient at 3,329",
    ),
    row(
        "relayer-set-kem-key-unchecked",
        IN_SET,
        SKIPPED.format("!relayer_checked(r.kind)"),
        "relayer set_kem_key 1: a coefficient at 3,329",
    ),
    order(
        "register-check-after-the-pop",
        (IN_REGISTER, ""),
        (
            "    let pop = if kind == MSIG {\n",
            "    if !pk.is_empty() {\n        check_kem_pk(env, attrs.kem.scheme, &pk);\n    }\n    let pop = if kind == MSIG {\n",
        ),
    ),
    order("register-check-before-the-holder", (IN_REGISTER, ""), (HOLDER, EARLY + HOLDER)),
    order("register-check-before-the-proof-hash", (IN_REGISTER, ""), (PROOF, EARLY + PROOF)),
    order(
        "set-kem-key-check-after-the-signature",
        (IN_SET, ""),
        (
            "        let sig_hash = env.crypto().keccak256(&stored).into();\n        put(&env, &k,",
            IN_SET + "        let sig_hash = env.crypto().keccak256(&stored).into();\n        put(&env, &k,",
        ),
    ),
    order(
        "fill-check-after-the-commit",
        (IN_SET, SKIPPED.format("version != 0")),
        (
            "            (Bytes::new(&env), r.pop_checked)\n",
            "    " + IN_SET + "            (Bytes::new(&env), r.pop_checked)\n",
        ),
    ),
    ("contract-code-renumbered", [(REG, "KemCheck = 22,", "KemCheck = 23,")], NODE_RUN + "errors_are", "KemCheck = 23"),
    (
        "node-names-swapped",
        [(NODE, '"KemKeyHash",\n    "KemCheck",\n', '"KemCheck",\n    "KemKeyHash",\n')],
        NODE_RUN,
        "KemKeyHash",
    ),
    ("node-refusal-unnamed", [(NODE, 'Some(n) => format!("{n}: {reason}")', "Some(_) => reason")], NODE_RUN, "Revert("),
    (
        "node-names-any-contract",
        [(NODE, "SimError::Revert(r) if registry_write =>", "SimError::Revert(r) =>")],
        NODE_RUN,
        "KemCheck: HostError",
    ),
    (
        "node-refusal-requeued",
        [(NODE, "=> SimError::Revert(name_registry_error(r)),", "=> SimError::Transport(name_registry_error(r)),")],
        NODE_RUN,
        "Transport(",
    ),
]

if __name__ == "__main__":
    main("kem", MUTANTS, prefix="2026-12-26-soroban")

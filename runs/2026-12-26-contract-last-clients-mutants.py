# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the review fixes outside the EVM tree on branch contract-last (CTR-UA-0079: rows N-1, N-2, N-3, C-1, C-3, C-4,
C-5): each fix taken back, one at a time; A-1's own are in script/onchain/test_mldsa_on.py. runs/mutants_lib.py on
scripts/mutant_guard.py; record runs/2026-12-26-contract-last-clients-mutants.txt (full output in the git-ignored .log).
Usage: python3 runs/2026-12-26-contract-last-clients-mutants.py check | run [name ...], `dart` on PATH. UNAUDITED tooling."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main


def cargo(crate, args, test):
    up = "/".join([".."] * (crate.count("/") + 1))
    return f"cd {crate} && {up}/scripts/capped cargo test --locked {args} -- {test}", test


def js(file, pattern):
    return f"cd clients/clientkeys && node --test --test-name-pattern '{pattern}' test/{file}.test.js", pattern


def m(name, file, old, new, run):
    return (name, [(file, old, new)], *run)


RS, JS = "clients/ua-rs/src", "clients/clientkeys/src"
UA_RS = "--features app-core,vectors --test"
MUTANTS = [
    m(
        "N-1-error-not-declared",
        "scaas-node/src/abi.rs",
        "        error UAKemCheck();\n",
        "",
        cargo("scaas-node", "--lib", "registry_kem_key_refusals_decode_by_name"),
    ),
    m(
        "N-2-every-node-key-admitted",
        "scaas-node/src/tree_set.rs",
        "scaas_ua::ua_portable::kem_admission(pk).is_none()",
        "scaas_ua::ua_portable::kem_admission(pk).is_none() || pk.len() == 1601",
        cargo("scaas-node", "--lib", "admission_is_the_vectors"),
    ),
    m(
        "N-3-record-key-unchecked",
        f"{RS}/ua_portable.rs",
        "        Some(_) => Err(UAError::KemCheck),\n",
        "        Some(_) => Ok(scheme),\n",
        cargo("scaas-node", "--lib", "an_inadmissible_kem_key_is_refused"),
    ),
    m(
        "C-1-empty-key-named-scheme",
        "clients/ua-dart/lib/src/pool.dart",
        "if (pk.isNotEmpty && pk[0] != 1) throw UAError('UAKemScheme', '${pk[0]}');",
        "if (pk.isEmpty || pk[0] != 1) throw UAError('UAKemScheme');",
        (
            "cd clients/ua-dart && dart test test/vectors_test.dart -N 'CTR-UA-0079: every admission row'",
            "CTR-UA-0079: every admission row",
        ),
    ),
    m(
        "C-3-ua-rs-refusal-folded",
        f"{RS}/wallet/kem.rs",
        "        Err(UAError::KemCheck) => Err(Error::KemCheck),\n",
        "",
        cargo("clients/ua-rs", f"{UA_RS} tree", "tree_refusals_beside_twins"),
    ),
    m(
        "C-3-clientkeys-refusal-folded",
        f"{JS}/treekem.js",
        'if (e?.code === "UAKemCheck") refuse("KemCheck");',
        "",
        js("treekem", "C-1: a key no signed tree hash covers"),
    ),
    m(
        "C-4-ua-rs-opening-key-unchecked",
        f"{RS}/ua_portable.rs",
        "        record_kem_scheme(r.open_kem)?;\n",
        "",
        cargo("clients/ua-rs", f"{UA_RS} ua_portable", "scoped_key_records_read_the_current_structure"),
    ),
    m(
        "C-4-clientkeys-opening-key-unchecked",
        f"{JS}/ua-verify.js",
        "  ua.kemKeyOf(kemPk);",
        "  ",
        js("ua-portable", "K3-3 with CTR-UA-44"),
    ),
    m(
        "C-5-non-canonical-pkX-sealed",
        "clients/zether-prover/src/tax_build.rs",
        "(MontgomeryPoint(pk_x) * Scalar::ONE).to_bytes() != pk_x",
        "false",
        cargo("clients/zether-prover", "--features hazmat,test-hooks --test tax_build", "tax_envelope_kem_admission"),
    ),
]

if __name__ == "__main__":
    main("clients", MUTANTS, prefix="2026-12-26-contract-last")

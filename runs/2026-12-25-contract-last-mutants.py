# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the last contract PR before the freeze (branch contract-last): `RH2` (docs/superpowers/plans/
2026-12-24-role-holder-level.md, CTR-GOV-0038: RH1's first mutant against RH2's tests) and `KEM` (CTR-UA-0079: each part of
the public KEM key check, each place that runs it, its place in the order), one list per task, chosen by LAST_TASK=<id>; record runs/2026-12-25-contract-last-<id>-mutants.txt (full output in the git-ignored .log beside it).
runs/mutants_lib.py on scripts/mutant_guard.py. Each mutant names its killing test.
Usage: LAST_TASK=<id> python3 runs/2026-12-25-contract-last-mutants.py check | run [name ...]
Heavy commands run through scripts/capped. UNAUDITED tooling."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

EVM = "smartcontracts/evm"


def forge(path, test):
    return f"cd {EVM} && ../../scripts/capped forge test --match-path '{path}' --match-test '{test}'"


def lone(path, test):
    """`forge` in a project of one file, `contract Lone is <the test contract>`: a mutant then compiles that test's imports.
    Under the work tree's own directories forge reads every test file's ABI first, so each mutant of UAKinds.sol, which nearly
    every file imports, would compile them all."""
    stem = Path(path).name.removesuffix(".t.sol")
    d = f"cache/mutants/{stem}"
    src = f'import {{{stem}Test}} from "../../../../{path}"; contract Lone is {stem}Test {{}}'
    dirs = " ".join(f"FOUNDRY_{k}={d}/t" for k in ("SRC", "TEST", "SCRIPT"))
    return (
        f"cd {EVM} && mkdir -p {d}/t && printf '%s' 'pragma solidity ^0.8.24; {src}' > {d}/t/Lone.t.sol && "
        f"{dirs} FOUNDRY_OUT={d}/out FOUNDRY_CACHE_PATH={d}/cache ../../scripts/capped forge test "
        f"--match-contract '^Lone$' --match-test '{test}'"
    )


_GOV = f"{EVM}/src/governance/GovernanceLib.sol"
_NO_LEVEL = [(_GOV, "uint8 level = levelOf(s);", "uint8 level = 0;")]


def _level_dropped(name, path, test):
    return (name, _NO_LEVEL, forge(path, test), test)


_KINDS = f"{EVM}/src/ua/UAKinds.sol"
_ROWS = ("test/ua/UAKemAdmissible.t.sol", "test_admissionRowsMatchVectors")


def _rule(name, old, new):
    return (name, [(_KINDS, old, new)], lone(*_ROWS), _ROWS[1])


def _site(name, file, old, new, path, test):
    return (name, [(f"{EVM}/{file}", old, new)], lone(path, test), test)


def _moved(name, file, check, after, moved, test):
    """The check taken from its place and put (`moved`) after `after`: only the order changes."""
    f = f"{EVM}/{file}"
    return (name, [(f, check, ""), (f, after, after + moved)], lone("test/ua/UAKemCheck.t.sol", test), test)


TASKS = {
    "RH2": [
        _level_dropped(
            "level-clause-dropped-bit5",
            "test/zether/pool/PoolExclude.t.sol",
            "test_poolToken_bit5_everyLevelAndGrantee",
        ),
        _level_dropped(
            "level-clause-dropped-bit34",
            "test/as/confidential/ZetherTaxConfig.t.sol",
            "test_bit34_msigHolder_kinds10_11",
        ),
    ],
    "KEM": [
        _rule("length-unchecked", "        if (pk.length != KEM_PK_LENGTH) return false;\n", ""),
        _rule("low-coefficient-unchecked", "gt(or(shr(16, w), shl(8, and(b1, 15))), 3328)", "0"),
        _rule("high-coefficient-unchecked", "gt(or(shr(4, b1), shl(4, and(w, 0xff))), 3328)", "0"),
        _rule("low-coefficient-bound-3330", "shl(8, and(b1, 15))), 3328)", "shl(8, and(b1, 15))), 3329)"),
        _rule("high-coefficient-bound-3328", "shl(4, and(w, 0xff))), 3328)", "shl(4, and(w, 0xff))), 3327)"),
        _rule("earlier-pairs-forgotten", "                    bad,\n", "                    0,\n"),
        _rule("last-pair-skipped", "let e := add(p, 1536)", "let e := add(p, 1533)"),
        _rule("rho-read-as-coefficients", "let e := add(p, 1536)", "let e := add(p, 1539)"),
        _rule(
            "scheme-byte-unchecked", "            bad := iszero(eq(byte(0, mload(add(pk, 32))), 1)) // the scheme\n", ""
        ),
        _rule("not-below-p-admitted", "u < P25519 - 1\n", "u < 2 ** 255 && u != P25519 - 1\n"),
        _rule("bit-255-admitted", "u < P25519 - 1\n", "(u < P25519 - 1 || u >> 255 == 1)\n"),
        _rule("zero-and-one-admitted", " && u > 1 && ", " && "),
        _rule("one-admitted", " && u > 1 && ", " && u > 0 && "),
        _rule("p-minus-1-admitted", "u < P25519 - 1\n", "u < P25519\n"),
        _rule(
            "order-8-first-admitted",
            " && u != 325606250916557431795983626356110631294008115727848805560023387167927233504",
            "",
        ),
        _rule(
            "order-8-second-admitted",
            " && u != 39382357235489614581723060781553021112529911719440698176882885853963445705823",
            "",
        ),
        _site(
            "registry-check-dropped-register",
            "src/ua/UARegistryRegLib.sol",
            "        if (!UAKinds.kemAdmissible(pk)) revert IUARegistry.UAKemCheck();\n",
            "",
            "test/ua/UAKemCheck.t.sol",
            "test_register_fullKey",
        ),
        _site(
            "check-dropped-setKemKey",
            "src/ua/UARegistryAuxLib.sol",
            "        UARegistryRegLib._checkKemPk(kemPk);\n",
            "",
            "test/ua/UAKemCheck.t.sol",
            "test_setKemKey",
        ),
        _site(
            "check-dropped-scoped-openKem",
            "src/ua/UARegistryAuxLib.sol",
            "        if (c.kemPk.length != 0) UARegistryRegLib._checkKemPk(c.kemPk);\n",
            "",
            "test/ua/UAKemCheck.t.sol",
            "test_setPqzScopedKey_openKem",
        ),
        _site(
            "check-dropped-payment-key",
            "src/ua/UAPayKem.sol",
            "        if (!UAKinds.kemAdmissible(kemPk)) revert IUARegistry.UAKemCheck();\n",
            "",
            "test/ua/UAKemCheck.t.sol",
            "test_setPaymentKemKey_bothFamilies",
        ),
        _site(
            "check-dropped-tree-leaf",
            "src/pqgroup/PqGroupTree.sol",
            "        if (!UAKinds.kemAdmissible(pk)) _treeFail(T_KEM_KEY, uint256(ua), keyId);\n",
            "",
            "test/pqchat/PqChatTree.t.sol",
            "test_keyFailingTheCheckRefusedAtItsWrap",
        ),
        _site(
            "check-dropped-tree-node-key",
            "src/pqchat/PqChatTree.sol",
            "            if (!UAKinds.kemAdmissible(nk)) revert IPqChat.PqChatKemKey(eid, uint64(k));\n",
            "",
            "test/pqchat/PqChatTreeRules.t.sol",
            "test_nodeKeyFailsAdmission",
        ),
        _moved(
            "check-after-the-pop-register",
            "src/ua/UARegistryRegLib.sol",
            "            if (kemPk.length != 0) _checkKemPk(kemPk);\n",
            "            revert IUARegistry.UAPoP();\n        }\n",
            "        if (attrs.kem.mlkemEk.length != 0) _checkKemPk(UAKinds.kemPk(attrs.kem));\n",
            "test_register_checkBeforeThePop",
        ),
        _moved(
            "check-after-the-hash-setKemKey",
            "src/ua/UARegistryAuxLib.sol",
            "        UARegistryRegLib._checkKemPk(kemPk);\n",
            "            if (keccak256(kemPk) != committed) revert IUARegistry.UAKemKeyHash(ua);\n",
            "            UARegistryRegLib._checkKemPk(kemPk);\n",
            "test_fill_checkBeforeTheHash",
        ),
        _moved(
            "check-after-the-signature-scoped-openKem",
            "src/ua/UARegistryAuxLib.sol",
            "        if (c.kemPk.length != 0) UARegistryRegLib._checkKemPk(c.kemPk);\n",
            "        if (!_portableOk(c.kind, c.d, ua, UAKinds.PURPOSE_PQZ_SCOPED_KEY, rd, sig)) {\n"
            "            revert IUARegistry.UAUnauthorized(ua);\n        }\n",
            "        if (c.kemPk.length != 0) UARegistryRegLib._checkKemPk(c.kemPk);\n",
            "test_setPqzScopedKey_checkBeforeTheSignature",
        ),
    ],
}

if __name__ == "__main__":
    task = os.environ.get("LAST_TASK", "")
    if task not in TASKS:
        sys.exit(f"LAST_TASK must be one of {' '.join(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-25-contract-last")

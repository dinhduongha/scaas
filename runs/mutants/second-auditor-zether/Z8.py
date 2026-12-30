# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task Z8: the pool's hidden withdraw with a second auditor: its checks, the digest whose residue is the ctx, the finish, the
records and the readers."""

_T8 = "test/zether/pool/PoolSecondAuditor.t.sol"


def _hid(name):
    return forge(_T8, name) + " --match-contract PoolSecondHiddenTest"


def _tax8(name):
    return forge(_T8, name) + " --match-contract PoolSecondTaxTest"


def _v8(old, new):
    return [(f"{_EVM}/pool/ZetherPoolSecondAuditorVerifier.sol", old, new)]


_land8 = _hid("test_lands_everyMode")
_credit8 = _hid("test_credit_refusals")
_c8 = _hid("test_c_refusals")
_twin8 = _hid("test_twinChecks")
_field8 = _hid("test_changedField_refused")

_hook8 = _hooks(
    f"{_EVM}/pool/ZetherPoolLayer.sol",
    """        address lib = address(ZetherPoolSecondAuditorLib);
        ZetherPoolSpendLib.withdrawOpen(w.chainUid, w.validUntilBlock);
        _zpRegPoolPause();
        if (!ZetherLib.registeredOn(_zpRegistry(), ZetherTypes.UA.wrap(w.recipient))) {
            revert IZetherToken.AccountNotRegistered(ZetherTypes.UA.wrap(w.recipient));
        }
        _zpRelayerPayee(w.relayer, w.fee);
        _zpLib(lib, ZetherPoolSecondAuditorLib.withdrawHiddenChecks.selector, "");
        _zpRegFeeTo(w.relayer, w.fee);
""",
)
_reg8 = _tax8("test_hiddenWithdraw_regulatedHooks")

TASKS["Z8"] = [
    ("pause-not-asked", _hook8("        _zpRegPoolPause();\n"), _reg8, "test_hiddenWithdraw_regulatedHooks"),
    (
        "payee-not-registered",
        _hook8(
            "        if (!ZetherLib.registeredOn(_zpRegistry(), ZetherTypes.UA.wrap(w.recipient))) {\n            revert IZetherToken.AccountNotRegistered(ZetherTypes.UA.wrap(w.recipient));\n        }\n"
        ),
        _twin8,
        "test_twinChecks",
    ),
    ("relayer-any", _hook8("        _zpRelayerPayee(w.relayer, w.fee);\n"), _twin8, "test_twinChecks"),
    ("relayer-frozen", _hook8("        _zpRegFeeTo(w.relayer, w.fee);\n"), _reg8, "test_hiddenWithdraw_regulatedHooks"),
    (
        "nullifier-kind-3",
        _p5(
            "ZetherPoolTypes.SPEND_WITHDRAW_HIDDEN_SECOND_AUDITOR | (uint256(changeIndex) << 8)",
            "ZetherPoolTypes.SPEND_WITHDRAW_HIDDEN | (uint256(changeIndex) << 8)",
        ),
        _land8,
        "test_lands_everyMode",
    ),
    (
        "ctx-without-c",
        _p5("abi.encode(w, a.secondAuditorUA, a.payId)", "abi.encode(w, bytes32(0), a.payId)"),
        _field8,
        "test_changedField_refused",
    ),
    (
        "ctx-without-the-reference",
        _p5("abi.encode(w, a.secondAuditorUA, a.payId)", "abi.encode(w, a.secondAuditorUA, bytes32(0))"),
        _field8,
        "test_changedField_refused",
    ),
    (
        "ctx-not-the-digests-residue",
        _p5("ZetherPoolLib._ctx(digest), proof", "uint256(keccak256(abi.encode(digest))) % ZetherPoolTypes.R, proof"),
        _land8,
        "BadProof",
    ),
    (
        "presence-from-the-shared-point",
        _p5("bool copy = !ZetherPoolLib._isO(credit.cWa);", "bool copy = !ZetherPoolLib._isO(credit.dWa);"),
        _land8,
        "PoolAuditorCopy",
    ),
    (
        "optional-held-to-fulls-rule",
        _p5("if (m == ZetherTypes.AuditorMode.FULL ? !copy", "if (m != ZetherTypes.AuditorMode.NONE ? !copy"),
        _land8,
        "PoolAuditorCopy",
    ),
    (
        "copy-on-a-token-without-an-auditor",
        _p5(
            "m == ZetherTypes.AuditorMode.FULL ? !copy : m == ZetherTypes.AuditorMode.NONE && copy",
            "m == ZetherTypes.AuditorMode.FULL && !copy",
        ),
        _credit8,
        _ERR,
    ),
    ("c-the-payee", _p5("        A2._notParty(a.secondAuditorUA, w.recipient);\n", ""), _c8, _ERR),
    (
        "c-the-states-auditor",
        _p5("            A2._notParty(a.secondAuditorUA, aud);\n", ""),
        _hid("test_sharedAuditorAsC"),
        _ERR,
    ),
    (
        "auditor-the-payee",
        _p5("            if (w.recipient == aud) revert IZetherToken.AuditorKeyAsParty();\n", ""),
        _c8,
        _ERR,
    ),
    (
        "c-without-a-key",
        _p5(
            "        A2._key(z, ChainEnvCode.registry(), a.secondAuditorUA);\n        A2._notParty",
            "        A2._notParty",
        ),
        _c8,
        _ERR,
    ),
    (
        "copy-zero",
        _p5(
            " || ZetherPoolLib._isO(credit.dWa)\n                || ZetherPoolLib._isO(a.cWa2)\n",
            " || ZetherPoolLib._isO(credit.dWa)\n",
        ),
        _credit8,
        _ERR,
    ),
    ("shared-point-zero", _p5(" || ZetherPoolLib._isO(credit.dWa)\n", "\n"), _credit8, _ERR),
    (
        "spend-checks-dropped",
        _p5(
            "        ZetherPoolSpendLib._spendChecks(w.nullifier, w.changeLeaf, w.wMemo, w.root, w.aspRoot, delivery, link);\n",
            "",
        ),
        _twin8,
        "test_twinChecks",
    ),
    (
        "proof-not-asked-for",
        _p5(
            "        ZetherPoolSpendLib._withdrawHiddenVerify(l, w, credit.cCpW, link, ZetherPoolLib._ctx(digest), proof);\n",
            "",
        ),
        _field8,
        _ERR,
    ),
    (
        "credit-link-not-asked-for",
        _p5("        _verifyCredit(digest, st, b, credit, a, sigma);\n", ""),
        _hid("test_wrongCopy_refused"),
        "did not revert as expected",
    ),
    (
        "opening-proof-not-asked-for",
        _p5(
            "        ZetherPoolLib._verifyOpeningPok(ZetherPoolLib._dom(), digest, 2, proofHash, b, credit.cCpW, pok);\n",
            "",
        ),
        _field8,
        "did not revert as expected",
    ),
    (
        "auditor-link-not-asked-for",
        _p5("            ZetherPoolSpendLib._linkSigma(digest, b, link);\n", ""),
        _field8,
        "test_changedField_refused",
    ),
    (
        "record-not-named",
        _p5(
            "        A2._name(w.nullifier, a.secondAuditorUA, !ZetherPoolLib._isO(credit.cWa), true, 1, A2.FORM_POOL);\n",
            "",
        ),
        _land8,
        "test_lands_everyMode",
    ),
    (
        "credit-in-the-twins-mapping",
        _p5(
            "ZetherPoolStore.Credit storage c = ZetherPoolStore.$().poolCreditsSecondAuditor[nf];\n        bytes memory rw = abi.encode(",
            "ZetherPoolStore.Credit storage c = ZetherPoolStore.$().poolCredits[nf];\n        bytes memory rw = abi.encode(",
        ),
        _land8,
        "test_lands_everyMode",
    ),
    (
        "credit-index-word-missing",
        _p5(
            "abi.encode(credit.cW), abi.encode(credit.dW), w.nullifier\n",
            "abi.encode(credit.cW), abi.encode(credit.dW), bytes32(0)\n",
        ),
        _land8,
        "test_lands_everyMode",
    ),
]

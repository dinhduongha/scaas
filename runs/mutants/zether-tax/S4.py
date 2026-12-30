# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Rows S4-1 to S4-3: the token as the inner fee's beneficiary, the auditor named before the parties are held against it, the
guard of the three taxed entries on both regulated kinds."""

LAY = f"{EVM}/src/zether/ZetherLayer.sol"
PLAY = f"{EVM}/src/zether/pool/ZetherPoolLayer.sol"
WCO = f"{EVM}/src/zether/WrappedZetherTokenCore.sol"
TXL = f"{EVM}/src/zether/ZetherTaxLib.sol"
_TAXT = "test/zether/ZetherTax.t.sol"
# the built taxed payment from its tax account on, not its twin with a second auditor
_PAID = "        _regName(taxAccount);\n" "        _regName(feePayee);\n        uint256 fee;\n        (entryRef, fee) = abi.decode(\n            _lib(address(ZetherTaxLib)"
_OWN = "        if (beneficiary == MetaTxLib.pad(address(this))) revert IERC20MetaTx.TransferToSelf();\n"
_EVERY = forge(_TAXT, "test_beneficiaryTokenItself_everyEntry")
_FREE = forge(_TAXT, "test_beneficiaryTokenItself_noInnerFee_provenPayment")
_HID = forge("test/zether/pool/PoolDepositHidden.t.sol", "test_beneficiaryTokenItself_refused")
_ORDER = forge(_TAXT, "test_auditorNamed_beforeThePartyCheck")
_FULL = forge(_TAXT, "test_auditorFull_optOut_refused")
_GUARD = forge(_TAXT, "test_taxedEntries_nonReentrant")
_STEP = "        _auditorNoParty(c, pp.from, pp.to);\n"
_COPIES = "        bytes memory ya = ZetherLib._auditorOn(c, _audOff(t, pp.to.length), pp.to.length, auditorUA, auditorCheck);\n"
_BACK = [(TXL, _COPIES + _STEP, _STEP + _COPIES)]


def _open(kind, name, sig, mod):
    """The entry forwarded without the guard (`_forwardView`'s raw call)."""
    f = f"{EVM}/src/regulated/{kind}ZetherRegulatedToken.sol"
    return (f"{kind.lower()}-{name}-unguarded", [(f, f"{sig}        _forward({mod});", f"{sig}        _forwardView({mod});")], _GUARD, "!= Reentrancy()")


_SIGS = [
    (
        "direct",
        "    function mtxConfidentialPayWithTax(IZetherTaxToken.ZetherTaxPay calldata, bytes32, uint8, bytes calldata)\n"
        "        external\n        returns (bytes32 _p0)\n    {\n",
        "_MZ",
    ),
    (
        "signed",
        "        IZetherTaxToken.ZetherTaxPay calldata,\n        bytes32,\n        uint8,\n        bytes calldata,\n"
        "        IUARegistry.UASig calldata\n    ) external returns (bytes32 _p0) {\n",
        "_MZ",
    ),
    (
        "pool",
        "        ZetherPoolTypes.ZetherPoolTaxSigma calldata,\n        bytes calldata,\n        bytes memory,\n        bytes memory,\n"
        "        bytes memory,\n        ZetherPoolTypes.ZetherPoolDelivery calldata,\n"
        "        ZetherPoolTypes.ZetherPoolAuditorLink calldata,\n        bytes calldata\n    ) external {\n",
        "_MO",
    ),
]

TASKS["S4"] = [
    # S4-1
    ("the-token-as-beneficiary", [(LAY, _OWN, "")], _EVERY, "entry "),
    ("the-token-as-beneficiary-without-a-fee", [(LAY, _OWN, "")], _FREE, "next call did not revert"),
    ("the-token-as-the-hidden-deposit-s-beneficiary", [(LAY, _OWN, "")], _HID, "!= TransferToSelf()"),
    ("the-unwrap-without-the-rule", [(WCO, "        _requireBeneficiary(b.beneficiaryUA);\n", "")], _EVERY, "entry 5"),
    (
        "the-taxed-payment-without-the-rule",
        [(LAY, "        _requireBeneficiary(t.beneficiaryUA);\n" + _PAID, _PAID)],
        _EVERY,
        "entry 4",
    ),
    ("the-hidden-deposit-without-the-rule", [(PLAY, "        _zpRequireBeneficiary(beneficiary);\n", "")], _HID, "!= TransferToSelf()"),
    # S4-2
    ("the-parties-before-the-named-auditor", _BACK, _ORDER, "AuditorKeyAsParty() != AuditorNotListed("),
    ("the-parties-before-the-copies", _BACK, _FULL, "AuditorKeyAsParty() != AuditorRequired()"),
    ("the-auditor-may-be-a-party", [(TXL, _STEP, "")], _ORDER, "!= AuditorKeyAsParty()"),
    # S4-3
    *[_open(k, *s) for k in ("Normal", "Wrapped") for s in _SIGS],
]

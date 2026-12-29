# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""THROW-AWAY size probe of the second auditor (plan 2026-12-27-second-auditor.md, Task 0; SAU-0037). Never merged, no release.
Declares every entry and view of SAU-0030, 0035, 0038, 0039 and 0050 on the eight confidential kinds: the writes and the
statement views in the module of their built twin, with the hooks a body cannot leave to a library and everything else a call
into a placeholder library; the plain views forwarded by the face straight to that library (no module cost).
usage (from smartcontracts/evm, a clean tree, once): python3 script/modules/add_second_auditor_probe.py [flags]; then gen_faces.py
  new-module  every probe entry goes to one new body module `C` instead of its twin's module
  in-lib      the writes and statement views too are forwarded by the face straight to the library (no module cost)
  views-in-lib  only the statement views and the disclosure check so; the writes stay in the modules"""

import json
import re
import sys

ARG = sys.argv[1:]
PQZ = ("NormalPqzToken", "WrappedPqzToken", "NormalPqzRegulatedToken", "WrappedPqzRegulatedToken")
ZTH = ("NormalZetherToken", "WrappedZetherToken", "NormalZetherRegulatedToken", "WrappedZetherRegulatedToken")
PL, ZL = "PqzSecondAuditorProbeLib", "ZetherSecondAuditorProbeLib"
PF, ZF = "src/pqz/PqzSecondAuditorProbe.sol", "src/zether/ZetherSecondAuditorProbe.sol"
UA_E, UA_A = "MetaTxLib.UAEnvelope calldata e", "IUARegistry.UASig calldata auth"


def own(name, fields):
    """The one struct an entry takes beside its twin's (SAU-0030)."""
    return f"struct {name} {{\n{fields}}}\n"


W3 = "    bytes32 secondAuditorUA;\n    uint64 secondAuditorKeyVersion;\n"
O1 = "    bytes vSecondAuditor;\n    IPqzToken.PqzOpening openingSecondAuditor;\n"
RECORD = """struct SecondAuditorRecord {
    bytes32 secondAuditorUA;
    uint64 index;
    bool stateCopy;
    bool pool;
    uint8 legs;
    uint8 form;
    uint64 landedBlock;
    bytes32 payId;
    uint64 secondAuditorKeyVersion;
    address blob;
}
"""
HEAD = "// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0\npragma solidity ^0.8.24;\n\n"
pviews = [  # name, params, returns, taxed kinds only
    ("secondAuditorOf", "bytes32 ref", "SecondAuditorRecord memory _p0", 0),
    ("secondAuditorEntryCount", "bytes32 secondAuditorUA", "uint64 _p0", 0),
    ("secondAuditorEntryAt", "bytes32 secondAuditorUA, uint64 index", "bytes32 _p0", 0),
    ("secondAuditorEntries", "bytes32 secondAuditorUA, uint64 offset, uint64 limit", "bytes32[] memory _p0", 0),
    ("secondAuditorPsid", "", "bytes32 _p0", 0),
    ("poolSecondAuditorPsid", "", "bytes32 _p0", 0),
    ("poolTaxSecondAuditorPsid", "", "bytes32 _p0", 1),
    ("secondAuditorEntry", "bytes32 ref", "bytes memory _p0", 0),
    ("secondAuditorCiphertextHash", "bytes32 ref", "bytes32 _p0", 0),
    ("secondAuditorEntryBlob", "bytes32 ref", "bytes memory _p0", 0),
    ("secondAuditorLeg", "bytes32 ref, uint256 leg", "bytes memory _p0", 0),
    ("secondAuditorTaxedEntry", "bytes32 ref", "address _p0, address _p1, bytes memory _p2", 1),
    ("poolSecondAuditorSpends", "uint64 from, uint64 count", "PqzPoolSpendRecord[] memory _p0, uint64 _p1", 0),
    ("poolStepASecondAuditor", "bytes32 nullifierKey", "PqzPoolStepARecord memory _p0, bytes32 _p1", 0),
    (
        "secondAuditorDisclosureStatement",
        "bytes32 ref, uint256 leg, uint256 amount, uint8 kind, uint64 keyVersion",
        "bytes memory _p0",
        0,
    ),
    (
        "verifySecondAuditorTransferAmount",
        "bytes32 ref, uint256 leg, uint256 amount, uint8 kind, uint64 keyVersion, bytes calldata proof",
        "bool _p0",
        0,
    ),
]
zviews = [
    ("secondAuditorOf", "bytes32 ref", "SecondAuditorRecord memory _p0", 0),
    ("secondAuditorEntryCount", "bytes32 secondAuditorUA", "uint64 _p0", 0),
    ("secondAuditorEntryAt", "bytes32 secondAuditorUA, uint64 index", "bytes32 _p0", 0),
    ("secondAuditorEntries", "bytes32 secondAuditorUA, uint64 offset, uint64 limit", "bytes32[] memory _p0", 0),
    ("secondAuditorEntry", "bytes32 ref", "bytes memory _p0", 0),
    ("secondAuditorMemo", "bytes32 ref", "bytes memory _p0", 0),
    ("secondAuditorTaxedEntry", "bytes32 ref", "IZetherTaxToken.TaxedEntry memory _p0", 1),
    ("secondAuditorPayEnvelope", "bytes32 ref, uint8 role", "bytes memory _p0, uint64 _p1", 1),
    ("poolCreditSecondAuditor", "bytes32 nf", "bytes memory _p0, uint32 _p1, bytes memory _p2", 0),
    ("poolCreditSecondAuditorSpends", "uint32 from, uint32 n", "bytes[] memory _p0, uint64 _p1", 0),
    ("poolTaxedSecondAuditor", "bytes32 nf", "ZetherPoolTypes.ZetherPoolTaxedSpend memory _p0", 1),
    (
        "poolTaxedSecondAuditorSpends",
        "uint32 from, uint32 n",
        "ZetherPoolTypes.ZetherPoolTaxedSpend[] memory _p0, uint64 _p1",
        1,
    ),
]


def placeholder(lib, imports, views, steps):
    """The library: one function a view, one a step of a body. Placeholders: they answer nothing."""
    out = [HEAD, imports, f"\n/// @notice THROW-AWAY placeholders of the size probe. UNAUDITED.\nlibrary {lib} {{\n"]
    for n, p, r, _ in views:
        out.append(f"    function {n}({p}) external view returns ({r}) {{}}\n")
    for n in steps:
        out.append(f"    function {n}() external {{}}\n")
    return "".join(out) + "}\n"


PTYPES = "src/pqz/PqzSecondAuditorTypes.sol"
open(PTYPES, "w").write(
    HEAD
    + 'import {IPqzToken} from "./IPqzToken.sol";\n\n'
    + RECORD
    + """
/// The two auditors' fields of a transfer with C: one struct, for the legacy code generator's sixteen stack slots.
struct PqzSecondAuditorArgs {
    bytes32 auditorUA;
    uint64 auditorKeyVersion;
    uint8 auditorCheck;
"""
    + W3
    + """    bytes32 payId;
    uint8 recordMode;
    bytes[] vSecondAuditor;
    bytes uFrom;
    IPqzToken.PqzOpening openingTo;
    IPqzToken.PqzOpening openingAuditor;
    IPqzToken.PqzOpening openingSecondAuditor;
}

struct PqzTaxSecondAuditorArgs {
    bytes32 auditorUA;
    uint64 auditorKeyVersion;
    uint8 auditorCheck;
"""
    + W3
    + O1
    + "    bytes uTax;\n}\n\n"
    + own("PqzPoolWithdrawHiddenSecondAuditor", W3 + "    bytes32 payId;\n" + O1)
    + own("PqzPoolWithdrawStepASecondAuditor", W3 + "    bytes32 payId;\n")
    + own("PqzPoolWithdrawStepBSecondAuditor", W3 + O1)
    + own("PqzPoolPayWithTaxSecondAuditor", W3 + O1 + "    bytes uTax;\n")
)
PSTEPS = [
    "pay data words transferStatement payTaxCheck payTax taxData taxWords taxStatement hiddenCheck hiddenStatement hiddenSpend",
    "stepACheck stepAStatement stepASpend stepBCheck stepBStatement stepBSpend poolTaxCheck poolTaxStatement poolTaxSpend",
    "verifyVerdict",
]
open(PF, "w").write(
    placeholder(
        PL,
        'import {SecondAuditorRecord} from "./PqzSecondAuditorTypes.sol";\n'
        'import {PqzPoolSpendRecord, PqzPoolStepARecord} from "./pool/PqzPoolTypes.sol";\n',
        pviews,
        " ".join(PSTEPS).split(),
    )
)
G = "    IZetherToken.G1 "
Z2 = "    bytes32 secondAuditorUA;\n"
ZA = "    bytes32 auditorUA;\n    uint8 auditorCheck;\n" + Z2
ZTYPES = "src/zether/ZetherSecondAuditorTypes.sol"
open(ZTYPES, "w").write(
    HEAD
    + 'import {IZetherToken} from "./IZetherToken.sol";\n\n'
    + RECORD
    + own(
        "ZetherSecondAuditorArgs", "    IZetherToken.G1[] cAud2;\n" + ZA + "    bytes32 payId;\n    uint8 recordMode;\n"
    )
    + own("ZetherTaxSecondAuditorArgs", G + "cAud2;\n" + ZA)
    + own("ZetherPoolWithdrawHiddenSecondAuditor", Z2 + "    bytes32 payId;\n" + G + "cWa2;\n" + G + "a6;\n")
    + own(
        "ZetherPoolPayWithTaxSecondAuditor",
        Z2 + G + "cA2;\n" + G + "a7;\n    bytes envelopePayee;\n    bytes envelopeTax;\n    bytes splitMemo;\n",
    )
)
ZSTEPS = (
    "pay uaCall transferStatement payTaxOpen payTax uaTaxCall taxStatement hiddenOpen hiddenChecks hiddenFinish"
    " hiddenStatement poolTaxOpen poolTaxTerms poolTaxChecks poolTaxVerify poolTaxEffects poolTaxStatement"
)
open(ZF, "w").write(
    placeholder(
        ZL,
        'import {SecondAuditorRecord} from "./ZetherSecondAuditorTypes.sol";\n'
        'import {IZetherTaxToken} from "./IZetherTaxToken.sol";\nimport {ZetherPoolTypes} from "./pool/ZetherPoolTypes.sol";\n',
        zviews,
        ZSTEPS.split(),
    )
)


def patch(path, *subs):
    s = open(path).read()
    for old, new in subs:
        assert s.count(old) == 1, (path, old[:60], s.count(old))
        s = s.replace(old, new)
    open(path, "w").write(s)


def last(path, text):
    """`text` before the last closing brace of `path`."""
    s = open(path).read().rstrip()
    assert s.endswith("}")
    open(path, "w").write(s[:-1] + text + "}\n")


P_TAIL = "bytes calldata, IUARegistry.UASig calldata, bytes calldata, IPqzToken.PqzSignedVerdict calldata"  # proof .. verdict
STMT = """        assembly ("memory-safe") {
            st := add(st, 0x40)
        }
"""
last(
    "src/pqz/pool/PqzPoolLayer.sol",
    f"""
    // ------------------------------------------------------------------ THROW-AWAY: the second auditor's size probe

    bytes4 internal constant SAU_TRANSFER = bytes4(keccak256("probe transfer"));
    bytes4 internal constant SAU_TRANSFER_TWIN = bytes4(keccak256("probe transfer twin"));

    function _sau(bytes4 sel) internal returns (bytes memory) {{
        return _libAnswer(address({PL}), sel);
    }}

    function _mtxConfidentialTransferSecondAuditorBody(
        IPqzToken.PqzMultiArgs calldata t, PqzSecondAuditorArgs calldata, {P_TAIL}
    ) internal returns (bytes32 r) {{
        _regSender(t.fromUA);
        if (t.shieldIn != 0) _regPayer();
        _regName(t.beneficiaryUA);
        _regName(PqzCore.verifierPayee());
        _pullShieldIn(t.shieldIn);
        PqzCore.Paid memory f;
        (r, f) = abi.decode(_sau({PL}.pay.selector), (bytes32, PqzCore.Paid));
        _payFees(f, f.fee - f.verifierFee - f.legs * f.decoyFee);
        if (f.decoyFee != 0) {{
            for (uint256 j; j < f.legs; ++j) {{
                _fromPool(t.legs[j].ua, f.decoyFee);
            }}
        }}
    }}

    function _mtxConfidentialTransferSecondAuditorBody(
        MetaTxLib.UAEnvelope calldata e, IPqzToken.PqzMultiArgs calldata, PqzSecondAuditorArgs calldata, bytes calldata,
        IUARegistry.UASig calldata, bytes calldata, IUARegistry.UASig calldata auth, IPqzToken.PqzSignedVerdict calldata
    ) internal returns (bytes32) {{
        return _payUA(_sau({PL}.data.selector), _sau({PL}.words.selector), e, keccak256("probe 1"), auth);
    }}

    function _transferSecondAuditorStatementBody(
        IPqzToken.PqzMultiArgs calldata, PqzSecondAuditorArgs calldata, bytes32
    ) internal view returns (bytes memory) {{
        _lib(address({PL}), {PL}.transferStatement.selector);
    }}

    function _verifySecondAuditorTransferAmountBody(
        bytes32, uint256, uint256, uint8, uint64, bytes calldata, IPqzToken.PqzSignedVerdict calldata
    ) internal view returns (bool) {{
        _lib(address({PL}), {PL}.verifyVerdict.selector);
    }}

    function _mtxPoolWithdrawHiddenSecondAuditorBody(
        PqzPoolWithdrawHidden calldata w, PqzPoolOutput calldata, PqzPoolWithdrawHiddenSecondAuditor calldata, bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) internal {{
        _poolCommon(w.chainUid, w.token, w.validUntilBlock);
        _poolPaused();
        _sau({PL}.hiddenCheck.selector);
        _regReceiver(w.recipient);
        _regFeeTo(w.feeRecipient, w.fee);
        bytes memory st = _sau({PL}.hiddenStatement.selector);
{STMT}        _poolVerify(21, st, proof, pqzVerdict);
        _sau({PL}.hiddenSpend.selector);
        _fromPool(w.feeRecipient, w.fee);
    }}

    function _poolWithdrawHiddenSecondAuditorStatementBody(
        PqzPoolWithdrawHidden calldata, PqzPoolOutput calldata, PqzPoolWithdrawHiddenSecondAuditor calldata
    ) internal view returns (bytes memory) {{
        _poolOn();
        _lib(address({PL}), {PL}.hiddenStatement.selector);
    }}

    function _mtxPoolWithdrawStepASecondAuditorBody(
        PqzPoolWithdrawStepA calldata w, PqzPoolWithdrawStepASecondAuditor calldata, bytes calldata proof, IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) internal {{
        _poolCommon(w.chainUid, w.token, w.validUntilBlock);
        _poolPaused();
        _sau({PL}.stepACheck.selector);
        _regReceiver(w.recipient);
        bool link = PqzPoolStore.layout().config.auditorLink;
        if (!link) _regFeeTo(w.feeRecipient, w.fee);
        bytes memory st = _sau({PL}.stepAStatement.selector);
{STMT}        _poolVerify(9, st, proof, pqzVerdict);
        _sau({PL}.stepASpend.selector);
        if (!link) _fromPool(w.feeRecipient, w.fee);
    }}

    function _poolStepASecondAuditorStatementBody(PqzPoolWithdrawStepA calldata, PqzPoolWithdrawStepASecondAuditor calldata)
        internal
        view
        returns (bytes memory)
    {{
        _poolOn();
        _lib(address({PL}), {PL}.stepAStatement.selector);
    }}

    function _mtxPoolWithdrawStepBSecondAuditorBody(
        PqzPoolWithdrawStepB calldata b, PqzPoolOutput calldata, PqzPoolWithdrawStepBSecondAuditor calldata, bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) internal {{
        _poolCommon(b.chainUid, b.token, b.validUntilBlock);
        (uint64 feeB, bytes32 to) = abi.decode(_sau({PL}.stepBCheck.selector), (uint64, bytes32));
        bool r = _deferred(to, true, b.feeRecipient, feeB);
        bytes memory st = _sau({PL}.stepBStatement.selector);
{STMT}        _poolVerify(20, st, proof, pqzVerdict);
        _sau({PL}.stepBSpend.selector);
        _payFee(b.nullifier, b.feeRecipient, feeB, to, r);
    }}

    function _poolStepBSecondAuditorStatementBody(
        PqzPoolWithdrawStepB calldata, PqzPoolOutput calldata, PqzPoolWithdrawStepBSecondAuditor calldata
    ) internal view returns (bytes memory) {{
        _poolOn();
        _lib(address({PL}), {PL}.stepBStatement.selector);
    }}
""",
)
patch(
    "src/pqz/pool/PqzPoolLayer.sol",
    (
        'import {IMetaTx} from "../../metatx/IMetaTx.sol";\n',
        'import {IMetaTx} from "../../metatx/IMetaTx.sol";\nimport "../PqzSecondAuditorTypes.sol";\n'
        f'import {{{PL}}} from "../PqzSecondAuditorProbe.sol";\n',
    ),
)
last(
    "src/pqz/PqzTaxLayer.sol",
    f"""
    // ------------------------------------------------------------------ THROW-AWAY: the second auditor's size probe

    bytes4 private constant SAU_TAX = bytes4(keccak256("probe tax"));
    bytes4 private constant SAU_TAX_TWIN = bytes4(keccak256("probe tax twin"));
    bytes4 private constant SAU_POOL_TAX = bytes4(keccak256("probe pool tax"));

    function _mtxConfidentialPayWithTaxSecondAuditorBody(
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata t, PqzTaxSecondAuditorArgs calldata, {P_TAIL}
    ) internal returns (bytes32 r) {{
        _sau({PL}.payTaxCheck.selector);
        _regSender(t.fromUA);
        if (t.shieldIn != 0) _regPayer();
        _regName(t.beneficiaryUA);
        _regName(PqzCore.verifierPayee());
        _regName(t.taxAccount);
        _regName(t.feePayee);
        _pullShieldIn(t.shieldIn);
        PqzCore.Paid memory f;
        (r, f) = abi.decode(_sau({PL}.payTax.selector), (bytes32, PqzCore.Paid));
        _payFees(f, f.fee - f.verifierFee);
    }}

    function _mtxConfidentialPayWithTaxSecondAuditorBody(
        MetaTxLib.UAEnvelope calldata e, IPqzTaxedPayment.PqzPayWithTaxArgs calldata, PqzTaxSecondAuditorArgs calldata,
        bytes calldata, IUARegistry.UASig calldata, bytes calldata, IUARegistry.UASig calldata auth,
        IPqzToken.PqzSignedVerdict calldata
    ) internal returns (bytes32) {{
        return _payUA(_sau({PL}.taxData.selector), _sau({PL}.taxWords.selector), e, keccak256("probe 2"), auth);
    }}

    function _taxSecondAuditorStatementBody(
        IPqzTaxedPayment.PqzPayWithTaxArgs calldata, PqzTaxSecondAuditorArgs calldata, bytes32
    ) internal view returns (bytes memory) {{
        _lib(address({PL}), {PL}.taxStatement.selector);
    }}

    function _mtxPoolPayWithTaxSecondAuditorBody(
        PqzPoolPayWithTax calldata b, PqzPoolTaxOutput calldata, PqzPoolPayWithTaxSecondAuditor calldata, bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) internal {{
        _poolCommon(b.chainUid, b.token, b.validUntilBlock);
        (bytes32 payee, uint64 feeB) = abi.decode(_sau({PL}.poolTaxCheck.selector), (bytes32, uint64));
        _regName(b.taxAccount);
        _regName(b.feePayee);
        bool r = _deferred(payee, true, b.feeRecipient, feeB);
        bytes memory st = _sau({PL}.poolTaxStatement.selector);
{STMT}        _poolVerify(22, st, proof, pqzVerdict);
        _sau({PL}.poolTaxSpend.selector);
        _payFee(b.nullifier, b.feeRecipient, feeB, payee, r);
    }}

    function _poolPayWithTaxSecondAuditorStatementBody(
        PqzPoolPayWithTax calldata, PqzPoolTaxOutput calldata, PqzPoolPayWithTaxSecondAuditor calldata
    ) internal view returns (bytes memory) {{
        _poolOn();
        _lib(address({PL}), {PL}.poolTaxStatement.selector);
    }}
""",
)
patch(
    "src/pqz/PqzTaxLayer.sol",
    (
        'import {IPqzPoolTax} from "./pool/IPqzPoolTax.sol";\n',
        'import {IPqzPoolTax} from "./pool/IPqzPoolTax.sol";\nimport "./PqzSecondAuditorTypes.sol";\n'
        f'import {{{PL}}} from "./PqzSecondAuditorProbe.sol";\n',
    ),
    (
        "sel == IPqzTaxedPayment.mtxConfidentialPayWithTax.selector;",
        "sel == IPqzTaxedPayment.mtxConfidentialPayWithTax.selector || sel == SAU_TAX;",
    ),
    ("sel != PAY_WITH_TAX_TWIN &&", "sel != PAY_WITH_TAX_TWIN && sel != SAU_TAX_TWIN && sel != SAU_POOL_TAX &&"),
    (
        "(new bytes4[](n + 1), new uint8[](n + 1), new uint8[](n + 1))",
        "(new bytes4[](n + 2), new uint8[](n + 2), new uint8[](n + 2))",
    ),
    (
        "(s1[n], c1[n]) = (IPqzTaxedPayment.mtxConfidentialPayWithTax.selector, FEE_CLASS_ABSOLUTE);\n",
        "(s1[n], c1[n]) = (IPqzTaxedPayment.mtxConfidentialPayWithTax.selector, FEE_CLASS_ABSOLUTE);\n"
        "        (s1[n + 1], c1[n + 1]) = (SAU_TAX, FEE_CLASS_ABSOLUTE);\n",
    ),
)
patch(
    "src/pqz/PqzLayer.sol",
    (
        "sel == IPqzToken.mtxRollOverSigned.selector || sel == IPqzPool.mtxPoolDepositHidden.selector;",
        "sel == IPqzToken.mtxRollOverSigned.selector || sel == IPqzPool.mtxPoolDepositHidden.selector\n"
        '            || sel == bytes4(keccak256("probe transfer"));',
    ),
    (
        "            || sel == POOL_STEP1_TWIN;",
        '            || sel == POOL_STEP1_TWIN || sel == bytes4(keccak256("probe hidden"))\n'
        '            || sel == bytes4(keccak256("probe step A")) || sel == bytes4(keccak256("probe step B"))\n'
        '            || sel == bytes4(keccak256("probe transfer twin"));',
    ),
)
patch(
    "src/pqz/NormalPqzTokenCore.sol",
    ("s = new bytes4[](12);", "s = new bytes4[](13);"),
    ("c = new uint8[](12);", "c = new uint8[](13);"),
    ("a = new uint8[](12);", "a = new uint8[](13);"),
    (
        "FEE_CLASS_ABSOLUTE); // PQP-0020\n",
        'FEE_CLASS_ABSOLUTE); // PQP-0020\n        (s[12], c[12]) = (bytes4(keccak256("probe transfer")), FEE_CLASS_ABSOLUTE);\n',
    ),
)
Z_T = "IZetherToken.ZetherMulti calldata t, ZetherSecondAuditorArgs calldata c"
Z_X = "IZetherTaxToken.ZetherTaxPay calldata t, ZetherTaxSecondAuditorArgs calldata c"


def anon(ps):
    """The parameters without their names (`t`, `w`, `p`, `e`, `auth` kept: the body reads them)."""
    return ", ".join(
        p if p.rsplit(" ", 1)[1] in ("t", "w", "p", "e", "auth") else p.rsplit(" ", 1)[0] for p in ps.split(", ")
    )


Z_H = "ZetherPoolTypes.ZetherPoolWithdrawHidden calldata w, ZetherPoolTypes.ZetherPoolCredit calldata credit, ZetherPoolWithdrawHiddenSecondAuditor calldata c"
Z_H2 = "ZetherPoolTypes.ZetherPoolCreditSigma calldata sigma, ZetherPoolTypes.ZetherPoolDelivery calldata delivery, ZetherPoolTypes.ZetherPoolAuditorLink calldata link, bytes calldata proof"
Z_P = "ZetherPoolTypes.ZetherPoolPayWithTax calldata p, ZetherPoolTypes.ZetherPoolTaxCredit calldata credit, ZetherPoolPayWithTaxSecondAuditor calldata c"
Z_P2 = "ZetherPoolTypes.ZetherPoolTaxSigma calldata sigma, bytes calldata rangeProofs, ZetherPoolTypes.ZetherPoolDelivery calldata delivery, ZetherPoolTypes.ZetherPoolAuditorLink calldata link, bytes calldata proof"
last(
    "src/zether/ZetherLayer.sol",
    f"""
    // ------------------------------------------------------------------ THROW-AWAY: the second auditor's size probe

    function _mtxConfidentialTransferSecondAuditorBody({anon(Z_T)}, bytes calldata) internal returns (bytes32 ref) {{
        _regZetherSender(t.yFrom);
        _regName(t.beneficiaryUA);
        _requireBeneficiary(t.beneficiaryUA);
        ZetherLib.Paid memory f;
        (ref, f) = abi.decode(
            _lib(address({ZL}), {ZL}.pay.selector, abi.encode(_env())), (bytes32, ZetherLib.Paid)
        );
        _fromPool(ZetherTypes.UA.wrap(t.beneficiaryUA), f.txFee);
        if (f.decoyFee != 0) {{
            for (uint256 j; j < f.legs.length; ++j) {{
                _fromPool(f.legs[j], f.decoyFee);
            }}
        }}
    }}

    function _mtxConfidentialTransferSecondAuditorBody(
        {UA_E}, {anon(Z_T).replace(" t,", ",", 1)}, bytes calldata, {UA_A}
    ) internal returns (bytes32) {{
        return _sauUA({ZL}.uaCall.selector, e, auth);
    }}

    function _sauUA(bytes4 sel, {UA_E}, {UA_A}) private returns (bytes32) {{
        (bytes32 th, bytes memory words, bytes memory data) = _built(address({ZL}), sel, false);
        return _ref(_namedCallUA(th, e, words, data, auth));
    }}

    function _sauStatement(bytes4 sel) private view returns (bytes memory) {{
        return abi.decode(_libView(address({ZL}), sel, abi.encode(_env())), (bytes));
    }}

    function _transferSecondAuditorStatementBody({anon(Z_T).replace(" t,", ",", 1)}, bytes32)
        internal view returns (bytes memory)
    {{
        return _sauStatement({ZL}.transferStatement.selector);
    }}

    function _mtxConfidentialPayWithTaxSecondAuditorBody({anon(Z_X)}, bytes calldata)
        internal
        returns (bytes32 entryRef)
    {{
        (bytes32 taxAccount, bytes32 feePayee) =
            abi.decode(_lib(address({ZL}), {ZL}.payTaxOpen.selector, ""), (bytes32, bytes32));
        _regZetherSender(t.yFrom);
        _regName(t.beneficiaryUA);
        _requireBeneficiary(t.beneficiaryUA);
        _regName(taxAccount);
        _regName(feePayee);
        uint256 fee;
        (entryRef, fee) =
            abi.decode(_lib(address({ZL}), {ZL}.payTax.selector, abi.encode(_env())), (bytes32, uint256));
        _fromPool(ZetherTypes.UA.wrap(t.beneficiaryUA), fee);
    }}

    function _mtxConfidentialPayWithTaxSecondAuditorBody(
        {UA_E}, {anon(Z_X).replace(" t,", ",", 1)}, bytes calldata, {UA_A}
    ) internal returns (bytes32) {{
        return _sauUA({ZL}.uaTaxCall.selector, e, auth);
    }}

    function _taxSecondAuditorStatementBody({anon(Z_X).replace(" t,", ",", 1)}, bytes32)
        internal view returns (bytes memory)
    {{
        return _sauStatement({ZL}.taxStatement.selector);
    }}

    function _mtxPoolWithdrawHiddenSecondAuditorBody({anon(Z_H + ", " + Z_H2)}) internal {{
        address lib = address({ZL});
        _lib(lib, {ZL}.hiddenOpen.selector, "");
        _regPoolPause();
        _relayerPayee(w.relayer, w.fee);
        _lib(lib, {ZL}.hiddenChecks.selector, "");
        _regFeeTo(w.relayer, w.fee);
        _lib(lib, {ZL}.hiddenFinish.selector, abi.encode(_separator(ChainEnvCode.chainUid())));
        _fromPool(ZetherTypes.UA.wrap(w.relayer), w.fee);
    }}

    function _poolWithdrawHiddenSecondAuditorStatementBody({anon(Z_H).replace(" w,", ",", 1)})
        internal view returns (bytes memory)
    {{
        return _sauStatement({ZL}.hiddenStatement.selector);
    }}

    function _mtxPoolPayWithTaxSecondAuditorBody({anon(Z_P + ", " + Z_P2)}) internal {{
        address lib = address({ZL});
        _lib(lib, {ZL}.poolTaxOpen.selector, "");
        _regPoolPause();
        _lib(lib, {ZL}.poolTaxTerms.selector, "");
        _relayerPayee(p.relayer, p.fee);
        bytes memory digest = _lib(lib, {ZL}.poolTaxChecks.selector, abi.encode(_separator(ChainEnvCode.chainUid())));
        _regFeeTo(p.relayer, p.fee);
        _regName(p.taxAccount);
        _regName(p.feePayee);
        _lib(lib, {ZL}.poolTaxVerify.selector, digest);
        _lib(lib, {ZL}.poolTaxEffects.selector, "");
        _fromPool(ZetherTypes.UA.wrap(p.relayer), p.fee);
    }}

    function _poolPayWithTaxSecondAuditorStatementBody({anon(Z_P).replace(" p,", ",", 1)})
        internal view returns (bytes memory)
    {{
        return _sauStatement({ZL}.poolTaxStatement.selector);
    }}
""",
)
patch(
    "src/zether/ZetherLayer.sol",
    (
        'import {IZetherPool} from "./pool/IZetherPool.sol";\n',
        'import {IZetherPool} from "./pool/IZetherPool.sol";\nimport "./ZetherSecondAuditorTypes.sol";\n'
        f'import {{{ZL}}} from "./ZetherSecondAuditorProbe.sol";\n',
    ),
    (
        "|| sel == IZetherToken.mtxSetRollOverMode.selector;",
        '|| sel == IZetherToken.mtxSetRollOverMode.selector\n            || sel == bytes4(keccak256("probe transfer"));',
    ),
)
for core in ("NormalZetherRegulatedTokenCore", "WrappedZetherRegulatedTokenCore"):
    X = "IZetherTaxToken.mtxConfidentialPayWithTax.selector"
    patch(
        f"src/regulated/{core}.sol",
        (f"if (sel == {X}) {{", f'if (sel == {X} || sel == bytes4(keccak256("probe tax"))) {{'),
        (f"return sel == {X} ||", f'return sel == {X} || sel == bytes4(keccak256("probe tax")) ||'),
        (f"return sel != {X} &&", f'return sel != {X} && sel != bytes4(keccak256("probe tax")) &&'),
    )

V_ = "IPqzToken.PqzSignedVerdict calldata pqzVerdict"
PV = ("bytes calldata proof", "IUARegistry.UASig calldata pqzAuth", "bytes calldata accHint")
B = "bytes memory _p0"
T_, M_ = "mtxConfidentialTransferSecondAuditor", "IPqzToken.PqzMultiArgs calldata t"
C_, X_ = "PqzSecondAuditorArgs calldata c", "IPqzTaxedPayment.PqzPayWithTaxArgs calldata t"
D_ = "PqzTaxSecondAuditorArgs calldata c"
OUT, TOUT = "PqzPoolOutput calldata out", "PqzPoolTaxOutput calldata out"
PR = "bytes calldata proof"
H, SA, SB = (f"PqzPoolWithdraw{x} calldata {n}" for x, n in (("Hidden", "w"), ("StepA", "w"), ("StepB", "b")))
CH, CA, CB = (f"PqzPoolWithdraw{x}SecondAuditor calldata c" for x in ("Hidden", "StepA", "StepB"))
PT, CT = "PqzPoolPayWithTax calldata b", "PqzPoolPayWithTaxSecondAuditor calldata c"
# name, params, returns, view, group, taxed kinds only
PROWS = [
    (T_, [M_, C_, *PV, V_], "bytes32 _p0", 0, "Q", 0),
    (T_, [UA_E, M_, C_, *PV, UA_A, V_], "bytes32 _p0", 0, "Q", 0),
    ("transferSecondAuditorStatement", [M_, C_, "bytes32 binding"], B, 1, "Q", 0),
    (
        "verifySecondAuditorTransferAmount",
        ["bytes32 ref", "uint256 leg", "uint256 amount", "uint8 kind", "uint64 keyVersion", PR, V_],
        "bool _p0",
        1,
        "Q",
        0,
    ),
    ("mtxPoolWithdrawHiddenSecondAuditor", [H, OUT, CH, PR, V_], "", 0, "O", 0),
    ("poolWithdrawHiddenSecondAuditorStatement", [H, OUT, CH], B, 1, "O", 0),
    ("mtxPoolWithdrawStepASecondAuditor", [SA, CA, PR, V_], "", 0, "O", 0),
    ("poolStepASecondAuditorStatement", [SA, CA], B, 1, "O", 0),
    ("mtxPoolWithdrawStepBSecondAuditor", [SB, OUT, CB, PR, V_], "", 0, "O", 0),
    ("poolStepBSecondAuditorStatement", [SB, OUT, CB], B, 1, "O", 0),
    ("mtxConfidentialPayWithTaxSecondAuditor", [X_, D_, *PV, V_], "bytes32 _p0", 0, "R", 1),
    ("mtxConfidentialPayWithTaxSecondAuditor", [UA_E, X_, D_, *PV, UA_A, V_], "bytes32 _p0", 0, "R", 1),
    ("taxSecondAuditorStatement", [X_, D_, "bytes32 binding"], B, 1, "R", 1),
    ("mtxPoolPayWithTaxSecondAuditor", [PT, TOUT, CT, PR, V_], "", 0, "O", 1),
    ("poolPayWithTaxSecondAuditorStatement", [PT, TOUT, CT], B, 1, "O", 1),
]
L = lambda s: s.split(", ")  # noqa: E731
TX_ = "mtxConfidentialPayWithTaxSecondAuditor"
ZROWS = [
    (T_, [*L(Z_T), PR], "bytes32 _p0", 0, "Z", 0),
    (T_, [UA_E, *L(Z_T), PR, UA_A], "bytes32 _p0", 0, "Z", 0),
    ("transferSecondAuditorStatement", [*L(Z_T), "bytes32 envelopeBinding"], B, 1, "Z", 0),
    ("mtxPoolWithdrawHiddenSecondAuditor", [*L(Z_H), *L(Z_H2)], "", 0, "O", 0),
    ("poolWithdrawHiddenSecondAuditorStatement", L(Z_H), B, 1, "O", 0),
    (TX_, [*L(Z_X), PR], "bytes32 _p0", 0, "Z", 1),
    (TX_, [UA_E, *L(Z_X), PR, UA_A], "bytes32 _p0", 0, "Z", 1),
    ("taxSecondAuditorStatement", [*L(Z_X), "bytes32 envelopeBinding"], B, 1, "Z", 1),
    ("mtxPoolPayWithTaxSecondAuditor", [*L(Z_P), *L(Z_P2)], "", 0, "O", 1),
    ("poolPayWithTaxSecondAuditorStatement", L(Z_P), B, 1, "O", 1),
]


def row(name, params, returns, view, group, lib, decl):
    e = {
        "sel": "",
        "sig": name,
        "name": name,
        "decl": decl,
        "kept": False,
        "mut": "view" if view else "nonpayable",
        "guard": "" if view else "nonReentrant",
        "params": params,
        "names": [p.rsplit(" ", 1)[1] for p in params],
        "returns": returns,
        "ifaces": [],
        "vis": "external",
        "domain": "probe",
        "group": group,
    }
    return dict(e, lib=lib) if lib else e


PATH = "script/modules/entries.json"
E = json.load(open(PATH))
for kinds, rows, views, lib, decl in (
    (PQZ, PROWS, pviews, PL, "PqzPoolLayer"),
    (ZTH, ZROWS, zviews, ZL, "ZetherLayer"),
):
    for k in kinds:
        reg = "Regulated" in k
        for n, p, r, v, g, tax in rows:
            if reg or not tax:
                g = "C" if "new-module" in ARG else g
                E["kinds"][k].append(
                    row(n, p, r, v, g, lib if "in-lib" in ARG or (v and "views-in-lib" in ARG) else None, decl)
                )
        for n, p, r, tax in views:
            if reg or not tax:
                E["kinds"][k].append(row(n, L(p) if p else [], r, 1, "Q" if lib == PL else "Z", lib, lib))
E["imports"][PL], E["imports"][ZL] = PF, ZF
for path in (PTYPES, ZTYPES):
    for t in re.findall(r"^struct (\w+)", open(path).read(), re.M):
        if t != "SecondAuditorRecord":
            E["imports"][t] = path
open(PATH, "w").write(json.dumps(E, indent=1) + "\n")
subs = [('e["lib"] == "PqzAuditorLib")', f'e["lib"] in ("PqzAuditorLib", "{PL}", "{ZL}"))')]
if "new-module" in ARG:
    subs += [
        ('"R": 12, "O": 13}', '"R": 12, "O": 13, "C": 14}'),
        ('    "O": "the anonymity pool",\n', '    "O": "the anonymity pool",\n    "C": "the second auditor",\n'),
    ]
patch("script/modules/gen_faces.py", *subs)
print(
    "second auditor probe:",
    " ".join(ARG) or "in the twins' modules",
    len(PROWS),
    len(ZROWS),
    "rows,",
    len(pviews),
    len(zviews),
    "library views",
)

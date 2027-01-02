// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {SdkGasConfZetherBase} from "./SdkGasConfZether.t.sol";
import {EnvKit} from "../helpers/EnvKit.sol";
import {secondDigest} from "../helpers/SecondDigest.sol";
import {ISecondSigned} from "../zether/helpers/ZetherSecondAuditorFixture.sol";
import {ZetherProver} from "../zether/helpers/ZetherProver.sol";
import {ZetherSecondAuditorProver} from "../zether/helpers/ZetherSecondAuditorProver.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IZetherSecondAuditor} from "../../src/zether/IZetherSecondAuditor.sol";
import {IZetherToken} from "../../src/zether/IZetherToken.sol";
import {ZetherSecondAuditorLib} from "../../src/zether/ZetherSecondAuditorLib.sol";
import {ZetherTypes} from "../../src/zether/ZetherTypes.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";

/// The Zether transfer with a second auditor C (`mtxConfidentialTransferSecondAuditor`, SAU-0022, SAU-0070), one row a form: 1 to 16
/// payees, the token's auditor's copies (`audited`: an auditor of the token's list named under flag 2, the dearest naming) or none
/// (`nocopy`), and the record `inline` (`recordMode` 1) or `commit` (0). The relayed entry with the fixture's real prover over the real
/// verifier, as the twins' rows (`SdkGasConfZetherBase`): `alice` pays 10 to the first payee and 0 to the others, each payee holding
/// nothing, C's first entry. Measured on the regulated wrapper, the dearest of the four tokens in every row of the twins', and the
/// smallest and the largest form on the plain token too.
///
/// From two payees on a fee may be paid to every leg: each form's row has the line between none and one (`paid_legs`). UNAUDITED.
contract SdkGasConfZetherSecondTest is SdkGasConfZetherBase {
    uint256 private constant X_C = 0xC410E;
    string private constant SECOND = "mtxConfidentialTransferSecondAuditor";

    ZetherSecondAuditorProver private prover2;
    bytes private yC;
    bytes32 private cUA;
    uint256 private cM;
    uint8 private cMode;

    function setUp() public override {
        super.setUp();
        prover2 = new ZetherSecondAuditorProver();
        User memory c = _user(X_C, address(0xC4));
        (yC, cUA) = (c.y, ZetherTypes.UA.unwrap(c.ua));
    }

    function _zSecond(address, uint256 nonce) internal view returns (bytes memory) {
        return this.zSecondCd(nonce, cM, _sgN(0) == 0 ? 0 : 1);
    }

    /// The form's enveloped call, in a frame of its own (`zMultiCd`).
    function zSecondCd(uint256 nonce, uint256 m, uint256 fee) external view returns (bytes memory) {
        MetaTxLib.UAEnvelope memory e = _sgE(nonce);
        (IZetherToken.ZetherMulti memory t, IZetherSecondAuditor.ZetherSecondAuditorArgs memory a, bytes memory proof) =
            _proven(m, fee, _uaBindingOf(tok, e));
        IUARegistry.UASig memory none;
        bytes32 d = secondDigest(
            address(ZetherSecondAuditorLib),
            ZetherSecondAuditorLib.uaTransferCall.selector,
            abi.encode(e, t, a, proof, none),
            e,
            address(tok)
        );
        return abi.encodeCall(ISecondSigned.mtxConfidentialTransferSecondAuditor, (e, t, a, proof, _auth(e, d, false)));
    }

    function _proven(uint256 m, uint256 fee, bytes32 binding)
        private
        view
        returns (
            IZetherToken.ZetherMulti memory t,
            IZetherSecondAuditor.ZetherSecondAuditorArgs memory a,
            bytes memory proof
        )
    {
        uint256[] memory vs = new uint256[](m);
        vs[0] = 10;
        uint256 s;
        (t, a, s) = _form(vs, fee);
        ZetherProver.MultiWitness memory w = _multiWitness(alice.x, s, vs, Z_BAL - m * fee);
        bytes memory st = IZetherSecondAuditor(address(tok)).transferSecondAuditorStatement(t, a, binding);
        proof = prover2.proveTransferMulti(ver, st, w);
    }

    function _form(uint256[] memory vs, uint256 fee)
        private
        view
        returns (IZetherToken.ZetherMulti memory t, IZetherSecondAuditor.ZetherSecondAuditorArgs memory a, uint256 s)
    {
        IZetherToken.AccountState memory st = tok.accountState(alice.ua);
        uint256 m = vs.length;
        User[] memory to = new User[](m);
        for (uint256 j; j < m; ++j) {
            to[j] = zTo[j];
        }
        s = uint256(keccak256(abi.encode(alice.x, st.sendCounter, vs, address(tok), "second"))) % ver.groupOrder();
        bytes memory p = _multiPayload(tok, alice, to, vs, s, st);
        t = _zMulti(cMode == 0 ? bytes.concat(p, _memo(m)) : p, _none());
        t.decoyFee = fee;
        a.cAud2 = new IZetherToken.G1[](m);
        for (uint256 j; j < m; ++j) {
            (bytes memory c, bytes memory d) = prover.audCopy(ver, yC, vs[j], _tAud(s, j));
            (a.cAud2[j], t.legs[j].dAud) = (_zPoint(c, 0), _zPoint(d, 0));
        }
        a.auditorUA = _namedAud(t);
        if (a.auditorUA != 0) a.auditorCheck = audCheck;
        (a.secondAuditorUA, a.payId, a.recordMode) = (cUA, keccak256("the reference's commitment"), cMode);
    }

    function _rows(string memory v, uint256 m) private {
        cM = m;
        string memory name = string.concat(
            SECOND, "_legs", vm.toString(m), audOut ? "_nocopy" : "_audited", cMode == 0 ? "_commit" : "_inline"
        );
        if (m == 1) {
            _both("zether", name, v, address(tok), _sgFrom(), _zSecond); // one payee is paid no leg's fee (SAU-0003)
            return;
        }
        uint256[] memory counts = new uint256[](2);
        counts[1] = m + 1;
        sgLineLoose = true; // a derived payer's units are in the ledger's pool already, whose credit is then no new slot
        _bothN("zether", name, v, address(tok), _sgFrom(), _zSecond, counts);
    }

    /// The forms of `lo` to `hi` payees on the regulated wrapper, or of 1 and 16 on the plain token (`lo` 0). A group is what
    /// the gas of one test holds: the prover runs in the EVM.
    function _forms(bool copy, uint8 mode, uint256 lo, uint256 hi) private {
        bool reg = lo != 0;
        zAudited = true;
        _zAttest(reg);
        address t = _sgCreate(reg, reg, reg ? address(usd) : address(0), "sgz-second");
        _zPrep(t, reg);
        _zList(EnvKit.codeUidOf(t));
        (audOut, cMode) = (!copy, mode);
        if (!reg) {
            _rows("normal", 1);
            return _rows("normal", 16);
        }
        for (uint256 m = lo; m <= hi; ++m) {
            _rows("wrapped_reg", m);
        }
    }

    function test_sdkGas_zetherSecondBothPlain() public {
        _forms(true, 1, 0, 0);
    }

    function test_sdkGas_zetherSecondBothTo5() public {
        _forms(true, 1, 1, 5);
    }

    function test_sdkGas_zetherSecondBothTo8() public {
        _forms(true, 1, 6, 8);
    }

    function test_sdkGas_zetherSecondBothTo11() public {
        _forms(true, 1, 9, 11);
    }

    function test_sdkGas_zetherSecondBothTo13() public {
        _forms(true, 1, 12, 13);
    }

    function test_sdkGas_zetherSecondBothTo15() public {
        _forms(true, 1, 14, 15);
    }

    function test_sdkGas_zetherSecondBothTo16() public {
        _forms(true, 1, 16, 16);
    }

    function test_sdkGas_zetherSecondCommitBothPlain() public {
        _forms(true, 0, 0, 0);
    }

    function test_sdkGas_zetherSecondCommitBothTo5() public {
        _forms(true, 0, 1, 5);
    }

    function test_sdkGas_zetherSecondCommitBothTo8() public {
        _forms(true, 0, 6, 8);
    }

    function test_sdkGas_zetherSecondCommitBothTo11() public {
        _forms(true, 0, 9, 11);
    }

    function test_sdkGas_zetherSecondCommitBothTo13() public {
        _forms(true, 0, 12, 13);
    }

    function test_sdkGas_zetherSecondCommitBothTo15() public {
        _forms(true, 0, 14, 15);
    }

    function test_sdkGas_zetherSecondCommitBothTo16() public {
        _forms(true, 0, 16, 16);
    }

    function test_sdkGas_zetherSecondAlonePlain() public {
        _forms(false, 1, 0, 0);
    }

    function test_sdkGas_zetherSecondAloneTo5() public {
        _forms(false, 1, 1, 5);
    }

    function test_sdkGas_zetherSecondAloneTo8() public {
        _forms(false, 1, 6, 8);
    }

    function test_sdkGas_zetherSecondAloneTo11() public {
        _forms(false, 1, 9, 11);
    }

    function test_sdkGas_zetherSecondAloneTo13() public {
        _forms(false, 1, 12, 13);
    }

    function test_sdkGas_zetherSecondAloneTo15() public {
        _forms(false, 1, 14, 15);
    }

    function test_sdkGas_zetherSecondAloneTo16() public {
        _forms(false, 1, 16, 16);
    }

    function test_sdkGas_zetherSecondCommitAlonePlain() public {
        _forms(false, 0, 0, 0);
    }

    function test_sdkGas_zetherSecondCommitAloneTo5() public {
        _forms(false, 0, 1, 5);
    }

    function test_sdkGas_zetherSecondCommitAloneTo8() public {
        _forms(false, 0, 6, 8);
    }

    function test_sdkGas_zetherSecondCommitAloneTo11() public {
        _forms(false, 0, 9, 11);
    }

    function test_sdkGas_zetherSecondCommitAloneTo13() public {
        _forms(false, 0, 12, 13);
    }

    function test_sdkGas_zetherSecondCommitAloneTo15() public {
        _forms(false, 0, 14, 15);
    }

    function test_sdkGas_zetherSecondCommitAloneTo16() public {
        _forms(false, 0, 16, 16);
    }
}

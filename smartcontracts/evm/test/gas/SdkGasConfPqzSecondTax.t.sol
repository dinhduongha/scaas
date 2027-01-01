// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {SdkGasConfPqzTaxBase, SdkGasPqzTaxRows} from "./SdkGasConfPqzTax.t.sol";
import {secondDigest} from "../helpers/SecondDigest.sol";
import {IPqzSecondAuditorTaxSigned, PqzSecondAuditorTaxKit} from "../as/confidential/PqzSecondAuditorTax.t.sol";
import {PqzRegFixture} from "../as/confidential/PqzRegFixture.sol";
import {PqzTaxFixture} from "../as/confidential/PqzTaxFixture.sol";
import {PqzFixture} from "../pqz/helpers/PqzFixture.sol";
import {noVerdict} from "../pqz/helpers/PqzVerdicts.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {IPqzToken} from "../../src/pqz/IPqzToken.sol";
import {PqzCore} from "../../src/pqz/PqzCore.sol";
import {PqzSecondAuditorTaxLib} from "../../src/pqz/PqzSecondAuditorTaxLib.sol";
import {PqzSet} from "../../src/pqz/PqzSet.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";

/// The taxed payment with a second auditor C (`mtxConfidentialPayWithTaxSecondAuditor`, SAU-0024, SAU-0070): `SdkGasConfPqzTaxBase`'s
/// rows, forms and parts of this entry, op 19 in op 16's place. C holds nothing of the token and is a party of no other payment.
///
/// With a hidden fee and openings the calldata's floor and the state gas are over a 60 M block: the rows stand all the same, for the
/// SDK refuses such a form by its figure. UNAUDITED.
abstract contract SdkGasConfPqzSecondTaxBase is SdkGasConfPqzTaxBase, PqzSecondAuditorTaxKit {
    function setUp() public virtual override(SdkGasPqzTaxRows, PqzSecondAuditorTaxKit) {
        super.setUp();
    }

    function _fixtureSka() internal view virtual override(PqzFixture, SdkGasPqzTaxRows) returns (address) {
        return super._fixtureSka();
    }

    function _denylist() internal pure virtual override(PqzRegFixture, SdkGasPqzTaxRows) returns (bool) {
        return super._denylist();
    }

    function _taxCfg()
        internal
        view
        virtual
        override(PqzTaxFixture, SdkGasConfPqzTaxBase)
        returns (IFactoryToken.TokenConfig memory)
    {
        return super._taxCfg();
    }

    /// C's scoped key beside the parties' own.
    function _make(bytes32 s) internal override returns (address t) {
        t = super._make(s);
        if (vMode == PqzCore.OFFCHAIN) _scoped(cAud, t, _spk(++keySeed), vOpening);
    }

    function _entry() internal pure override returns (string memory) {
        return "pqz_mtxConfidentialPayWithTaxSecondAuditor_";
    }

    function _mocks() internal override {
        super._mocks();
        _mockOp(19, 1);
    }

    /// `R_TX_TAX_AUD2`'s, the greatest measured (the calibration of 2026-12-31).
    function _proofLen(Form memory x) internal pure override returns (uint256) {
        uint256[8] memory plen = [uint256(50_343), 51_004, 67_030, 68_296, 65_139, 65_821, 79_894, 80_975];
        return plen[(x.s ? 4 : 0) + (x.f ? 2 : 0) + (x.a ? 1 : 0)];
    }

    function _price(bool f, bool a_) internal view override returns (uint256) {
        return _schedulePrice(19, PqzSet.PQZL_AUD2_ID, _len2(false, f, a_));
    }

    function _calldata(Form memory x, With memory k) internal override returns (bytes memory) {
        Pay2 memory y = _pay2(x.s, x.f, x.a, 1);
        if (k.envelopes != 0) _envelopes(y.t, true, k.envelopes == 2);
        if (k.withRef) y.t.sealedRef = _blob(77, 80);
        if (k.kv != 0) (y.t.keyVersion, y.t.p) = (k.kv, tok.pqzAccount(alice, k.kv).pendingCount);
        if (k.auditor != 0) y.a.auditorUA = k.auditor;
        y.a.auditorCheck = k.check;
        bytes memory proof = _proofOf(x, k);
        MetaTxLib.UAEnvelope memory u = _sgE(0);
        IPqzToken.PqzSignedVerdict memory v = noVerdict();
        if (tOff) {
            bytes memory st = _x().taxSecondAuditorStatement(y.t, y.a, _uaBindingOf(tok, u));
            v = _verdictT(st, proof, _sa().secondAuditorPsid());
        }
        IUARegistry.UASig memory none;
        bytes32 d = secondDigest(
            address(PqzSecondAuditorTaxLib),
            PqzSecondAuditorTaxLib.uaPayCall.selector,
            abi.encode(u, y.t, y.a, proof, _pqAuth(), bytes(""), none, v),
            u,
            address(tok)
        );
        return abi.encodeCall(
            IPqzSecondAuditorTaxSigned.mtxConfidentialPayWithTaxSecondAuditor,
            (u, y.t, y.a, proof, _pqAuth(), "", _sgUaSig(d), v)
        );
    }
}

contract SdkGasConfPqzSecondTaxTest is SdkGasConfPqzSecondTaxBase {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }
}

contract SdkGasConfPqzSecondTaxWrappedTest is SdkGasConfPqzSecondTaxBase {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }
}

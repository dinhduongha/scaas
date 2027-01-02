// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {SdkGasPqzTaxRows} from "./SdkGasConfPqzTax.t.sol";
import {SdkGasPoolPqzTaxBase} from "./SdkGasPoolPqzTax.t.sol";
import {PqzRegFixture} from "../as/confidential/PqzRegFixture.sol";
import {PqzTaxFixture} from "../as/confidential/PqzTaxFixture.sol";
import {PqzFixture} from "../pqz/helpers/PqzFixture.sol";
import {PqzPoolSecondAuditorKit} from "../pqz/pool/PqzPoolSecondAuditorKit.sol";
import {PqzPoolSecondAuditorTaxKit} from "../pqz/pool/PqzPoolSecondAuditorTax.t.sol";
import {PqzPoolTaxFixture} from "../pqz/pool/PqzPoolTaxFixture.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {IPqzSecondAuditorTax} from "../../src/pqz/IPqzSecondAuditor.sol";
import {PqzCore} from "../../src/pqz/PqzCore.sol";
import {PqzPoolWithdrawStepA} from "../../src/pqz/pool/PqzPoolTypes.sol";

/// The pool's taxed step B with a second auditor C (`mtxPoolPayWithTaxSecondAuditor`, SAU-0028, SAU-0070): `SdkGasPoolPqzTaxBase`'s
/// rows, forms and parts of this entry, op 22 in op 17's place, over an obligation of step A with C. C holds nothing of the token.
///
/// The forms whose fee leg has a blob of its own are over 2^24 (`PqzPoolSecondAuditorGas.t.sol` pins which): their rows stand all
/// the same, for the SDK refuses such a form by its figure. UNAUDITED.
abstract contract SdkGasPoolPqzSecondTaxBase is SdkGasPoolPqzTaxBase, PqzPoolSecondAuditorTaxKit {
    function setUp() public virtual override(SdkGasPoolPqzTaxBase, PqzPoolSecondAuditorKit) {
        super.setUp();
    }

    function _stack() internal virtual override(SdkGasPoolPqzTaxBase, PqzPoolTaxFixture) {
        super._stack();
    }

    function _fixtureSka() internal view virtual override(PqzFixture, SdkGasPoolPqzTaxBase) returns (address) {
        return super._fixtureSka();
    }

    function _denylist() internal pure virtual override(PqzRegFixture, SdkGasPoolPqzTaxBase) returns (bool) {
        return super._denylist();
    }

    function _taxCfg()
        internal
        view
        virtual
        override(SdkGasPoolPqzTaxBase, PqzPoolSecondAuditorKit)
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
        return "pqz_mtxPoolPayWithTaxSecondAuditor_";
    }

    function _mocks() internal override {
        super._mocks();
        _mockOp(22, 1);
    }

    /// Op 22's greatest (`vectors/pqz-pool`, `stmts-aud2.json`, `maxProofLen`, the same under both hash matrices).
    function _proofLen(Form memory x) internal pure override returns (uint256) {
        return x.f ? (x.s || x.a ? 249_448 : 208_408) : 207_688;
    }

    function _obligation(bool hiddenFee) internal override {
        PqzPoolWithdrawStepA memory a = _sa(2, hiddenFee ? 0 : FEEB);
        if (hiddenFee) a.wMemo = 0;
        bytes memory st = _second().poolStepASecondAuditorStatement(a, _argsA(PAY_ID));
        _second().mtxPoolWithdrawStepASecondAuditor(a, _argsA(PAY_ID), PROOF, _verdictAt(st, _pool().poolPsid()));
    }

    function _call(Form memory x, Case memory k, bytes memory proof)
        internal
        override
        returns (bytes memory cd, uint256 price)
    {
        PayC memory p = _payC(x.f, 2);
        if (k.withRef) p.o.sealedRef = _blob(77, 80);
        if (k.envelopes != 0) _envsC(p, true, k.envelopes == 2);
        bytes memory st = _taxC().poolPayWithTaxSecondAuditorStatement(p.b, p.o);
        bytes32 psid = _taxC().poolTaxSecondAuditorPsid();
        cd = abi.encodeCall(
            IPqzSecondAuditorTax.mtxPoolPayWithTaxSecondAuditor, (p.b, p.o, proof, _verdictP(k, st, proof, psid))
        );
        price = k.off ? 0 : _schedulePrice(22, psid, st.length);
    }
}

contract SdkGasPoolPqzSecondTaxTest is SdkGasPoolPqzSecondTaxBase {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }
}

contract SdkGasPoolPqzSecondTaxWrappedTest is SdkGasPoolPqzSecondTaxBase {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }
}

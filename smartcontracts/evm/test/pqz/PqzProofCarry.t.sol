// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {NormalPqzToken} from "../../src/pqz/NormalPqzToken.sol";
import {PqzOffchainBase} from "./helpers/PqzOffchainBase.sol";
import {PqzCore} from "../../src/pqz/PqzCore.sol";
import {IPqzToken} from "../../src/pqz/IPqzToken.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";

/// CTR-PQZ-0082, point 1: `pqzProofCarry`, `PROOF` 0 (the default) or `HASH` 1, written by `init` only at slot 0 byte 31. The field on
/// a kind that is no PQZ kind is `test/v2/PoolConfigField.t.sol`'s; the setter of `proofStore` on a `HASH` token, direct and relayed,
/// `test/governance/GovProofBit.t.sol`'s. The PQZ precompile is mocked (`PqzFixture`). UNAUDITED.
contract PqzProofCarrySettingTest is PqzOffchainBase {
    uint256 internal n;

    function setUp() public {
        _offStack();
        tok = _newToken("proof");
    }

    /// An `OFFCHAIN` config with its own key and no opening: `HASH` is not refused on that pair (the owner's ruling).
    function _off() internal view returns (IFactoryToken.TokenConfig memory c) {
        c = _cfg(uint256(1) << 40);
        (c.conf.pqzVerifyMode, c.conf.pqzVerifierUA, c.conf.pqzOwnKey) = (PqzCore.OFFCHAIN, vA, true);
    }

    function _create(IFactoryToken.TokenConfig memory c) internal returns (NormalPqzToken) {
        return NormalPqzToken(factory.createToken(IOpenFactory.TokenKind.NORMAL_PQZ, 1, abi.encode(c), bytes32(++n)));
    }

    function _refused(IFactoryToken.TokenConfig memory c, bytes memory err) internal {
        vm.expectRevert(err);
        factory.createToken(IOpenFactory.TokenKind.NORMAL_PQZ, 1, abi.encode(c), bytes32(++n));
    }

    function test_proofCarry_viewAndByte() public {
        IFactoryToken.TokenConfig memory c = _off();
        NormalPqzToken p = _create(c);
        c.conf.pqzProofCarry = PqzCore.HASH;
        NormalPqzToken h = _create(c);
        assertEq(abi.encode(tok.pqzProofCarry(), p.pqzProofCarry(), h.pqzProofCarry()), abi.encode(0, 0, 1));
        uint256 wp = uint256(vm.load(address(p), PqzCore._STORAGE));
        uint256 wh = uint256(vm.load(address(h), PqzCore._STORAGE));
        assertEq(wh ^ wp, uint256(1) << 248, "byte 31 of slot 0 and nothing else");
    }

    /// 2 and above, on either mode; 0 and 1 are the control above.
    function test_proofCarry_invalid() public {
        IFactoryToken.TokenConfig memory c = _off();
        for (uint256 i; i < 2; ++i) {
            c.conf.pqzProofCarry = i == 0 ? 2 : 255;
            _refused(c, abi.encodeWithSelector(IPqzToken.PqzProofCarryInvalid.selector, c.conf.pqzProofCarry));
        }
        c = _cfg(uint256(1) << 40);
        c.conf.pqzProofCarry = 2;
        _refused(c, abi.encodeWithSelector(IPqzToken.PqzProofCarryInvalid.selector, uint8(2)));
    }

    function test_proofCarry_hashOnPrecompile() public {
        IFactoryToken.TokenConfig memory c = _cfg(uint256(1) << 40);
        c.conf.pqzProofCarry = PqzCore.HASH;
        _refused(c, abi.encodeWithSelector(IPqzToken.PqzVerifyConfigInvalid.selector));
        c.conf.pqzProofCarry = 0;
        _create(c); // the control: that field alone
    }

    function test_proofCarry_hashWithLog() public {
        IFactoryToken.TokenConfig memory c = _off();
        (c.conf.pqzProofCarry, c.conf.proofStore) = (PqzCore.HASH, PqzCore.LOG);
        _refused(c, abi.encodeWithSelector(IPqzToken.ProofStoreNeedsProof.selector));
        c.conf.proofStore = PqzCore.NONE;
        _create(c); // `HASH` with `NONE`
        (c.conf.pqzProofCarry, c.conf.proofStore) = (0, PqzCore.LOG);
        assertEq(_create(c).proofStore(), PqzCore.LOG); // `PROOF` with `LOG`
        // an invalid `proofStore` keeps its own name on a `HASH` token
        (c.conf.pqzProofCarry, c.conf.proofStore) = (PqzCore.HASH, 2);
        _refused(c, abi.encodeWithSelector(IPqzToken.ProofStoreInvalid.selector, uint8(2)));
    }
}

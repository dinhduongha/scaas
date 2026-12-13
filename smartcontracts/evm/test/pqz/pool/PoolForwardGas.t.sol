// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzFixture} from "../helpers/PqzFixture.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import "../../../src/pqz/pool/PqzPoolTypes.sol";
import {PqzPoolViewLib} from "../../../src/pqz/pool/PqzPoolViewLib.sol";
import {PqzPoolWithdrawLib} from "../../../src/pqz/pool/PqzPoolWithdrawLib.sol";

/// SIZE SKETCH ONLY (Task 1): the same entry decoded in place, calling the same library function, with a guard as `_forward`'s.
contract InPlace {
    uint256 private _g;

    function poolOn() external view returns (bool) {
        return PqzPoolViewLib.f12() != 0;
    }

    function mtxPoolWithdraw(PqzPoolWithdraw calldata w, bytes calldata proof, IPqzToken.PqzSignedVerdict calldata v)
        external
    {
        (w, proof, v);
        require(_g == 0);
        _g = 1;
        PqzPoolWithdrawLib.f4();
        _g = 0;
    }
}

/// SIZE SKETCH ONLY (Task 1): what the face's forwarder to module O adds, by forge under isolate (transaction gas).
contract PoolForwardGasTest is PqzFixture {
    NormalPqzToken internal t;
    InPlace internal h;

    function setUp() public {
        _stack();
        t = _newToken(bytes32("sketch"));
        h = new InPlace();
    }

    function _w() internal pure returns (PqzPoolWithdraw memory w) {
        w.amount = 1;
    }

    function test_sketch_forwardGas() public {
        IPqzPool(address(t)).poolOn();
        uint256 fv = vm.lastCallGas().gasTotalUsed;
        h.poolOn();
        uint256 hv = vm.lastCallGas().gasTotalUsed;
        IPqzToken.PqzSignedVerdict memory v;
        bytes memory proof = new bytes(1984);
        IPqzPool(address(t)).mtxPoolWithdraw(_w(), proof, v);
        uint256 fe = vm.lastCallGas().gasTotalUsed;
        h.mtxPoolWithdraw(_w(), proof, v);
        uint256 he = vm.lastCallGas().gasTotalUsed;
        IPqzPool(address(t)).mtxPoolWithdraw(_w(), "", v);
        uint256 fe0 = vm.lastCallGas().gasTotalUsed;
        h.mtxPoolWithdraw(_w(), "", v);
        uint256 he0 = vm.lastCallGas().gasTotalUsed;
        emit log_named_uint("poolOn face+O", fv);
        emit log_named_uint("poolOn in place", hv);
        emit log_named_uint("mtxPoolWithdraw 1984 B proof face+O", fe);
        emit log_named_uint("mtxPoolWithdraw 1984 B proof in place", he);
        emit log_named_uint("mtxPoolWithdraw empty proof face+O", fe0);
        emit log_named_uint("mtxPoolWithdraw empty proof in place", he0);
    }
}

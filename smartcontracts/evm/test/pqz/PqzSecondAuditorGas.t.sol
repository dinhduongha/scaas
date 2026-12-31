// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {console2, Vm} from "forge-std/Test.sol";
import {PqzSecondAuditorBase} from "./PqzSecondAuditor.t.sol";
import {IPqzSecondAuditorSigned} from "./helpers/PqzSecondAuditorKit.sol";
import {noVerdict} from "./helpers/PqzVerdicts.sol";
import {GasBurner, RowBurner} from "./PqzStateGas.t.sol";
import {IPqzSecondAuditor} from "../../src/pqz/IPqzSecondAuditor.sol";
import {PqzCt} from "../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../src/pqz/PqzSet.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";

/// @notice The whole transaction of a transfer with a second auditor (SAU-0030) against 2^24 (EIP-7825), regular and state gas apart, at
///         `n2304-kmax4096`: `m` payees with or without the token's auditor, direct, relayed (`UAEnvelope`, an `mldsa65` signer) and relayed
///         with a fee. `PQZ` op 18 costs its calibrated row (`chain/engine-pqz.json`, 2026-12-31) and the input charge, `ML65` its measured
///         151,718; the ciphertexts are uniform below `q`, as honest ones, the proof pseudo-random bytes of the length calibrated.
///         Eight payees with both auditors do not fit (owner 2026-12-31: the SCaaS testnet's cap is four); eight with the second auditor alone and
///         four with both do. Execution binds in every row, not the calldata floor. The state measured: the payer never debited, one shield pending, every payee's first credit. UNAUDITED.
contract PqzSecondAuditorGasTest is PqzSecondAuditorBase {
    uint256 internal constant TX = uint256(1) << 24;
    address internal constant RELAYER = address(0x7e1A7E);

    uint256 internal row;

    function setUp() public {
        if (keccak256(bytes(PqzSet.NAME)) != keccak256("n2304-kmax4096")) return;
        _up();
        vm.resumeGasMetering();
    }

    // `(m, the token's auditor, the proof's bytes, op 18's price)`, one test a transaction: each starts cold
    function _eightC() internal pure returns (uint256, bool, uint256, uint256) {
        return (8, false, 80_350, 8_668_000);
    }

    function _eightBoth() internal pure returns (uint256, bool, uint256, uint256) {
        return (8, true, 96_101, 11_293_000);
    }

    function _fourBoth() internal pure returns (uint256, bool, uint256, uint256) {
        return (4, true, 65_337, 6_508_000);
    }

    function test_8_c_direct() public {
        _row(_eightC, 0, 13_434_893, 66_669_750);
    }

    function test_8_c_relayed() public {
        _row(_eightC, 1, 14_621_682, 66_767_670);
    }

    function test_8_c_relayed_fee() public {
        _row(_eightC, 2, 14_663_687, 66_865_590);
    }

    function test_8_both_direct() public {
        _row(_eightBoth, 0, 17_134_263, 88_077_510);
    }

    function test_8_both_relayed() public {
        _row(_eightBoth, 1, 18_715_929, 88_175_430);
    }

    function test_8_both_relayed_fee() public {
        _row(_eightBoth, 2, 18_757_934, 88_273_350);
    }

    function test_4_both_direct() public {
        _row(_fourBoth, 0, 10_024_769, 44_821_350);
    }

    function test_4_both_relayed() public {
        _row(_fourBoth, 1, 10_875_664, 44_919_270);
    }

    function test_4_both_relayed_fee() public {
        _row(_fourBoth, 2, 10_917_669, 45_017_190);
    }

    /// `how`: 0 direct, 1 relayed at fee 0, 2 relayed with a fee. `regular`, `state`: the pins.
    function _row(
        function() internal pure returns (uint256, bool, uint256, uint256) shape,
        uint256 how,
        uint256 regular,
        uint256 state
    ) internal {
        if (keccak256(bytes(PqzSet.NAME)) != keccak256("n2304-kmax4096")) {
            vm.skip(true, "pinned at the default set");
        }
        (uint256 m, bool both, uint256 plen, uint256 price) = shape();
        row = price;
        bytes memory data = _data(_real(m, both), _rnd(plen), how);
        (uint256 g, uint256 st) = _measure(data);
        string memory what = string.concat(
            "AUD2GAS ",
            vm.toString(m),
            both ? " both" : " C alone",
            how == 0 ? ", direct" : how == 1 ? ", relayed" : ", relayed, fee"
        );
        console2.log(string.concat(what, " | regular, state, calldata"), g, st, data.length);
        console2.log(string.concat(what, g > TX ? " | OVER 2^24 by" : " | under 2^24 by"), g > TX ? g - TX : TX - g);
        assertEq(g, regular, "regular");
        assertEq(st, state, "state");
    }

    function _measure(bytes memory data) internal returns (uint256, uint256) {
        vm.clearMockedCalls();
        vm.etch(PQZ, address(new RowBurner(row)).code);
        vm.etch(ML65, address(new GasBurner(151_718 - 2_900)).code);
        vm.prank(RELAYER);
        (bool ok, bytes memory ret) = address(tok8).call(data);
        Vm.Gas memory g = vm.lastCallGas();
        if (!ok) {
            assembly ("memory-safe") { revert(add(ret, 32), mload(ret)) }
        }
        assertEq(_second(address(tok8)).secondAuditorEntryCount(cAud), 1, "landed");
        return (g.gasTotalUsed, uint256(int256(g.gasStateUsed)));
    }

    function _data(Pay memory k, bytes memory proof, uint256 how) internal returns (bytes memory) {
        if (how == 0) {
            return abi.encodeCall(
                IPqzSecondAuditor.mtxConfidentialTransferSecondAuditor, (k.t, k.a, proof, _sigR(), "", noVerdict())
            );
        }
        MetaTxLib.UAEnvelope memory e;
        (e.from, e.validUntil) = (alice, block.timestamp + 300);
        if (how == 2) {
            _public(tok8, address(this), 7);
            tok8.transferToUA(e.from, 7);
            (e.mode, e.fee) = (uint32(MetaTxLib.MODE_FEE_FIXED), 7);
        }
        return abi.encodeCall(
            IPqzSecondAuditorSigned.mtxConfidentialTransferSecondAuditor,
            (e, k.t, k.a, proof, _sigR(), "", _sigR(), noVerdict())
        );
    }

    function _real(uint256 m, bool both) internal view returns (Pay memory k) {
        k = _payC(address(tok8), alice, m, both, FULL, 1);
        uint256 s = 1000;
        for (uint256 g; g < k.t.u.length; ++g) {
            k.t.u[g] = _coef(++s, PqzCt.PK);
        }
        for (uint256 j; j < m; ++j) {
            k.t.legs[j].v = _coef(++s, PqzCt.V);
            if (both) k.t.legs[j].vAuditor = _coef(++s, PqzCt.V);
            k.a.vSecondAuditor[j] = _coef(++s, PqzCt.V);
        }
        k.t.vFrom = _coef(++s, PqzCt.V);
    }

    /// Uniform coefficients below `q`, four 64-bit lanes a word: the zero bytes of the calldata are an honest ciphertext's.
    function _coef(uint256 seed, uint256 len) internal pure returns (bytes memory b) {
        b = new bytes(len);
        for (uint256 i; i < len; i += 32) {
            uint256 w = uint256(keccak256(abi.encode(seed, i)));
            uint256 x;
            for (uint256 j; j < 4; ++j) {
                x = x << 64 | (uint64(w >> (64 * j)) % PqzSet.Q);
            }
            assembly ("memory-safe") { mstore(add(add(b, 32), i), x) }
        }
    }

    function _rnd(uint256 len) internal pure returns (bytes memory p) {
        p = new bytes((len + 31) / 32 * 32);
        for (uint256 i; i < len; i += 32) {
            bytes32 w = keccak256(abi.encode("random", i));
            assembly ("memory-safe") { mstore(add(add(p, 32), i), w) }
        }
        assembly ("memory-safe") { mstore(p, len) }
    }

    function _sigR() internal pure returns (IUARegistry.UASig memory s) {
        s.signature = _rnd(3_309);
    }
}

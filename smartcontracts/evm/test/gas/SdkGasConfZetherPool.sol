// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {sgPinKey, SG_VM} from "./SdkGasOps.sol";
import {IZetherPoolVerifier} from "../../src/zether/pool/IZetherPoolVerifier.sol";

/// zether-pool L2 Task 32 (ZAP-0048, ZAP-0080's table): the pool entry the test called last, its own transaction under
/// `isolate = true`, pinned as an SDK gas row `key` (`test/vectors/sdk_gas/ZetherToken.json`, the `zether_` prefix) the
/// way `SdkGasRows._measure` pins one: regular = `gasTotalUsed` - 15,000 (Amsterdam's intrinsic cost) - the standard
/// calldata gas of `cd` (4 a zero byte, 16 a non-zero one), state = `gasStateUsed` (EIP-8037); `<key>_regular`,
/// `<key>_state`, `<key>` (their sum) and `<key>_calldata` (the bytes of `cd`: the deploy's fit check adds the intrinsic
/// cost and the calldata at its floor to regular, review S-4). The pool tests' rows are proved under Task 6's test keys (`PoolVerifierTwin`):
/// the verify's gas is the release set's (the same MSM and pairing sizes), its key reads the test library's. UNAUDITED.
function poolGasRow(string memory key, bytes memory cd) returns (uint256 regular, uint256 state) {
    (regular, state) = poolGasSplit(key, cd);
    sgPinKey(string.concat(key, "_calldata"), cd.length);
}

/// `poolGasRow` without `<key>_calldata`: a row of another contract's table than the token's (the router's
/// `GovernanceRouter.json`, whose rows the SDK's table generator reads; the deploy's fit check reads the token's only).
function poolGasSplit(string memory key, bytes memory cd) returns (uint256 regular, uint256 state) {
    (regular, state) = poolGasOf(cd);
    _pinPoolGas(key, regular, state);
}

/// `poolGasRow` with the words the test's call leaves 0 and a token in use does not: `more` is what they add, the difference of two calls
/// that write them and do not, both with their checks answered by stand-ins (`poolGasOf` of each), so no figure is made by hand.
function poolGasRowInUse(string memory key, bytes memory cd, uint256[2] memory more)
    returns (uint256 regular, uint256 state)
{
    (regular, state) = poolGasOf(cd);
    (regular, state) = (regular + more[0], state + more[1]);
    _pinPoolGas(key, regular, state);
    sgPinKey(string.concat(key, "_calldata"), cd.length);
}

function _pinPoolGas(string memory key, uint256 regular, uint256 state) {
    sgPinKey(string.concat(key, "_regular"), regular);
    sgPinKey(string.concat(key, "_state"), state);
    sgPinKey(key, regular + state);
}

/// Token `t` after one `setAuditorKey`: `auditorEpoch` (slot 0 byte 22 of `scaas.zether`) 1. The key stays, so every statement
/// but for the epoch does.
function poolAuditorReplaced(address t) {
    bytes32 root = 0xd1eef6cbeb7b383e0a92b3cb723053d5c39c76707d89da6b14ff91b83198ce00;
    SG_VM.store(t, root, bytes32(uint256(SG_VM.load(t, root)) | (1 << 176)));
}

/// A verifier set whose `verify` burns 5,000,000 gas and accepts, any other call answered by the set's own code (`IMPL`, a copy). The gas,
/// the same in both calls of a difference, keeps the calldata floor from binding.
contract PoolProofStandIn {
    address internal immutable IMPL;

    constructor(address set) {
        IMPL = address(uint160(set) ^ 1);
        SG_VM.etch(IMPL, set.code);
    }

    fallback(bytes calldata cd) external returns (bytes memory r) {
        if (msg.sig == IZetherPoolVerifier.verify.selector) {
            uint256 g0 = gasleft();
            while (g0 - gasleft() < 5_000_000) {}
            return "";
        }
        bool ok;
        (ok, r) = IMPL.delegatecall(cd);
        require(ok, "the set's own answer");
    }
}

/// The pool's proof (verifier set `set`, `PoolProofStandIn`) and G1MSM answered by stand-ins until the state is reverted and the mocks
/// cleared.
function poolStandIns(address set) {
    SG_VM.etch(set, address(new PoolProofStandIn(set)).code);
    SG_VM.mockCall(address(0x0c), bytes(""), new bytes(128));
}

/// The call made last, of the calldata `cd`, regular and state apart.
function poolGasOf(bytes memory cd) view returns (uint256 regular, uint256 state) {
    Vm.Gas memory g = SG_VM.lastCallGas();
    require(g.gasStateUsed >= 0, "net state gas of a top-level call");
    require(g.gasTotalUsed > 15_000 + 64 * cd.length, "the calldata floor bound the total");
    uint256 c;
    for (uint256 i; i < cd.length; ++i) {
        c += cd[i] == 0 ? 4 : 16;
    }
    regular = g.gasTotalUsed - 15_000 - c;
    state = uint256(int256(g.gasStateUsed));
}

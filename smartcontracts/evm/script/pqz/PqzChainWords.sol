// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {CommonBase} from "forge-std/Base.sol";
import {PqzSafety} from "../../src/pqz/PqzSafety.sol";

/// @title One op of the chain's own `PQZ` precompile as a contract sees it: the call's success, its data's length, its first
///        word and its gas.
struct PqzChainWord {
    bool ok;
    uint256 len;
    bytes32 word;
    uint256 used;
}

/// @title The chain's `PQZ` precompile asked op 6 and op 15 by an `eth_call` with no `to` (the pattern of
///        `PqPrecompileProbe`): its constructor returns `abi.encode(PqzChainWord, PqzChainWord)` as its code. UNAUDITED.
contract PqzWordsProbe {
    constructor() {
        bytes memory out = abi.encode(_ask(6), _ask(15));
        assembly ("memory-safe") {
            return(add(out, 32), mload(out))
        }
    }

    function _ask(uint8 op) private view returns (PqzChainWord memory w) {
        address pqz = PqzSafety.PQZ;
        bool ok;
        uint256 len;
        uint256 used;
        bytes32 word;
        assembly ("memory-safe") {
            mstore(0, shl(248, op))
            let g := gas()
            ok := staticcall(gas(), pqz, 0, 5, 0, 0x20)
            used := sub(g, gas())
            len := returndatasize()
            if eq(len, 0x20) { word := mload(0) }
        }
        w = PqzChainWord(ok, len, word, used);
    }
}

/// @title The stand-in of the chain's `PQZ` precompile in a deploy script's own EVM: it answers exactly `06 00000000` and
///        `0f 00000000` as the node did, after burning what the call cost there; any other input is an invalid opcode (a
///        script asks nothing else). Its answers sit in storage (`PqzChainWords._pqzFromNode`). Never broadcast. UNAUDITED.
contract PqzChainStub {
    /// op => the node's answer (slot 0: `keccak256(op ‖ 0)` and the three after it, `PqzChainWord`'s fields)
    mapping(uint256 => PqzChainWord) internal words;

    fallback() external {
        uint256 g = gasleft();
        uint256 op = uint8(bytes1(msg.data));
        if ((op != 6 && op != 15) || msg.data.length != 5 || bytes5(msg.data) != bytes5(uint40(op) << 32)) {
            assembly ("memory-safe") { invalid() }
        }
        PqzChainWord memory w = words[op];
        while (g - gasleft() < w.used) {}
        assembly ("memory-safe") {
            if iszero(mload(w)) { revert(0, 0) }
            mstore(0, mload(add(w, 0x40)))
            return(0, mul(eq(mload(add(w, 0x20)), 0x20), 0x20)) // another length: no word, which every reader refuses
        }
    }
}

/// @title The publish order inside a deploy script (PWR-0016; pqz-pool L2 review G-1): forge's EVM has no `PQZ` precompile,
///        so `PublishGuard.check` and the release's `validateEnv` would refuse a correct chain. The two words they read are
///        asked of the node and answered by a stub at the precompile's address, with the node's gas (`DeploySend` measures
///        each transaction there for its limit).
/// @notice Nothing is loosened: a word the node does not give stays refused by its name, an `eth_call` that fails is a
///         failed call of both ops (`PUBLISH_PRECOMPILE_UNREAD`), and on chain `validateEnv` reads the precompile itself.
///         Forge's replay of a script's transactions before it broadcasts runs without the stub and refuses
///         the release (`PublishPoolScheduleNotInForce`): `deploy.sh` and the continuation pass `--skip-simulation`,
///         `DeploySend` runs each transaction on its own fork first. UNAUDITED.
abstract contract PqzChainWords is CommonBase {
    /// The probe's answer from the node; empty: the `eth_call` failed. Gas 2^24: EIP-7825's cap, which Nethermind applies
    /// to `eth_call` too. Tests override it.
    function _pqzNode() internal virtual returns (bytes memory r) {
        try vm.rpc(
            "eth_call",
            string.concat('[{"data":"', vm.toString(type(PqzWordsProbe).creationCode), '","gas":"0x1000000"},"latest"]')
        ) returns (
            bytes memory o
        ) {
            r = o;
        } catch {}
    }

    /// The stub etched with the node's answers. An address with code already answers for itself (a stand-in deployed on the
    /// chain); a chain where both calls give no data has no precompile there, which the bare address says as well.
    function _pqzFromNode() internal {
        if (PqzSafety.PQZ.code.length != 0) return;
        bytes memory r = _pqzNode();
        PqzChainWord[2] memory w; // a failed `eth_call`: two failed calls
        if (r.length == 256) (w[0], w[1]) = abi.decode(r, (PqzChainWord, PqzChainWord));
        if (w[0].ok && w[1].ok && w[0].len == 0 && w[1].len == 0) return;
        vm.etch(PqzSafety.PQZ, type(PqzChainStub).runtimeCode);
        for (uint256 i; i < 2; ++i) {
            uint256 at = uint256(keccak256(abi.encode(i == 0 ? 6 : 15, uint256(0))));
            vm.store(PqzSafety.PQZ, bytes32(at), bytes32(uint256(w[i].ok ? 1 : 0)));
            vm.store(PqzSafety.PQZ, bytes32(at + 1), bytes32(w[i].len));
            vm.store(PqzSafety.PQZ, bytes32(at + 2), w[i].word);
            vm.store(PqzSafety.PQZ, bytes32(at + 3), bytes32(w[i].used));
        }
    }
}

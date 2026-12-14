// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IFactoryToken} from "../../factory/IFactoryToken.sol";
import {ChainEnvCode} from "../../factory/ChainEnvCode.sol";
import {PqzPoolStore} from "./PqzPoolStore.sol";
import {POOL_SINK} from "./PqzPoolTypes.sol";
import {IPqzPool} from "./IPqzPool.sol";
import {IAdmin} from "../../governance/IAdmin.sol";
import {PqzLayer} from "../PqzLayer.sol";
import {PqzCore} from "../PqzCore.sol";
import {IPqzToken} from "../IPqzToken.sol";

/// @title The PQZ pool's layer of the four PQZ kinds' cores (PQP-0001, PQP-0042), between `PqzLayer` and the cores: the
///        bodies the generated module `O` entries call (`script/modules/gen_faces.py`, group `O`). **UNAUDITED.**
abstract contract PqzPoolLayer is PqzLayer {
    function _poolOnBody() internal view returns (bool) {
        return PqzPoolStore.layout().on;
    }

    function _poolConfigBody() internal view returns (IFactoryToken.PqzPoolConfig memory) {
        return PqzPoolStore.layout().config;
    }

    function _poolConstantBody() internal view returns (uint256[6] memory pi) {
        uint64[6] storage s = PqzPoolStore.layout().pi;
        for (uint256 i; i < 6; ++i) {
            pi[i] = s[i];
        }
    }

    function _poolSinkBody() internal view returns (bytes32, address, bytes32) {
        return (POOL_SINK, PqzPoolStore.layout().sinkPointer, PqzPoolStore.sinkSeed(ChainEnvCode.chainUid()));
    }

    function _poolPsidBody() internal view returns (bytes32) {
        return PqzPoolStore.layout().psid;
    }

    function _poolWithdrawFormBody() internal view returns (uint8) {
        return PqzPoolStore.layout().withdrawForm;
    }

    function _poolAssocStepBody() internal view returns (uint8) {
        return PqzPoolStore.layout().assocStep;
    }

    /// @notice §6's common checks of every pool entry, in order: `PoolDisabled`, `PoolTokenMismatch`,
    ///         `ChainUidMismatch(expected, got)`, `PoolExpired`; the fifth, every digest field canonical
    ///         (`PoolNotCanonical`), runs as the entry's `ctx` is built (`PqzPoolTyped`).
    function _poolCommon(bytes32 chainUid, address token, uint64 validUntilBlock) internal view {
        if (!PqzPoolStore.layout().on) revert IPqzPool.PoolDisabled();
        if (token != address(this)) revert IPqzPool.PoolTokenMismatch();
        bytes32 u = ChainEnvCode.chainUid();
        if (chainUid != u) revert IAdmin.ChainUidMismatch(u, chainUid);
        if (block.number > validUntilBlock) revert IPqzPool.PoolExpired();
    }

    /// @notice PQP-0060: a pool proof of `op` (8–12, 14) over `statement` (built by the token) and the calldata `proof`. A
    ///         `PRECOMPILE` token calls the precompile with `op ‖ len(statement) ‖ statement ‖ proof` and never reads
    ///         `pqzVerdict`: the word 1 accepts, any other word is `ProofRejected()`, a failed call or an answer that is no
    ///         word `UAVerifyGas` (op 1's rule, `PqzCore.verdict`). An `OFFCHAIN` token never calls it: the verdict of its
    ///         verifier over the statement's and the proof's hashes, field 2 compared with `poolPsid` (PQP-0061).
    function _poolVerify(
        uint8 op,
        bytes memory statement,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) internal {
        PqzCore.PqzStorage storage s = PqzCore.$();
        if (s.pqzVerifyMode == PqzCore.OFFCHAIN) {
            PqzCore.Env memory e = _envOf(0);
            PqzCore.requireVerdict(
                keccak256(statement),
                keccak256(proof),
                pqzVerdict,
                PqzPoolStore.layout().psid,
                e.registry,
                e.domainSeparator
            );
            return;
        }
        bytes memory buf = bytes.concat(bytes1(op), bytes4(uint32(statement.length)), statement, proof);
        if (!PqzCore.verdict(s.pqz, buf)) revert IPqzToken.ProofRejected();
    }
}

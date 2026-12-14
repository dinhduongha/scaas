// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IFactoryToken} from "../../factory/IFactoryToken.sol";
import {ChainEnvCode} from "../../factory/ChainEnvCode.sol";
import {PqzPoolStore} from "./PqzPoolStore.sol";
import {POOL_SINK} from "./PqzPoolTypes.sol";

/// @title The PQZ pool's layer of the four PQZ kinds' cores (PQP-0001, PQP-0042): the bodies the generated module `O`
///        entries call (`script/modules/gen_faces.py`, group `O`). **UNAUDITED.**
abstract contract PqzPoolLayer {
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
}

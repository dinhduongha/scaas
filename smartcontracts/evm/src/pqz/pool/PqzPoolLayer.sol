// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IFactoryToken} from "../../factory/IFactoryToken.sol";
import {PqzPoolStore} from "./PqzPoolStore.sol";

/// @title The PQZ pool's layer of the four PQZ kinds' cores (PQP-0001, PQP-0042): the bodies the generated module `O`
///        entries call (`script/modules/gen_faces.py`, group `O`). **UNAUDITED.**
abstract contract PqzPoolLayer {
    function _poolOnBody() internal view returns (bool) {
        return PqzPoolStore.layout().on;
    }

    function _poolConfigBody() internal view returns (IFactoryToken.PqzPoolConfig memory) {
        return PqzPoolStore.layout().config;
    }
}

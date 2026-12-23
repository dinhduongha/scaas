// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {GovernanceLib} from "../../src/governance/GovernanceLib.sol";
import {NormalTokenCore} from "../../src/metatx/NormalTokenCore.sol";
import {WrappedTokenCore} from "../../src/metatx/WrappedTokenCore.sol";
import {NormalZetherTokenCore} from "../../src/zether/NormalZetherTokenCore.sol";
import {WrappedZetherTokenCore} from "../../src/zether/WrappedZetherTokenCore.sol";
import {NormalPqzTokenCore} from "../../src/pqz/NormalPqzTokenCore.sol";
import {WrappedPqzTokenCore} from "../../src/pqz/WrappedPqzTokenCore.sol";
import {NormalRegulatedTokenCore} from "../../src/regulated/NormalRegulatedTokenCore.sol";
import {WrappedRegulatedTokenCore} from "../../src/regulated/WrappedRegulatedTokenCore.sol";
import {NormalZetherRegulatedTokenCore} from "../../src/regulated/NormalZetherRegulatedTokenCore.sol";
import {WrappedZetherRegulatedTokenCore} from "../../src/regulated/WrappedZetherRegulatedTokenCore.sol";
import {NormalPqzRegulatedTokenCore} from "../../src/regulated/NormalPqzRegulatedTokenCore.sol";
import {WrappedPqzRegulatedTokenCore} from "../../src/regulated/WrappedPqzRegulatedTokenCore.sol";

/// What the pins of the governance masks read of a kind: its own masks, and `GovernanceLib`'s grant check run with them.
interface IKindMasks {
    /// `[valid, role, contract-only, scalar, scope, delayed-relax]`
    function masks() external pure returns (uint256[6] memory);
    /// `grantRole(bit, account)` by an admin, every valid feature set.
    function grant(uint8 bit, bytes32 account, address uaRegistry) external;
}

/// Test only: a grant on the calling contract's own governance storage, with its features `f` and the test as its admin.
library MaskGrant {
    function grant(uint8 bit, bytes32 account, address uaRegistry, uint256 f, uint256 roles, uint256 contractOnly)
        internal
    {
        bytes32 admin = bytes32(uint256(uint160(msg.sender)));
        (GovernanceLib.$().features, GovernanceLib.$().admin) = (f, admin);
        GovernanceLib.grantRole(bit, account, admin, roles, contractOnly, uaRegistry);
    }
}

contract KindMasks0 is NormalTokenCore, IKindMasks {
    constructor(address f_, bytes memory a) NormalTokenCore(f_, a) {}

    function masks() external pure returns (uint256[6] memory) {
        return [_validBits(), _roleBits(), _contractOnlyBits(), _scalarBits(), _scopeBits(), _delayedRelaxBits()];
    }

    function grant(uint8 bit, bytes32 account, address uaRegistry) external {
        MaskGrant.grant(bit, account, uaRegistry, _validBits(), _roleBits(), _contractOnlyBits());
    }
}

contract KindMasks1 is WrappedTokenCore, IKindMasks {
    constructor(address f_, bytes memory a) WrappedTokenCore(f_, a) {}

    function masks() external pure returns (uint256[6] memory) {
        return [_validBits(), _roleBits(), _contractOnlyBits(), _scalarBits(), _scopeBits(), _delayedRelaxBits()];
    }

    function grant(uint8 bit, bytes32 account, address uaRegistry) external {
        MaskGrant.grant(bit, account, uaRegistry, _validBits(), _roleBits(), _contractOnlyBits());
    }
}

contract KindMasks2 is NormalZetherTokenCore, IKindMasks {
    constructor(address f_, bytes memory a) NormalZetherTokenCore(f_, a) {}

    function masks() external pure returns (uint256[6] memory) {
        return [_validBits(), _roleBits(), _contractOnlyBits(), _scalarBits(), _scopeBits(), _delayedRelaxBits()];
    }

    function grant(uint8 bit, bytes32 account, address uaRegistry) external {
        MaskGrant.grant(bit, account, uaRegistry, _validBits(), _roleBits(), _contractOnlyBits());
    }
}

contract KindMasks3 is WrappedZetherTokenCore, IKindMasks {
    constructor(address f_, bytes memory a) WrappedZetherTokenCore(f_, a) {}

    function masks() external pure returns (uint256[6] memory) {
        return [_validBits(), _roleBits(), _contractOnlyBits(), _scalarBits(), _scopeBits(), _delayedRelaxBits()];
    }

    function grant(uint8 bit, bytes32 account, address uaRegistry) external {
        MaskGrant.grant(bit, account, uaRegistry, _validBits(), _roleBits(), _contractOnlyBits());
    }
}

contract KindMasks4 is NormalPqzTokenCore, IKindMasks {
    constructor(address f_, bytes memory a) NormalPqzTokenCore(f_, a) {}

    function masks() external pure returns (uint256[6] memory) {
        return [_validBits(), _roleBits(), _contractOnlyBits(), _scalarBits(), _scopeBits(), _delayedRelaxBits()];
    }

    function grant(uint8 bit, bytes32 account, address uaRegistry) external {
        MaskGrant.grant(bit, account, uaRegistry, _validBits(), _roleBits(), _contractOnlyBits());
    }
}

contract KindMasks5 is WrappedPqzTokenCore, IKindMasks {
    constructor(address f_, bytes memory a) WrappedPqzTokenCore(f_, a) {}

    function masks() external pure returns (uint256[6] memory) {
        return [_validBits(), _roleBits(), _contractOnlyBits(), _scalarBits(), _scopeBits(), _delayedRelaxBits()];
    }

    function grant(uint8 bit, bytes32 account, address uaRegistry) external {
        MaskGrant.grant(bit, account, uaRegistry, _validBits(), _roleBits(), _contractOnlyBits());
    }
}

contract KindMasks8 is NormalRegulatedTokenCore, IKindMasks {
    constructor(address f_, bytes memory a) NormalRegulatedTokenCore(f_, a) {}

    function masks() external pure returns (uint256[6] memory) {
        return [_validBits(), _roleBits(), _contractOnlyBits(), _scalarBits(), _scopeBits(), _delayedRelaxBits()];
    }

    function grant(uint8 bit, bytes32 account, address uaRegistry) external {
        MaskGrant.grant(bit, account, uaRegistry, _validBits(), _roleBits(), _contractOnlyBits());
    }
}

contract KindMasks9 is WrappedRegulatedTokenCore, IKindMasks {
    constructor(address f_, bytes memory a) WrappedRegulatedTokenCore(f_, a) {}

    function masks() external pure returns (uint256[6] memory) {
        return [_validBits(), _roleBits(), _contractOnlyBits(), _scalarBits(), _scopeBits(), _delayedRelaxBits()];
    }

    function grant(uint8 bit, bytes32 account, address uaRegistry) external {
        MaskGrant.grant(bit, account, uaRegistry, _validBits(), _roleBits(), _contractOnlyBits());
    }
}

contract KindMasks10 is NormalZetherRegulatedTokenCore, IKindMasks {
    constructor(address f_, bytes memory a) NormalZetherRegulatedTokenCore(f_, a) {}

    function masks() external pure returns (uint256[6] memory) {
        return [_validBits(), _roleBits(), _contractOnlyBits(), _scalarBits(), _scopeBits(), _delayedRelaxBits()];
    }

    function grant(uint8 bit, bytes32 account, address uaRegistry) external {
        MaskGrant.grant(bit, account, uaRegistry, _validBits(), _roleBits(), _contractOnlyBits());
    }
}

contract KindMasks11 is WrappedZetherRegulatedTokenCore, IKindMasks {
    constructor(address f_, bytes memory a) WrappedZetherRegulatedTokenCore(f_, a) {}

    function masks() external pure returns (uint256[6] memory) {
        return [_validBits(), _roleBits(), _contractOnlyBits(), _scalarBits(), _scopeBits(), _delayedRelaxBits()];
    }

    function grant(uint8 bit, bytes32 account, address uaRegistry) external {
        MaskGrant.grant(bit, account, uaRegistry, _validBits(), _roleBits(), _contractOnlyBits());
    }
}

contract KindMasks12 is NormalPqzRegulatedTokenCore, IKindMasks {
    constructor(address f_, bytes memory a) NormalPqzRegulatedTokenCore(f_, a) {}

    function masks() external pure returns (uint256[6] memory) {
        return [_validBits(), _roleBits(), _contractOnlyBits(), _scalarBits(), _scopeBits(), _delayedRelaxBits()];
    }

    function grant(uint8 bit, bytes32 account, address uaRegistry) external {
        MaskGrant.grant(bit, account, uaRegistry, _validBits(), _roleBits(), _contractOnlyBits());
    }
}

contract KindMasks13 is WrappedPqzRegulatedTokenCore, IKindMasks {
    constructor(address f_, bytes memory a) WrappedPqzRegulatedTokenCore(f_, a) {}

    function masks() external pure returns (uint256[6] memory) {
        return [_validBits(), _roleBits(), _contractOnlyBits(), _scalarBits(), _scopeBits(), _delayedRelaxBits()];
    }

    function grant(uint8 bit, bytes32 account, address uaRegistry) external {
        MaskGrant.grant(bit, account, uaRegistry, _validBits(), _roleBits(), _contractOnlyBits());
    }
}

/// The masks contract of `kind` for `factory`; `regArgs` the regulated kinds' `implArgs`.
function kindMasks(uint8 kind, address factory, bytes memory regArgs) returns (IKindMasks) {
    if (kind == 0) return IKindMasks(address(new KindMasks0(factory, "")));
    if (kind == 1) return IKindMasks(address(new KindMasks1(factory, "")));
    if (kind == 2) return IKindMasks(address(new KindMasks2(factory, "")));
    if (kind == 3) return IKindMasks(address(new KindMasks3(factory, "")));
    if (kind == 4) return IKindMasks(address(new KindMasks4(factory, "")));
    if (kind == 5) return IKindMasks(address(new KindMasks5(factory, "")));
    if (kind == 8) return IKindMasks(address(new KindMasks8(factory, regArgs)));
    if (kind == 9) return IKindMasks(address(new KindMasks9(factory, regArgs)));
    if (kind == 10) return IKindMasks(address(new KindMasks10(factory, regArgs)));
    if (kind == 11) return IKindMasks(address(new KindMasks11(factory, regArgs)));
    if (kind == 12) return IKindMasks(address(new KindMasks12(factory, regArgs)));
    if (kind == 13) return IKindMasks(address(new KindMasks13(factory, regArgs)));
    revert("no such token kind");
}

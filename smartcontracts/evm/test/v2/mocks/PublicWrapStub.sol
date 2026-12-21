// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {ChainEnvCode} from "../../../src/factory/ChainEnvCode.sol";

/// The stub release's settings (its `implArgs`, so one release version is one behaviour).
struct StubArgs {
    uint8 kind; // 3 or 5 (`kind()`)
    uint256 reserve; // `publicWrapGas()`
    uint8 mode; // PublicWrapStub's modes
    uint8 emptyMask; // bit i: no public wrap of d = i·(i+1) (the hook answers empty bytes)
    bool priced; // `initialize` calls op 6 of the PQZ precompile (the priced stand-in) and requires `word`
    bytes32 word;
}

/// One stub release for kinds 3 and 5 (public wraps plan, controller call 3; spec section 10's "stub release with a known
/// reserve R"): it passes the factory's release checks (`kind()`, `factory()`, `validateEnv`, `modules()`), declares the
/// hook of PWR-0008 (`publicWrapConfig`, `publicWrapGas`) and its `initialize` reads the `initArgs` its own hook built,
/// `abi.encode(underlying, d)`. The hook answers by PWR-0010's decimals rule (`D` 18 for the native coin, else the
/// underlying's `decimals()`; `D < d` or `D − d > 28` empty) and by `emptyMask`; `mode` is one way a hook can misbehave.
/// `publicWrapGas()` spends about 25,000 of the factory's 30,000 stipend, so a read made without the whole stipend fails.
/// With `priced`, `initialize` calls op 6 on the PQZ address (the priced stand-in there), so a gas sweep over a
/// kind-5-shaped stub sees a priced, starvable precompile call. Test-only. **UNAUDITED.**
contract PublicWrapStub {
    uint8 internal constant ANSWER = 0;
    uint8 internal constant REVERT_DATA = 1; // the hook reverts `StubRefused(underlying, d)`
    uint8 internal constant REVERT_EMPTY = 2; // the hook fails with no data
    uint8 internal constant BURN = 3; // the hook burns all its gas
    uint8 internal constant WRITE = 4; // the hook writes state (a staticcall refuses it)
    uint8 internal constant BAD_OFFSET = 5; // the answer's first word 64
    uint8 internal constant TRAILING = 6; // one word more than the bytes take
    uint8 internal constant SHORT = 7; // the last word cut
    uint8 internal constant NO_GAS_VIEW = 8; // no `publicWrapGas()` (it fails with no data)
    uint8 internal constant GAS_TWO_WORDS = 9; // `publicWrapGas()` answers two words
    uint8 internal constant REENTER = 10; // `initialize` calls `createPublicWraps(underlying, kind)` back
    uint8 internal constant INIT_REVERT_6 = 11; // `initialize` reverts `StubInitRefused(6)` at d = 6
    uint8 internal constant HEAVY_GAS = 12; // `publicWrapGas()` needs nearly the whole 30,000 stipend (review Codex A-1)
    uint256 internal constant HEAVY_BURN = 29_400;

    address internal constant PQZ = 0x000000000000000000000000000000005caa0f01;

    error StubRefused(address underlying, uint8 d);
    error StubInitRefused(uint8 d);
    error StubSelfTestFailed();

    address public immutable FACTORY;
    uint8 internal immutable KIND;
    uint256 internal immutable RESERVE;
    uint8 internal immutable MODE;
    uint8 internal immutable EMPTY;
    bool internal immutable PRICED;
    bytes32 internal immutable WORD;

    bool internal _initialized;
    address internal _underlying;
    uint8 internal _decimals;
    bytes32 public creatorId;
    uint256 public written;

    constructor(address factory_, bytes memory implArgs) {
        StubArgs memory a = abi.decode(implArgs, (StubArgs));
        (FACTORY, KIND, RESERVE, MODE, EMPTY, PRICED, WORD) =
        (factory_, a.kind, a.reserve, a.mode, a.emptyMask, a.priced, a.word);
        _initialized = true; // the implementation locked
    }

    function kind() external view returns (uint8) {
        return KIND;
    }

    function factory() external view returns (address) {
        return FACTORY;
    }

    function validateEnv(IFactoryToken.ChainEnv calldata) external pure {}

    function modules() external pure returns (address[] memory) {}

    function chainUid() external view returns (bytes32) {
        return ChainEnvCode.chainUid();
    }

    function features() external pure returns (uint256) {
        return 0x20001;
    }

    function lockedFeatures() external pure returns (uint256) {
        return 0x20001;
    }

    function underlyings() external view returns (address[] memory us) {
        us = new address[](1);
        us[0] = _underlying;
    }

    function decimals() external view returns (uint8) {
        return _decimals;
    }

    function publicWrapGas() external view returns (uint256) {
        uint256 g0 = gasleft();
        uint256 burn = MODE == HEAVY_GAS ? HEAVY_BURN : 25_000;
        while (g0 - gasleft() < burn) {}
        if (MODE == NO_GAS_VIEW) revert();
        if (MODE == GAS_TWO_WORDS) {
            uint256 r = RESERVE;
            assembly ("memory-safe") {
                mstore(0, r)
                mstore(0x20, r)
                return(0, 0x40)
            }
        }
        return RESERVE;
    }

    /// Not `view` on purpose: in `WRITE` mode it writes, which the factory's staticcall refuses.
    function publicWrapConfig(address underlying, uint8 d) external returns (bytes memory) {
        if (MODE == REVERT_DATA) revert StubRefused(underlying, d);
        if (MODE == REVERT_EMPTY) revert();
        if (MODE == BURN) {
            while (true) {}
        }
        if (MODE == WRITE) written += 1;
        uint256 i = d == 0 ? 0 : d == 2 ? 1 : 2;
        uint256 dd = underlying == address(0) ? 18 : _decimalsOf(underlying);
        bytes memory c;
        if ((EMPTY >> i) & 1 == 0 && dd >= d && dd - d <= 28) c = abi.encode(underlying, d);
        if (MODE == BAD_OFFSET || MODE == TRAILING || MODE == SHORT) {
            bytes memory r = abi.encode(c);
            if (MODE == BAD_OFFSET) {
                assembly ("memory-safe") {
                    mstore(add(r, 32), 64)
                }
            }
            if (MODE == TRAILING) r = bytes.concat(r, bytes32(0));
            if (MODE == SHORT) {
                assembly ("memory-safe") {
                    mstore(r, sub(mload(r), 32))
                }
            }
            assembly ("memory-safe") {
                return(add(r, 32), mload(r))
            }
        }
        return c;
    }

    function initialize(bytes32 creatorId_, uint64, bytes calldata initArgs) external {
        require(msg.sender == FACTORY, "PublicWrapStub: not the factory");
        require(!_initialized, "PublicWrapStub: initialized");
        _initialized = true;
        creatorId = creatorId_;
        (address u, uint8 d) = abi.decode(initArgs, (address, uint8));
        (_underlying, _decimals) = (u, d);
        if (PRICED) {
            (bool ok, bytes memory ret) = PQZ.staticcall(hex"0600000000");
            if (!ok || ret.length != 32 || bytes32(ret) != WORD) revert StubSelfTestFailed();
        }
        if (MODE == INIT_REVERT_6 && d == 6) revert StubInitRefused(d);
        if (MODE == REENTER) {
            IOpenFactory.PublicWrapKind k =
                KIND == 3 ? IOpenFactory.PublicWrapKind.ZETHER : IOpenFactory.PublicWrapKind.PQZ;
            (bool ok, bytes memory ret) = FACTORY.call(abi.encodeCall(IOpenFactory.createPublicWraps, (u, k)));
            if (!ok && keccak256(ret) != keccak256(abi.encodeWithSelector(IOpenFactory.PublicWrapsComplete.selector))) {
                assembly ("memory-safe") {
                    revert(add(ret, 32), mload(ret))
                }
            }
        }
    }

    function _decimalsOf(address u) internal view returns (uint256) {
        (bool ok, bytes memory ret) = u.staticcall(abi.encodeWithSignature("decimals()"));
        require(ok && ret.length == 32, "PublicWrapStub: decimals");
        return abi.decode(ret, (uint256));
    }
}

// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IFactoryToken, requireRegOfKind} from "../factory/IFactoryToken.sol";
import {GovernanceLib} from "../governance/GovernanceLib.sol";
import {IMetaTx} from "../metatx/IMetaTx.sol";
import {MtxPipelineLib} from "../metatx/MtxPipelineLib.sol";
import {WrappedLib} from "../metatx/WrappedLib.sol";
import {IConfidentialToken, IConfidentialWrappedToken} from "../confidential/IConfidentialToken.sol";
import {IPqzToken, IPqzWrappedToken} from "./IPqzToken.sol";
import {IPqzSecondAuditor} from "./IPqzSecondAuditor.sol";
import {IPqzPool} from "./pool/IPqzPool.sol";
import {PqzStateLib} from "./PqzStateLib.sol";
import {PqzSet} from "./PqzSet.sol";
import {PqzPoolStore} from "./pool/PqzPoolStore.sol";
import {TokenStore} from "../metatx/TokenStore.sol";
import {PublicWrapConfig} from "../factory/PublicWrapConfig.sol";

/// @title The hot-path-free code of `WrappedPqzToken` behind external calls (size lever 1, owner 2026-11-01): the init path
///        and the selector table, the two parts of the token no signed op runs.
/// @notice **UNAUDITED.** External library in the release's link closure of `WRAPPED_PQZ` only. `init` chains `WrappedLib` and
///         `PqzStateLib` by DELEGATECALL, still in the token's context: `LinkClosure.test_libraryOpcodes` pins exactly these
///         two. No state of its own, no immutable.
library PqzWrappedLib {
    uint8 private constant ABSOLUTE = MtxPipelineLib.FEE_CLASS_ABSOLUTE;
    uint8 private constant AMOUNT = MtxPipelineLib.FEE_CLASS_AMOUNT;

    /// @notice The kind's init from the factory's raw `initArgs`: `initialSupply` and `initialHolder` empty, `reg` too on a
    ///         plain kind, `legs`, the rate and `conf` are checked by the two libraries. `kind` and the masks are the token's
    ///         own (`kind()`, `_validBits()`, `_roleBits()`; regulated-kinds spec §2.4), never fixed
    ///         here. Never on Hedera (`PqzLayer` refuses that env).
    function init(
        bytes calldata initArgs,
        address registry,
        address verifier,
        address factory,
        uint8 kind,
        uint256 valid,
        uint256 roleBits
    ) public {
        IFactoryToken.TokenConfig memory cfg = abi.decode(initArgs, (IFactoryToken.TokenConfig));
        if (cfg.initialSupply != 0 || cfg.initialHolder != address(0)) revert IFactoryToken.ConfigFieldForOtherKind(1);
        requireRegOfKind(kind, cfg.reg);
        WrappedLib.initToken(cfg, false, kind, valid, roleBits);
        PqzStateLib.init(cfg.conf, registry, verifier, factory);
        // PWR-0011: a public wrap has a pool, or is not created
        if (TokenStore.$().creator == msg.sender && !PqzPoolStore.layout().on) revert IPqzToken.PublicWrapNeedsPool();
    }

    /// @notice PWR-0013's reserve of one kind 5 creation, one literal per set (`PqzSet.NAME`), each the measured creation
    ///         (regular + state, no reservoir, the priced stand-in at the set's schedule, the pool on with its sink
    ///         pointer stored; at `n2816-kmax65536` the least gas limit that reaches `PublicWrapNeedsPool`) times 1.25,
    ///         then the first 1,000 with at least 2,000 of room (controller 2026-12-30); a name of no set
    ///         `type(uint256).max`. Pinned by test 13 (`PublicWrapsKind5.t.sol`).
    function publicWrapGas() internal pure returns (uint256) {
        return gasOf(PqzSet.NAME);
    }

    function gasOf(string memory name) internal pure returns (uint256) {
        bytes32 h = keccak256(bytes(name));
        if (h == keccak256("n2048-kmax1024")) return GAS_N2048;
        if (h == keccak256("n2304-kmax4096")) return GAS_N2304;
        if (h == keccak256("n2560-kmax16384")) return GAS_N2560;
        if (h == keccak256("n2816-kmax65536")) return GAS_N2816;
        return type(uint256).max;
    }

    /// measured: 10,733,280 (6,749,160 regular + 3,984,120 state)
    uint256 internal constant GAS_N2048 = 13_419_000;
    /// measured: 9,835,003 (5,850,883 regular + 3,984,120 state)
    uint256 internal constant GAS_N2304 = 12_296_000;
    /// measured: 10,702,482 (6,718,362 regular + 3,984,120 state)
    uint256 internal constant GAS_N2560 = 13_381_000;
    /// measured: 7,288,408, the least gas limit that reaches `PublicWrapNeedsPool` (no pool at this set; the call
    /// reverts, so its 3,871,464 used leaves out the state gas its frames charged and gave back)
    uint256 internal constant GAS_N2816 = 9_113_000;

    /// @notice PWR-0008 / PWR-0009 / PWR-0010: the release's public default config of `underlying` at `d` decimals, kind
    ///         5's column; `factory` the implementation's `FACTORY`.
    function publicWrapConfig(address factory, address underlying, uint8 d) public view returns (bytes memory) {
        return PublicWrapConfig.config(factory, underlying, d, true);
    }

    /// @notice `mtxSelectors()` of the kind: `WrappedToken`'s eight, then the PQZ ops and the two leg paths, each `ABSOLUTE`
    ///         (incl. the rollover and `mtxPrepareAcc`).
    function selectors() public pure returns (bytes4[] memory s, uint8[] memory c, uint8[] memory a) {
        s = new bytes4[](21);
        c = new uint8[](21);
        a = new uint8[](21);
        (s[0], c[0]) = (IMetaTx.cancelNonce.selector, ABSOLUTE);
        (s[1], c[1]) = (bytes4(keccak256("wrap(uint256)")), ABSOLUTE);
        (s[2], c[2]) = (bytes4(keccak256("unwrap(uint256,address,uint256)")), AMOUNT);
        (s[3], c[3]) = (bytes4(keccak256("wrap(address,uint256)")), ABSOLUTE);
        (s[4], c[4], a[4]) = (bytes4(keccak256("unwrap(address,uint256,address,uint256)")), AMOUNT, 1);
        (s[5], c[5]) = (bytes4(keccak256("addReserve(address,uint256)")), ABSOLUTE);
        (s[6], c[6]) = (bytes4(keccak256("wrapToUA(address,uint256,bytes32)")), ABSOLUTE);
        (s[7], c[7], a[7]) = (bytes4(keccak256("unwrapToUA(address,uint256,bytes32,uint256)")), AMOUNT, 1);
        (s[8], c[8]) = (IConfidentialToken.mtxShield.selector, ABSOLUTE);
        (s[9], c[9]) = (IPqzToken.mtxConfidentialTransfer.selector, ABSOLUTE);
        (s[10], c[10]) = (IPqzToken.mtxConfidentialTransferCompact.selector, ABSOLUTE);
        (s[11], c[11]) = (IPqzToken.mtxUnshield.selector, ABSOLUTE);
        (s[12], c[12]) = (IConfidentialWrappedToken.mtxWrapShield.selector, ABSOLUTE);
        (s[13], c[13]) = (IPqzWrappedToken.mtxUnshieldUnwrap.selector, ABSOLUTE);
        (s[14], c[14]) = (IPqzToken.mtxConfidentialTransferSingle.selector, ABSOLUTE);
        (s[15], c[15]) = (IPqzToken.mtxConfidentialTransferSingleCompact.selector, ABSOLUTE);
        (s[16], c[16]) = (IPqzToken.mtxRollOver.selector, ABSOLUTE);
        (s[17], c[17]) = (IPqzToken.mtxPrepareAcc.selector, ABSOLUTE);
        (s[18], c[18]) = (IPqzToken.mtxRollOverSigned.selector, ABSOLUTE); // CTR-PQZ-0041
        (s[19], c[19]) = (IPqzPool.mtxPoolDepositHidden.selector, ABSOLUTE); // PQP-0020
        (s[20], c[20]) = (IPqzSecondAuditor.mtxConfidentialTransferSecondAuditor.selector, ABSOLUTE); // SAU-0030
    }
}

// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;
import {IFactoryToken} from "../factory/IFactoryToken.sol";

import {MetaTokenBase} from "./MetaTokenBase.sol";
import {GovernanceLib} from "../governance/GovernanceLib.sol";
import {GovernanceUse} from "../governance/GovernanceBase.sol";
import {GovernanceBits} from "../governance/GovernanceBits.sol";
import {TokenStore} from "./TokenStore.sol";
import {MetaTxBase, MetaTxBaseCore} from "./MetaTxBase.sol";
import {IMetaTx} from "./IMetaTx.sol";
import {MetaTxLib} from "../common/MetaTxLib.sol";
import {IUARegistry} from "../ua/IUARegistry.sol";

/// @title Kind `NORMAL` (CTR-TOK-0021): a standalone token, no underlying.
/// @notice Flags valid here: `PAYABLE`, `MINTABLE` (role `minter`), `BURNABLE` (holder burn) or `BURNER` (role `burner`,
///         CTR-GOV-0029). A supply cap or a mint
///         rate limit, if an issuer needs one, lives in its minter contract. Built by `OpenFactory.createToken`
///         (CTR-TOK-0025): `initialSupply` is minted to `initialHolder`; `legs`, `rate`, `conf` must be empty.
abstract contract NormalTokenCore is MetaTokenBase {
    /// @dev `burn(uint256)`'s selector: the entry is the face's (T66b), so the core names it by its signature.
    bytes4 internal constant BURN_SELECTOR = bytes4(keccak256("burn(uint256)"));

    bytes32 internal constant UA_BURN_TYPEHASH = keccak256(
        "UABurn(bytes32 from,uint256 amount,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );

    /// @dev The factory's append (`OpenFactory.deployTokenImplementation`, chain-neutral spec §2.1): its address; this kind
    ///      takes no `implArgs`.
    constructor(address factory_, bytes memory) MetaTokenBase(factory_) {}

    function kind() public pure virtual override returns (uint8) {
        return TokenStore.KIND_NORMAL;
    }

    function _validBits() internal pure virtual override returns (uint256) {
        return GovernanceBits.NORMAL_BITS;
    }

    function _init(IFactoryToken.TokenConfig memory cfg) internal virtual override {
        _requireUnused(cfg, false, true, true, true);
        _setMetadata(cfg.name, cfg.symbol, cfg.decimals);
        // 5-9 are not in the kind's mask: `init` refuses each with `FeatureInvalidForKind` (regulated-kinds spec Q3)
        GovernanceLib.init(
            cfg.features,
            cfg.lockedFeatures,
            cfg.admin,
            cfg.grantDelay,
            cfg.rescueTo,
            cfg.roles,
            _validBits(),
            _roleBits(),
            _contractOnlyBits(),
            _registry()
        );
        if (cfg.initialSupply != 0) _mint(cfg.initialHolder, cfg.initialSupply);
    }

    /// @notice `MINTABLE` and the `minter` role; never allowlisted (a minter contract's caps run on its own call). The holder's
    ///         chain word first (CTR-GOV-0028 Change, round 3zb + 3zc).
    function _mintBody(address to, uint256 amount, bytes32 chainUid_) internal {
        GovernanceUse.use(GovernanceBits.MINTABLE, _holderOnChain(GovernanceBits.MINTABLE, chainUid_), amount);
        _mint(to, amount);
    }

    /// @notice `mint` into the registered SIGNING UA `to` (CTR-UA-0028): the same flag and role; never allowlisted.
    function _mintToUABody(bytes32 to, uint256 amount, bytes32 chainUid_) internal {
        GovernanceUse.use(GovernanceBits.MINTABLE, _holderOnChain(GovernanceBits.MINTABLE, chainUid_), amount);
        _uaMint(to, amount);
    }

    /// @notice Allowlisted `AMOUNT(0)` (CTR-MTX-0019): gasless through `mtxExecute`. CTR-GOV-0029 (round 3zb): with `BURNER` set
    ///         only a holder burns, its own balance (`_subject()`, the id `_burn(_msgSender(), …)` debits: never
    ///         `_govSubject()`), within its grant (scalar = `amount`); else `BURNABLE` (any holder), else `FeatureNotSet(2)`.
    ///         One check for `burn`, `mtxBurn` and the generic `mtxExecute` burn (both reach this body by the self-call).
    function _burnBody(uint256 amount) internal {
        if (GovernanceLib.hasFeature(GovernanceBits.BURNER)) {
            GovernanceUse.use(GovernanceBits.BURNER, _subject(), amount);
        } else {
            GovernanceLib.requireFeature(GovernanceBits.BURNABLE);
        }
        _burn(_msgSender(), amount);
    }

    /// @notice The signed `burn(amount)` (TS-D14, ua-mtx-merge R23: today's `uaBurn` under this name), `AMOUNT(0)` as on
    ///         the generic path: a native id by its own key with no registry, a derived UA through the registry.
    function _mtxBurnBody(MetaTxLib.UAEnvelope calldata e, uint256 amount, IUARegistry.UASig calldata auth)
        internal
        returns (bytes memory)
    {
        return _namedUA(UA_BURN_TYPEHASH, BURN_SELECTOR, e, abi.encode(amount), auth);
    }

    /// @notice The allowlist (CTR-MTX-0019): `cancelNonce` (base), `burn(uint256)` `AMOUNT(0)`.
    function _mtxSelectorsBody()
        internal
        pure
        virtual
        override
        returns (bytes4[] memory s, uint8[] memory c, uint8[] memory a)
    {
        s = new bytes4[](2);
        c = new uint8[](2);
        a = new uint8[](2);
        (s[0], c[0]) = (IMetaTx.cancelNonce.selector, FEE_CLASS_ABSOLUTE);
        (s[1], c[1]) = (BURN_SELECTOR, FEE_CLASS_AMOUNT);
    }

    /// @notice The UA allowlist (CTR-UA-0026): `burn` (a derived signer burns its UA balance through `UA_POOL`).
    function _uaAllowed(bytes4 sel) internal view virtual override returns (bool) {
        return sel == BURN_SELECTOR;
    }

    function _mtxRule(bytes4 sel) internal view virtual override returns (MtxRule memory) {
        if (sel == BURN_SELECTOR) return MtxRule(FEE_CLASS_AMOUNT, 0, 36);
        return super._mtxRule(sel);
    }
}

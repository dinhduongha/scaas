// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.20;

import {sizeBaseline} from "../../script/SizeBaseline.sol";
import {Test, Vm} from "forge-std/Test.sol";
import {OpenFactory} from "../../src/factory/OpenFactory.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IAdmin} from "../../src/governance/IAdmin.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {NormalToken} from "../../src/metatx/NormalToken.sol";
import {MetaTokenBase} from "../../src/metatx/MetaTokenBase.sol";
import {WrappedToken} from "../../src/metatx/WrappedToken.sol";
import {IGovernance} from "../../src/governance/IGovernance.sol";
import {MockERC20} from "../helpers/Mocks.sol";
import {UID_, normalInit, wrappedInit, Rate} from "./helpers/V2Fixture.sol";
import {plainEnv, pinned, withModules, Catalogue} from "../helpers/Catalogue.sol";
import {GovernanceLib} from "../../src/governance/GovernanceLib.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {TokenStore} from "../../src/metatx/TokenStore.sol";
import {SigCheck} from "../../src/common/SigCheck.sol";
import {EnvKit} from "../helpers/EnvKit.sol";
import {nid} from "../helpers/Ids.sol";
import {ChainEnvCode} from "../../src/factory/ChainEnvCode.sol";
import {StubUARegistry} from "../helpers/Mocks.sol";
import {SCaaSDex} from "../../src/dex/SCaaSDex.sol";
import {IZetherToken} from "../../src/zether/IZetherToken.sol";
import {ZetherTaxLib} from "../../src/zether/ZetherTaxLib.sol";
import {ZetherRegFixture} from "../as/confidential/ZetherRegFixture.sol";
import {ZUID} from "../zether/helpers/ZetherFixture.sol";
import {PoolVerifierTwin} from "../zether/pool/harness/PoolVerifierTwin.sol";
import {instanceEnv} from "../helpers/Catalogue.sol";

/// Answers nothing the factory asks.
contract Muted {}

/// Answers `kind()` only.
contract KindOnly {
    function kind() external pure returns (uint8) {
        return 0;
    }
}

/// Unregistered implementation whose `initialize` self-destructs the clone (same transaction as its creation: post-Cancun
/// SELFDESTRUCT still deletes the account then). Answers what `createTokenUnregistered` and `TokenCreated` read; its
/// `chainUid()` is the clone's env (chain-neutral releases).
contract SelfDestructImpl {
    address immutable F;

    constructor(address f_) {
        F = f_;
    }

    function kind() external pure returns (uint8) {
        return 0;
    }

    function factory() external view returns (address) {
        return F;
    }
    function modules() external pure returns (address[] memory) {} // T66b: no body module

    function chainUid() external view returns (bytes32) {
        return ChainEnvCode.chainUid();
    }
    function validateEnv(IFactoryToken.ChainEnv calldata) external pure {}

    function features() external pure returns (uint256) {
        return 0;
    }

    function lockedFeatures() external pure returns (uint256) {
        return 0;
    }

    function admin() external pure returns (address) {
        return address(0);
    }
    function underlyings() external pure returns (address[] memory) {}

    function initialize(bytes32, uint64, bytes calldata) external {
        selfdestruct(payable(address(0)));
    }
}

/// A release answering `kind()` 0 and `factory()` (its deployer) but no `validateEnv`: `EnvRefused` (chain-neutral
/// releases: the env is the release's to check, the factory no longer reads a release's `chainUid()`).
contract OtherChainImpl {
    address immutable F = msg.sender;

    function kind() external pure returns (uint8) {
        return 0;
    }

    function factory() external view returns (address) {
        return F;
    }

    function chainUid() external pure returns (bytes32) {
        return keccak256("other chain");
    }
}

/// An unregistered implementation whose clone reports another chain's `chain_uid` after `initialize` (its code is
/// unvetted): the factory's post-check refuses it (`ChainUidMismatch`, chain-neutral spec §3.2).
contract LyingChainImpl {
    address immutable F;

    constructor(address f_) {
        F = f_;
    }

    function kind() external pure returns (uint8) {
        return 0;
    }

    function factory() external view returns (address) {
        return F;
    }
    function modules() external pure returns (address[] memory) {} // T66b: no body module

    function chainUid() external pure returns (bytes32) {
        return keccak256("x");
    }
    function validateEnv(IFactoryToken.ChainEnv calldata) external pure {}
    function initialize(bytes32, uint64, bytes calldata) external {}
}

/// A constructor that reverts with a known error (bubbled by `deployTokenImplementation`).
contract BadConstructor {
    constructor() {
        revert IOpenFactory.EnvInvalid();
    }
}

/// `OpenFactory` (CTR-TOK-0003, CTR-TOK-0025): catalogue checks, `createToken`/`createTokenUnregistered` with
/// `TokenConfig`, one `TokenCreated`, provenance, salt scoped by the creator; the token validates flags and fields.
contract FactoryTest is Test {
    OpenFactory f;
    address registrar = address(0xF00D);
    NormalToken normalImpl;
    WrappedToken wrappedImpl;
    MockERC20 usdc = new MockERC20("USD Coin", "USDC", 6);
    MockERC20 usdt = new MockERC20("Tether", "USDT", 6);
    address alice = address(0xA11CE);
    address bob = address(0xB0B);

    IOpenFactory.TokenKind constant NORMAL = IOpenFactory.TokenKind.NORMAL;
    IOpenFactory.TokenKind constant WRAPPED = IOpenFactory.TokenKind.WRAPPED;

    function setUp() public {
        f = EnvKit.factory(registrar, UID_, 0);
        normalImpl =
            NormalToken(Catalogue.plain(f, NORMAL, 1, type(NormalToken).creationCode, address(0), address(0), false));
        wrappedImpl = WrappedToken(
            Catalogue.plain(f, WRAPPED, 1, type(WrappedToken).creationCode, address(0), address(0), false)
        );
    }

    function _normal(address holder) internal pure returns (IFactoryToken.TokenConfig memory) {
        return normalInit("Points", "PTS", 0, 1000, holder, address(0));
    }

    /// Legs `us` at 1:1, rates fixed, no guardian, no owner.
    function _wrapper(address[] memory us) internal pure returns (IFactoryToken.TokenConfig memory) {
        Rate memory c;
        uint256[] memory one = new uint256[](us.length);
        for (uint256 i; i < us.length; ++i) {
            one[i] = 1;
        }
        return wrappedInit(us, one, one, 6, c, address(0), address(0));
    }

    function _two() internal view returns (address[] memory us) {
        us = new address[](2);
        (us[0], us[1]) = (address(usdc), address(usdt));
    }

    // ------------------------------------------------------------------ catalogue

    /// Chain-neutral spec §3.1 (plan T71): the registrar is the only constructor argument; `chain_uid` 0 is refused by
    /// `configureChain` (the constructor's check before).
    function test_constructor_refusesZeroChainUid() public {
        OpenFactory g = new OpenFactory(nid(registrar));
        assertEq(g.chainUid(), bytes32(0));
        vm.prank(registrar);
        vm.expectRevert(IOpenFactory.ChainUidZero.selector);
        g.configureChain(bytes32(0), 0, address(0), bytes32(0), 0, bytes32(0));
        assertEq(f.chainUid(), UID_);
        assertEq(address(uint160(uint256(f.admin()))), registrar);
    }

    /// Plan 5g-Z2: envs are published per kind, versioned, never changed; the factory's own and well-formed.
    function test_publishEnv() public {
        IFactoryToken.Env memory e = plainEnv(address(f), address(0), UID_, address(0), false);
        vm.expectPartialRevert(IAdmin.NotAdmin.selector);
        f.publishTokenEnv(NORMAL, 2, EnvKit.uidOf(address(f)), e);
        vm.startPrank(registrar);
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.EnvAlreadyPublished.selector, 0, 1));
        f.publishTokenEnv(NORMAL, 1, EnvKit.uidOf(address(f)), e);
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.EnvUnknown.selector, 0, 0));
        f.publishTokenEnv(NORMAL, 0, EnvKit.uidOf(address(f)), e);
        // chain-neutral releases (plan T71): the env carries neither the factory nor `chain_uid` (the factory fills them);
        // a registry must name this chain, at most 7 deps (the Zether taxed payment; was 5) and 2 params
        IFactoryToken.Env memory bad =
            plainEnv(address(f), address(0), UID_, address(new StubUARegistry(keccak256("other"))), false);
        vm.expectRevert(abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, UID_, keccak256("other")));
        f.publishTokenEnv(NORMAL, 2, EnvKit.uidOf(address(f)), bad);
        bad = plainEnv(address(f), address(0), UID_, address(0x1234), false);
        vm.expectRevert(abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, UID_, bytes32(0)));
        f.publishTokenEnv(NORMAL, 2, EnvKit.uidOf(address(f)), bad); // a registry that answers nothing
        bad = plainEnv(address(f), address(0), UID_, address(0), false);
        bad.deps = new address[](8);
        vm.expectRevert(IOpenFactory.EnvInvalid.selector);
        f.publishTokenEnv(NORMAL, 2, EnvKit.uidOf(address(f)), bad);
        bad.deps = new address[](4);
        bad.params = new bytes32[](3);
        vm.expectRevert(IOpenFactory.EnvInvalid.selector);
        f.publishTokenEnv(NORMAL, 2, EnvKit.uidOf(address(f)), bad);
        bad = plainEnv(address(f), address(0), UID_, address(0), false);
        bad.libs = new address[](1);
        vm.expectRevert(IOpenFactory.EnvInvalid.selector);
        f.publishTokenEnv(NORMAL, 2, EnvKit.uidOf(address(f)), bad);
        // a pin that pins nothing (review 5g-Z2 P2-1): 0 (no account) or keccak256("") (no code)
        (bad.libs[0], bad.libCodeHashes) = (address(GovernanceLib), new bytes32[](1));
        vm.expectRevert(IOpenFactory.EnvInvalid.selector);
        f.publishTokenEnv(NORMAL, 2, EnvKit.uidOf(address(f)), bad);
        bad.libCodeHashes[0] = keccak256("");
        vm.expectRevert(IOpenFactory.EnvInvalid.selector);
        f.publishTokenEnv(NORMAL, 2, EnvKit.uidOf(address(f)), bad);
        address stub = address(new StubUARegistry(UID_));
        e.registry = stub;
        vm.expectEmit(true, true, false, true, address(f));
        emit IOpenFactory.EnvPublished(0, 5, keccak256(abi.encode(e)));
        f.publishTokenEnv(NORMAL, 5, EnvKit.uidOf(address(f)), e); // gaps allowed; the latest is the highest
        vm.stopPrank();
        assertEq(f.latestTokenEnvVersion(NORMAL), 5);
        assertEq(f.tokenEnvOf(NORMAL, 5).registry, stub);
        assertEq(f.latestTokenEnvVersion(IOpenFactory.TokenKind.NORMAL_PQZ), 0);
        // a release names a published env of its kind (owner 2026-10-20: explicit, never implied by the latest)
        vm.startPrank(registrar);
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.EnvUnknown.selector, 4, 1));
        f.deployTokenImplementation(
            IOpenFactory.TokenKind.NORMAL_PQZ, 1, 1, type(NormalToken).creationCode, "", EnvKit.uidOf(address(f))
        );
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.EnvUnknown.selector, 0, 3)); // a gap
        f.deployTokenImplementation(NORMAL, 2, 3, type(NormalToken).creationCode, "", EnvKit.uidOf(address(f)));
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.EnvUnknown.selector, 0, 0));
        f.deployTokenImplementation(NORMAL, 2, 0, type(NormalToken).creationCode, "", EnvKit.uidOf(address(f)));
        // an older env stays usable for a new release: the registrar's choice, recorded in the release
        address v2 = f.deployTokenImplementation(
            NORMAL, 2, 1, type(NormalToken).creationCode, Catalogue.argsOn(f, NORMAL, 1, ""), EnvKit.uidOf(address(f))
        );
        vm.stopPrank();
        assertEq(f.releaseOf(NORMAL, 2).envVersion, 1);
        assertEq(f.releaseOf(NORMAL, 2).envHash, keccak256(abi.encode(f.tokenEnvOf(NORMAL, 1))));
        assertEq(NormalToken(v2).registry(), address(0), "a release carries no env");
        address t2 = f.createToken(NORMAL, 2, abi.encode(_normal(alice)), "v2");
        assertEq(NormalToken(t2).registry(), address(0), "env 1's registry, not env 5's");
    }

    /// The linked libraries of the env are checked by code hash at every release deployment (plan 5g-Z2).
    function test_deployTokenImplementation_checksLibraryCodeHashes() public {
        IFactoryToken.Env memory e = plainEnv(address(f), address(0), UID_, address(0), false);
        e.libs = new address[](2);
        e.libCodeHashes = new bytes32[](2);
        (e.libs[0], e.libCodeHashes[0]) = (address(GovernanceLib), address(GovernanceLib).codehash);
        (e.libs[1], e.libCodeHashes[1]) = (address(usdc), keccak256("not the code"));
        uint16 ev = Catalogue.env(f, NORMAL, e);
        vm.prank(registrar);
        vm.expectRevert(
            abi.encodeWithSelector(
                IOpenFactory.LibraryCodeHashMismatch.selector,
                address(usdc),
                keccak256("not the code"),
                address(usdc).codehash
            )
        );
        f.deployTokenImplementation(NORMAL, 2, ev, type(NormalToken).creationCode, "", EnvKit.uidOf(address(f)));
        e.libCodeHashes[1] = address(usdc).codehash;
        address v2 = Catalogue.release(f, NORMAL, 2, e, type(NormalToken).creationCode);
        assertEq(f.releaseOf(NORMAL, 2).envVersion, 3);
        assertEq(f.releaseOf(NORMAL, 2).implementation, v2);
    }

    /// The catalogue is code the factory deploys itself (plan 5g-Z2): registrar only, append-only, version 0 and the
    /// reserved kinds refused, then the `kind()` / `factory()` / `validateEnv` checks on what it deployed (chain-neutral
    /// releases: no `chainUid()` on a release); a constructor's
    /// revert is bubbled, an empty failure is `DeployFailed`; the release hashes in the event; the same init code again as
    /// a later version on a newer env.
    function test_deployTokenImplementation_checksKindFactoryAndChainUid() public {
        bytes memory code = type(NormalToken).creationCode;
        bytes memory args = Catalogue.argsOn(f, NORMAL, 1, ""); // env 1's modules (T66b): NORMAL's release constructs
        vm.startPrank(registrar);
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.VersionKindMismatch.selector, WRAPPED, 0));
        f.deployTokenImplementation(WRAPPED, 2, 1, code, args, EnvKit.uidOf(address(f)));
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.VersionKindMismatch.selector, NORMAL, type(uint256).max));
        f.deployTokenImplementation(NORMAL, 2, 1, type(Muted).creationCode, "", EnvKit.uidOf(address(f))); // no kind()
        vm.expectRevert(
            abi.encodeWithSelector(
                IOpenFactory.ImplementationFactoryMismatch.selector,
                Catalogue.predict(f, NORMAL, 2, type(KindOnly).creationCode)
            )
        );
        f.deployTokenImplementation(NORMAL, 2, 1, type(KindOnly).creationCode, "", EnvKit.uidOf(address(f)));
        vm.expectRevert(
            abi.encodeWithSelector(
                IOpenFactory.EnvRefused.selector, Catalogue.predict(f, NORMAL, 2, type(OtherChainImpl).creationCode)
            )
        );
        f.deployTokenImplementation(NORMAL, 2, 1, type(OtherChainImpl).creationCode, "", EnvKit.uidOf(address(f)));
        vm.expectRevert(
            abi.encodeWithSelector(
                IOpenFactory.ImplementationNotAContract.selector, Catalogue.predict(f, NORMAL, 2, "")
            )
        );
        f.deployTokenImplementation(NORMAL, 2, 1, "", "", EnvKit.uidOf(address(f))); // an empty init code makes an account without code
        vm.expectRevert(IOpenFactory.DeployFailed.selector);
        f.deployTokenImplementation(NORMAL, 2, 1, hex"fe", "", EnvKit.uidOf(address(f))); // INVALID: no revert data
        vm.expectRevert(IOpenFactory.EnvInvalid.selector); // a constructor's error is bubbled
        f.deployTokenImplementation(NORMAL, 2, 1, type(BadConstructor).creationCode, "", EnvKit.uidOf(address(f)));
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.VersionUnknown.selector, NORMAL, 0));
        f.deployTokenImplementation(NORMAL, 0, 1, code, "", EnvKit.uidOf(address(f)));
        vm.expectRevert(
            abi.encodeWithSelector(IOpenFactory.VersionAlreadyRegistered.selector, NORMAL, 1, address(normalImpl))
        );
        f.deployTokenImplementation(NORMAL, 1, 1, code, "", EnvKit.uidOf(address(f)));
        vm.stopPrank();
        vm.prank(alice);
        vm.expectPartialRevert(IOpenFactory.ReleaseNotApproved.selector);
        f.deployTokenImplementation(NORMAL, 3, 1, code, "", EnvKit.uidOf(address(f)));
        assertEq(f.latestVersion(NORMAL), 1);
        assertEq(f.implementationOf(WRAPPED, 1), address(wrappedImpl));
        // the same init code on a newer env as version 2 (no recompile): a new address, the hashes in the event
        address stub = address(new StubUARegistry(UID_));
        IFactoryToken.Env memory e2 = withModules(
            pinned(plainEnv(address(f), address(0), UID_, stub, false), NORMAL), Catalogue.modulesOn(f, NORMAL, 1)
        );
        uint16 ev = Catalogue.env(f, NORMAL, e2);
        address predicted = Catalogue.predict(f, NORMAL, 2, code, args); // env 1's modules, pinned in env 2 too
        vm.recordLogs();
        vm.prank(registrar);
        address v2 = f.deployTokenImplementation(NORMAL, 2, ev, code, args, EnvKit.uidOf(address(f)));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        Vm.Log memory l = logs[logs.length - 1];
        assertEq(l.topics[0], IOpenFactory.ImplementationDeployed.selector);
        (uint16 envVersion, bytes32 envHash, bytes32 initcodeHash, bytes32 codeHash, uint64 usableFrom) =
            abi.decode(l.data, (uint16, bytes32, bytes32, bytes32, uint64));
        assertEq(v2, predicted);
        assertEq(envVersion, ev);
        assertEq(envHash, keccak256(abi.encode(e2)));
        assertEq(initcodeHash, keccak256(code), "the registrar's init code, without the appended arguments");
        assertEq(codeHash, v2.codehash);
        assertEq(usableFrom, block.timestamp);
        // chain-neutral releases: the env is the clones' (their code), not the release's; the same code on every env
        assertEq(NormalToken(v2).registry(), address(0), "a release carries no env");
        assertEq(
            NormalToken(f.createToken(NORMAL, 2, abi.encode(_normal(alice)), "e2")).registry(), stub, "the clone's env"
        );
        // chain-neutral: the env is in neither the init code nor the address (`predicted` names no env); the code hash
        // differs only by the address-bound immutables (`_SELF`), the same on every chain at the same address
        assertEq(f.latestVersion(NORMAL), 2);
    }

    /// Plan 5g-Z2: a release is usable `noticePeriod` seconds after its deployment (22779: minutes, 22777: days).
    function test_noticePeriod() public {
        // the period is written once (configureChain), capped at 30 days (review 5g-Z2 P2-4: near 2^64 `usableFrom`
        // would overflow)
        OpenFactory g0 = new OpenFactory(nid(registrar));
        EnvKit.genesis(UID_);
        vm.prank(registrar);
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.NoticePeriodTooLong.selector, 30 days + 1));
        g0.configureChain(UID_, 30 days + 1, address(0), bytes32(0), 0, bytes32(0));
        assertEq(EnvKit.factory(registrar, UID_, 30 days).noticePeriod(), f.MAX_NOTICE_PERIOD());
        OpenFactory g = EnvKit.factory(registrar, UID_, 10 minutes);
        assertEq(g.noticePeriod(), 10 minutes);
        Catalogue.plain(g, NORMAL, 1, type(NormalToken).creationCode, address(0), address(0), false);
        uint64 from = uint64(block.timestamp + 10 minutes);
        assertEq(g.releaseOf(NORMAL, 1).usableFrom, from);
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.VersionNotYetUsable.selector, NORMAL, 1, from));
        g.createToken(NORMAL, 1, abi.encode(_normal(alice)), "early");
        vm.warp(from);
        assertTrue(g.isRegisteredToken(g.createToken(NORMAL, 1, abi.encode(_normal(alice)), "on time")));
    }

    /// Owner ruling 2026-10-30 (D2): a registrar with an EIP-7702 designator (its delegate's code calls) is refused.
    function test_delegatedRegistrarRefused() public {
        vm.etch(registrar, abi.encodePacked(hex"ef0100", address(0x5EE9)));
        vm.prank(registrar);
        vm.expectRevert(abi.encodeWithSelector(SigCheck.CallerDelegated.selector, registrar));
        f.setTokenKindEnabled(NORMAL, false, EnvKit.uidOf(address(f)));
        vm.etch(registrar, "");
        vm.prank(registrar);
        f.setTokenKindEnabled(NORMAL, false, EnvKit.uidOf(address(f)));
    }

    /// Owner ruling 2026-10-30 (D5): an EIP-7702 designator is not an implementation (it could redelegate under every
    /// clone), even one delegating to a real implementation.
    function test_designatorImplementationRefused() public {
        address d = address(0xD7702);
        vm.etch(d, abi.encodePacked(hex"ef0100", address(normalImpl)));
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.ImplementationNotAContract.selector, d));
        f.createTokenUnregistered(NORMAL, d, abi.encode(_normal(alice)), "designator");
    }

    /// The factory's generic gate (plan 5g-Z2): the plain kinds start on, the confidential ones off; registrar only.
    function test_kindEnabled() public {
        assertTrue(f.tokenKindEnabled(NORMAL));
        assertTrue(f.tokenKindEnabled(WRAPPED));
        for (uint8 k = 2; k <= 13; ++k) {
            assertFalse(f.tokenKindEnabled(IOpenFactory.TokenKind(k)));
        }
        vm.expectPartialRevert(IAdmin.NotAdmin.selector);
        f.setTokenKindEnabled(NORMAL, false, EnvKit.uidOf(address(f)));
        vm.prank(registrar);
        vm.expectEmit(true, false, false, true, address(f));
        emit IOpenFactory.TokenKindEnabled(NORMAL, false);
        f.setTokenKindEnabled(NORMAL, false, EnvKit.uidOf(address(f)));
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.KindDisabled.selector, NORMAL));
        f.createToken(NORMAL, 1, abi.encode(_normal(alice)), "off");
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.KindDisabled.selector, NORMAL));
        f.createTokenUnregistered(NORMAL, address(normalImpl), abi.encode(_normal(alice)), "off");
        vm.prank(registrar);
        _kindOutOfRange(abi.encodeWithSelector(f.setTokenKindEnabled.selector, uint8(14), true, UID_));
    }

    /// @dev Past the last member (13) the ABI decoder reverts with no data, as the registrar.
    /// Fable D P3-2: the deprecations and kind switches carry the factory's `chainUid` word, so a native admin's direct
    /// transaction made for a sibling with the same chain id (another genesis, the same nonce) is void here: each of the five
    /// with the sibling's word is refused by name, nothing written; the same calls with this factory's word pass (the
    /// control); before `configureChain` nothing passes, not even with a zero word (its `chainUid` is still 0).
    function test_siblingReplay_chainBound() public {
        bytes32 sib = keccak256("a sibling with the same chain id");
        bytes[5] memory cds = _chainBoundOps(sib);
        for (uint256 i; i < 5; ++i) {
            vm.prank(registrar);
            (bool ok, bytes memory ret) = address(f).call(cds[i]);
            assertFalse(ok, "a sibling's word accepted");
            assertEq(ret, abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, UID_, sib));
        }
        assertTrue(f.tokenKindEnabled(WRAPPED) && !f.isTokenDeprecated(NORMAL, 1), "nothing written");
        vm.startPrank(registrar);
        f.setTokenKindEnabled(WRAPPED, false, UID_); // the control: this factory's own word
        f.deprecateToken(NORMAL, 1, UID_, "bug");
        f.setClassKindEnabled(4, 0, true, UID_);
        vm.stopPrank();
        assertTrue(!f.tokenKindEnabled(WRAPPED) && f.isTokenDeprecated(NORMAL, 1) && f.classKindEnabled(4, 0));
        OpenFactory g = new OpenFactory(nid(registrar));
        cds = _chainBoundOps(bytes32(0));
        for (uint256 i; i < 5; ++i) {
            vm.prank(registrar);
            (bool ok, bytes memory ret) = address(g).call(cds[i]);
            assertFalse(ok, "an unconfigured factory accepted");
            assertEq(ret, abi.encodeWithSelector(IOpenFactory.ChainNotConfigured.selector));
        }
        assertEq(EnvKit.uidOf(address(f)), f.chainUid(), "EnvKit.uidOf reads the chainUid slot");
    }

    /// Fable recheck-2 P3-1: the three deploys (the native admin's own call is its own approval, so no approval key binds the
    /// chain) and `renounceAdmin` carry the factory's word the same way: with a sibling's word each is refused by name before
    /// anything (no release, the admin kept); the controls with this factory's word pass the check (the token release lands,
    /// the DEX and class deploys reach the env check, the renounce ends the admin); before `configureChain` all four
    /// `ChainNotConfigured`.
    function test_siblingReplay_deploysAndRenounce() public {
        bytes32 sib = keccak256("a sibling with the same chain id");
        bytes[4] memory cds = _deployAndRenounceOps(sib);
        for (uint256 i; i < 4; ++i) {
            vm.prank(registrar);
            (bool ok, bytes memory ret) = address(f).call(cds[i]);
            assertFalse(ok, "a sibling's word accepted");
            assertEq(ret, abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, UID_, sib));
        }
        assertEq(f.implementationOf(NORMAL, 2), address(0), "no release written");
        assertEq(f.admin(), nid(registrar), "the admin kept");
        vm.startPrank(registrar); // the controls: this factory's own word
        f.deployTokenImplementation(
            NORMAL, 2, 1, type(NormalToken).creationCode, Catalogue.argsOn(f, NORMAL, 1, ""), UID_
        );
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.EnvUnknown.selector, 255, 7)); // DEX_DOMAIN
        f.deployDexImplementation(3, 7, type(SCaaSDex).creationCode, "", UID_);
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.EnvUnknown.selector, uint32(4) << 16, 7)); // class 4, kind 0
        f.deployImplementation(
            IOpenFactory.ReleaseId(4, 0, 1), 7, bytes4(0x01020304), bytes4(0x05060708), hex"00", "", UID_
        );
        f.renounceAdmin(UID_);
        vm.stopPrank();
        assertTrue(f.implementationOf(NORMAL, 2) != address(0) && f.admin() == bytes32(0));
        OpenFactory g = new OpenFactory(nid(registrar));
        cds = _deployAndRenounceOps(bytes32(0));
        for (uint256 i; i < 4; ++i) {
            vm.prank(registrar);
            (bool ok, bytes memory ret) = address(g).call(cds[i]);
            assertFalse(ok, "an unconfigured factory accepted");
            assertEq(ret, abi.encodeWithSelector(IOpenFactory.ChainNotConfigured.selector));
        }
    }

    /// CTR-GOV-0027: `transferAdmin`, the three env publishes and `revokeApproval` carry the factory's word the same way: with a
    /// sibling's word each is refused by name before anything (no pending admin, no env); a stranger meets `NotAdmin` first;
    /// the controls with this factory's word pass the check (the pending admin set, the envs published, the revoke reaches
    /// `ApprovalNotRevocable`); before `configureChain` all five `ChainNotConfigured`.
    function test_siblingReplay_adminEntries() public {
        bytes32 sib = keccak256("a sibling with the same chain id");
        bytes[5] memory cds = _adminWordOps(sib);
        for (uint256 i; i < 5; ++i) {
            vm.prank(registrar);
            (bool ok, bytes memory ret) = address(f).call(cds[i]);
            assertFalse(ok, "a sibling's word accepted");
            assertEq(ret, abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, UID_, sib));
            vm.prank(alice);
            (ok, ret) = address(f).call(cds[i]);
            assertEq(ret, abi.encodeWithSelector(IAdmin.NotAdmin.selector, nid(alice)), "the admin before the word");
        }
        assertEq(f.pendingAdmin(), bytes32(0), "no pending admin");
        assertEq(f.tokenEnvOf(NORMAL, 9).registry, address(0), "no env written");
        assertEq(f.latestDexEnvVersion() == 9 || f.latestTokenEnvVersion(NORMAL) == 9, false, "no env written");
        cds = _adminWordOps(UID_);
        for (uint256 i; i < 4; ++i) {
            vm.prank(registrar);
            (bool ok,) = address(f).call(cds[i]); // the controls: this factory's own word
            assertTrue(ok, "the control");
        }
        assertEq(f.pendingAdmin(), nid(bob));
        assertEq(f.latestTokenEnvVersion(NORMAL), 9);
        assertEq(f.latestDexEnvVersion(), 9);
        vm.prank(registrar);
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.ApprovalNotRevocable.selector, bytes32(uint256(1))));
        f.revokeApproval(bytes32(uint256(1)), UID_);
        OpenFactory g = new OpenFactory(nid(registrar));
        cds = _adminWordOps(bytes32(0));
        for (uint256 i; i < 5; ++i) {
            vm.prank(registrar);
            (bool ok, bytes memory ret) = address(g).call(cds[i]);
            assertFalse(ok, "an unconfigured factory accepted");
            assertEq(ret, abi.encodeWithSelector(IOpenFactory.ChainNotConfigured.selector));
        }
    }

    function _adminWordOps(bytes32 u) internal view returns (bytes[5] memory c) {
        IFactoryToken.Env memory e;
        c[0] = abi.encodeCall(IAdmin.transferAdmin, (nid(bob), u));
        c[1] = abi.encodeCall(OpenFactory.publishTokenEnv, (NORMAL, 9, u, e));
        c[2] = abi.encodeCall(OpenFactory.publishDexEnv, (9, u, e));
        c[3] = abi.encodeCall(OpenFactory.publishClassEnv, (4, 0, 9, u, e));
        c[4] = abi.encodeCall(OpenFactory.revokeApproval, (bytes32(uint256(1)), u));
    }

    function _deployAndRenounceOps(bytes32 u) internal view returns (bytes[4] memory c) {
        c[0] = abi.encodeCall(
            OpenFactory.deployTokenImplementation,
            (NORMAL, 2, 1, type(NormalToken).creationCode, Catalogue.argsOn(f, NORMAL, 1, ""), u)
        );
        c[1] = abi.encodeCall(OpenFactory.deployDexImplementation, (3, 1, type(SCaaSDex).creationCode, "", u));
        c[2] = abi.encodeCall(
            OpenFactory.deployImplementation,
            (IOpenFactory.ReleaseId(4, 0, 1), 1, bytes4(0x01020304), bytes4(0x05060708), hex"00", "", u)
        );
        c[3] = abi.encodeCall(OpenFactory.renounceAdmin, (u));
    }

    function _chainBoundOps(bytes32 u) internal pure returns (bytes[5] memory c) {
        c[0] = abi.encodeCall(OpenFactory.deprecateToken, (NORMAL, 1, u, "bug"));
        c[1] = abi.encodeCall(OpenFactory.deprecateDex, (1, u, "bug"));
        c[2] = abi.encodeCall(OpenFactory.deprecateRelease, (IOpenFactory.ReleaseId(4, 0, 1), u, "bug"));
        c[3] = abi.encodeCall(OpenFactory.setTokenKindEnabled, (WRAPPED, false, u));
        c[4] = abi.encodeCall(OpenFactory.setClassKindEnabled, (4, 0, true, u));
    }

    function _kindOutOfRange(bytes memory callData) internal {
        (bool ok, bytes memory ret) = address(f).call(callData);
        assertFalse(ok, "kind past 13 accepted");
        assertEq(ret.length, 0, "ABI decoding panics with no data");
    }

    // ------------------------------------------------------------------ the enum (CTR-GOV-0016, spec §4.1, B-03)

    /// Every id 0-13 decodes on every entry that takes a kind; 14 does not.
    function test_everyKindIdDecodes() public {
        for (uint8 k; k <= 13; ++k) {
            (bool ok,) = address(f).staticcall(abi.encodeWithSelector(f.tokenKindEnabled.selector, k));
            assertTrue(ok, "kindEnabled decodes");
            (ok,) = address(f).staticcall(abi.encodeWithSelector(f.latestVersion.selector, k));
            assertTrue(ok, "latestVersion decodes");
            (bool c, bytes memory ret) = address(f)
                .call(
                    abi.encodeWithSelector(
                        f.createToken.selector, k, uint64(9), abi.encode(_normal(alice)), bytes32(uint256(k))
                    )
                );
            assertFalse(c);
            assertEq(bytes4(ret), IOpenFactory.VersionUnknown.selector, "a named refusal, not a decode failure");
        }
        _kindOutOfRange(abi.encodeWithSelector(f.tokenKindEnabled.selector, uint8(14)));
        _kindOutOfRange(
            abi.encodeWithSelector(f.createToken.selector, uint8(14), uint64(1), abi.encode(_normal(alice)), bytes32(0))
        );
    }

    /// 6 and 7, the dropped `*_ZETHER_PQZ` ids, are never reused: no release can exist, so `createToken` is `VersionUnknown`.
    function test_retiredKindsRefusedAtDeployTokenImplementation() public {
        bytes memory code = type(NormalToken).creationCode;
        for (uint8 k = 6; k <= 7; ++k) {
            IOpenFactory.TokenKind kind = IOpenFactory.TokenKind(k);
            vm.prank(registrar);
            f.publishTokenEnv(
                kind, 1, EnvKit.uidOf(address(f)), plainEnv(address(f), address(0), UID_, address(0), false)
            ); // an env alone is no release
            vm.prank(registrar);
            vm.expectRevert(abi.encodeWithSelector(IOpenFactory.KindRetired.selector, kind));
            f.deployTokenImplementation(kind, 1, 1, code, "", EnvKit.uidOf(address(f)));
            vm.prank(registrar);
            f.setTokenKindEnabled(kind, true, EnvKit.uidOf(address(f)));
            vm.expectRevert(abi.encodeWithSelector(IOpenFactory.VersionUnknown.selector, kind, 1));
            f.createToken(kind, 1, abi.encode(_normal(alice)), "r");
        }
    }

    /// 8-13 are off until published: no release (`VersionUnknown`), and `_enabled` clear (`KindDisabled`, spec §4.1).
    function test_regulatedKindsOffUntilPublished() public {
        for (uint8 k = 8; k <= 13; ++k) {
            IOpenFactory.TokenKind kind = IOpenFactory.TokenKind(k);
            assertFalse(f.tokenKindEnabled(kind));
            assertEq(f.latestVersion(kind), 0);
            vm.expectRevert(abi.encodeWithSelector(IOpenFactory.VersionUnknown.selector, kind, 1));
            f.createToken(kind, 1, abi.encode(_normal(alice)), "r");
        }
    }

    /// `createTokenUnregistered` refuses every kind from 2, the retired and the regulated ids included: unvetted code
    /// never claims a confidential or a regulated kind. The error keeps its name.
    function test_unregisteredRefusesEveryKindFromTwo() public {
        for (uint8 k = 2; k <= 13; ++k) {
            vm.expectRevert(abi.encodeWithSelector(IOpenFactory.UnregisteredConfidentialKind.selector, k));
            f.createTokenUnregistered(IOpenFactory.TokenKind(k), address(normalImpl), abi.encode(_normal(alice)), "u");
        }
        f.createTokenUnregistered(NORMAL, address(normalImpl), abi.encode(_normal(alice)), "u"); // control
    }

    /// `deprecateToken` is immediate and refuses new tokens of that version (owner 2026-10-20); tokens already made keep
    /// working and the other versions stay creatable.
    function test_deprecate_refusesNewTokensOfThatVersion() public {
        vm.prank(alice);
        vm.expectPartialRevert(IAdmin.NotAdmin.selector);
        f.deprecateToken(NORMAL, 1, EnvKit.uidOf(address(f)), "x");
        vm.prank(registrar);
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.VersionUnknown.selector, NORMAL, 9));
        f.deprecateToken(NORMAL, 9, EnvKit.uidOf(address(f)), "x");
        vm.prank(alice);
        address before = f.createToken(NORMAL, 1, abi.encode(_normal(alice)), "before");
        vm.prank(registrar);
        f.deprecateToken(NORMAL, 1, EnvKit.uidOf(address(f)), "bug");
        assertTrue(f.isTokenDeprecated(NORMAL, 1));
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.VersionDeprecated.selector, NORMAL, 1));
        f.createToken(NORMAL, 1, abi.encode(_normal(alice)), "after");
        assertTrue(f.isRegisteredToken(before), "an existing token is untouched");
        assertEq(NormalToken(before).balanceOf(alice), 1000);
        vm.prank(alice);
        f.createToken(WRAPPED, 1, abi.encode(_wrapper(_two())), "other version");
    }

    // ------------------------------------------------------------------ create

    function test_createToken_normal_emitsOneEventWithProvenance() public {
        address predicted = f.predictAddress(nid(alice), 1, uint16(uint8(NORMAL)), "s");
        vm.recordLogs();
        vm.prank(alice);
        address t = f.createToken(NORMAL, 1, abi.encode(_normal(alice)), "s");
        assertEq(t, predicted);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 created;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == address(f)) {
                ++created;
                assertEq(logs[i].topics[0], IOpenFactory.TokenCreated.selector);
                assertEq(address(uint160(uint256(logs[i].topics[1]))), t);
                assertEq(address(uint160(uint256(logs[i].topics[2]))), alice);
                assertEq(uint256(logs[i].topics[3]), uint256(NORMAL));
                (uint64 v, address impl, uint256 feat, uint256 locked, address[] memory us) =
                    abi.decode(logs[i].data, (uint64, address, uint256, uint256, address[])); // no owner (3r R1)
                assertEq(
                    abi.encode(v, impl, feat, locked, us.length),
                    abi.encode(uint64(1), address(normalImpl), uint256(7), uint256(5), uint256(0))
                );
                // not `cfg.lockedFeatures` (0): the token stores `locked | (features & ALWAYS_LOCKED)`
                assertEq(locked, NormalToken(t).lockedFeatures());
            }
        }
        assertEq(created, 1);
        assertEq(NormalToken(t).balanceOf(alice), 1000);
        assertEq(NormalToken(t).version(), 1);
        assertEq(NormalToken(t).creator(), alice);
        assertTrue(f.isToken(t));
        assertEq(f.creatorOf(t), alice);
        (IOpenFactory.TokenKind k, uint64 ver) = f.versionOf(t);
        assertEq(uint8(k), uint8(NORMAL));
        assertEq(ver, 1);
        assertFalse(f.isToken(address(normalImpl)));
    }

    function test_createToken_wrapped_indexesEveryLeg_includingNative() public {
        address[] memory us = new address[](3);
        (us[0], us[1], us[2]) = (address(usdc), address(usdt), address(0));
        vm.prank(alice);
        address t = f.createToken(WRAPPED, 1, abi.encode(_wrapper(us)), "w");
        assertEq(WrappedToken(t).underlyings().length, 3);
        assertEq(f.getWrapper(nid(alice), address(usdc)), t);
        assertEq(f.getWrapper(nid(alice), address(0)), t);
        assertEq(f.getWrapperCount(nid(alice), address(usdt)), 1);
        assertEq(f.getWrapperAt(nid(alice), address(usdt), 0), t);
        assertEq(f.deployCountFor(address(0)), 1);
        assertEq(f.deployedFor(address(usdc), 0), t);
        assertEq(f.getWrapper(nid(bob), address(usdc)), address(0));
    }

    /// The leg count is the implementation's (plan 5g-Z2): `NORMAL` refuses legs as another kind's field, `WRAPPED` takes
    /// 1–8.
    function test_createToken_legCountByKind() public {
        IFactoryToken.TokenConfig memory c = _normal(alice);
        c.legs = new IFactoryToken.Leg[](1);
        c.legs[0] = IFactoryToken.Leg(address(usdc), 1, 1);
        vm.expectRevert(abi.encodeWithSelector(IFactoryToken.ConfigFieldForOtherKind.selector, 2));
        f.createToken(NORMAL, 1, abi.encode(c), "a");
        vm.expectRevert(abi.encodeWithSelector(MetaTokenBase.UnderlyingCountInvalid.selector, 0));
        f.createToken(WRAPPED, 1, abi.encode(_wrapper(new address[](0))), "a");
        address[] memory nine = new address[](9);
        for (uint256 i; i < 9; ++i) {
            nine[i] = address(new MockERC20("X", "X", 6));
        }
        vm.expectRevert(abi.encodeWithSelector(MetaTokenBase.UnderlyingCountInvalid.selector, 9));
        f.createToken(WRAPPED, 1, abi.encode(_wrapper(nine)), "a");
        address[] memory eight = new address[](8);
        for (uint256 i; i < 8; ++i) {
            eight[i] = nine[i];
        }
        f.createToken(WRAPPED, 1, abi.encode(_wrapper(eight)), "a");
    }

    function test_createToken_unknownVersion() public {
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.VersionUnknown.selector, NORMAL, 2));
        f.createToken(NORMAL, 2, abi.encode(_normal(alice)), "a");
        vm.expectRevert(
            abi.encodeWithSelector(IOpenFactory.VersionUnknown.selector, IOpenFactory.TokenKind.NORMAL_ZETHER, 1)
        );
        f.createToken(IOpenFactory.TokenKind.NORMAL_ZETHER, 1, abi.encode(_normal(alice)), "a");
    }

    function test_saltIsScopedByCreator_andCannotBeReused() public {
        vm.prank(alice);
        address a = f.createToken(NORMAL, 1, abi.encode(_normal(alice)), "same");
        vm.prank(bob);
        address b = f.createToken(NORMAL, 1, abi.encode(_normal(bob)), "same");
        assertTrue(a != b);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.SaltAlreadyUsed.selector, a));
        f.createToken(NORMAL, 1, abi.encode(_normal(alice)), "same");
    }

    function test_unregisteredImplementationThatSelfDestructs_cannotReuseTheSalt() public {
        SelfDestructImpl bad = new SelfDestructImpl(address(f));
        address predicted = f.predictAddress(nid(alice), 1, uint16(uint8(NORMAL)), "x");
        vm.prank(alice);
        address t = f.createTokenUnregistered(NORMAL, address(bad), abi.encode(_normal(alice)), "x");
        assertEq(t, predicted);
        assertTrue(f.isToken(t));
        // the clone's code is gone at the end of its creating transaction (EIP-6780): the `isolate` profile makes the call
        // above its own transaction (F185; it was one transaction for the whole test, so the code was still there and the
        // test applied the end of it with `vm.etch`)
        assertEq(t.code.length, 0, "gone at the end of its creating tx");
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.SaltAlreadyUsed.selector, t));
        f.createTokenUnregistered(NORMAL, address(bad), abi.encode(_normal(alice)), "x");
    }

    /// Plain kinds only (owner 2026-10-19): recorded as version 0 and not a registered token, so clients and the gateway
    /// treat it as unvetted; every confidential kind (2–7) is refused before any check.
    function test_createTokenUnregistered_isCheckedAndRecordedAsVersion0() public {
        NormalToken mine = new NormalToken(address(f), Catalogue.argsOn(f, NORMAL, 1, "")); // env 1 pins its modules
        vm.prank(alice);
        address t = f.createTokenUnregistered(NORMAL, address(mine), abi.encode(_normal(alice)), "u");
        (, uint64 v) = f.versionOf(t);
        assertEq(v, 0);
        assertEq(NormalToken(t).version(), 0);
        assertTrue(f.isToken(t));
        assertFalse(f.isRegisteredToken(t), "version 0: unvetted");
        assertTrue(f.isRegisteredToken(f.createToken(NORMAL, 1, abi.encode(_normal(alice)), "r")));
        assertFalse(f.isRegisteredToken(address(mine)));
        for (uint8 k = 2; k <= 5; ++k) {
            vm.expectRevert(abi.encodeWithSelector(IOpenFactory.UnregisteredConfidentialKind.selector, k));
            f.createTokenUnregistered(IOpenFactory.TokenKind(k), address(mine), abi.encode(_normal(alice)), "c");
        }
        for (uint8 k = 6; k <= 13; ++k) {
            // the retired and the regulated ids decode and are refused (spec §4.1)
            vm.expectRevert(abi.encodeWithSelector(IOpenFactory.UnregisteredConfidentialKind.selector, k));
            f.createTokenUnregistered(IOpenFactory.TokenKind(k), address(mine), abi.encode(_normal(alice)), "c");
        }
        // its clone's `chain_uid` must be this factory's after `initialize` (chain-neutral spec §3.2: unvetted code)
        LyingChainImpl other = new LyingChainImpl(address(f));
        vm.expectRevert(abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, UID_, keccak256("x")));
        f.createTokenUnregistered(NORMAL, address(other), abi.encode(_normal(alice)), "u2");
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.VersionKindMismatch.selector, WRAPPED, 0));
        f.createTokenUnregistered(WRAPPED, address(mine), abi.encode(_wrapper(_two())), "u3");
    }

    // ------------------------------------------------------------------ the token validates

    function test_factoryOnlyForwards_theTokenValidatesFlagsAndFields() public {
        IFactoryToken.TokenConfig memory c = _normal(alice);
        c.features |= 1 << 3; // RATE_ADJUSTABLE on NORMAL
        vm.expectRevert(abi.encodeWithSelector(IGovernance.FeatureInvalidForKind.selector, 3));
        f.createToken(NORMAL, 1, abi.encode(c), "a");
        c = _normal(alice);
        c.rate.rateDelay = 7 days;
        vm.expectRevert(abi.encodeWithSelector(IFactoryToken.ConfigFieldForOtherKind.selector, 3));
        f.createToken(NORMAL, 1, abi.encode(c), "a");
        c = _normal(alice);
        c.conf.shieldScale = 1;
        vm.expectRevert(abi.encodeWithSelector(IFactoryToken.ConfigFieldForOtherKind.selector, 4));
        f.createToken(NORMAL, 1, abi.encode(c), "a");
        c = _wrapper(_two());
        c.initialSupply = 1;
        vm.expectRevert(abi.encodeWithSelector(IFactoryToken.ConfigFieldForOtherKind.selector, 1));
        f.createToken(WRAPPED, 1, abi.encode(c), "a");
        c = _wrapper(_two());
        c.initialHolder = alice;
        vm.expectRevert(abi.encodeWithSelector(IFactoryToken.ConfigFieldForOtherKind.selector, 1));
        f.createToken(WRAPPED, 1, abi.encode(c), "a");
        c = _wrapper(_two());
        c.conf.auditorKey = hex"01";
        vm.expectRevert(abi.encodeWithSelector(IFactoryToken.ConfigFieldForOtherKind.selector, 4));
        f.createToken(WRAPPED, 1, abi.encode(c), "a");
    }

    function test_onlyTheFactoryInitializes_andOnlyOnce() public {
        vm.prank(alice);
        address t = f.createToken(NORMAL, 1, abi.encode(_normal(alice)), "s");
        vm.expectRevert(MetaTokenBase.NotFactory.selector);
        NormalToken(t).initialize(nid(alice), 1, abi.encode(_normal(alice)));
        vm.prank(address(f));
        vm.expectRevert(MetaTokenBase.AlreadyInitialized.selector);
        NormalToken(t).initialize(nid(alice), 1, abi.encode(_normal(alice)));
        vm.prank(address(f));
        vm.expectRevert(IFactoryToken.EnvMissing.selector);
        normalImpl.initialize(nid(alice), 1, abi.encode(_normal(alice))); // the implementation carries no env
    }

    function test_kindIsAConstantOfTheImplementation() public view {
        assertEq(normalImpl.kind(), uint8(NORMAL));
        assertEq(wrappedImpl.kind(), uint8(WRAPPED));
    }

    function test_sizes() public view {
        // owner: size later (Glamsterdam); budget 20,480 (P2a ruling); +8.7 KB for the UA ledger (UA-4); +1.2 / +2.5 KB
        // for the UA-5a receivers; +2.3 / +3.4 KB for UA-5b (UATradeOrder, uaWrap); +1.6 KB for the guard on every entry
        // (review W-Q, CTR-MTX-0018) (size-baseline/ holds the exact ratchet)
        // +13 B: metatx split T2; +964 B: typed-signing R1's `UAKinds.uaSig` (`uaCancelNonce`'s `bytes auth` as the
        // registry's `UASig`, removed when C2 types the parameter); typed-signing C0: +56 B (the base's named path), +1,118 B
        // on the wrapped kind (`mtxUnwrap`, `_named`)
        // governance T7 (GD-18): past 39,945 B, the literal reads the baseline, so the ratchet is one number
        assertLe(address(normalImpl).code.length, sizeBaseline("NormalToken"));
        // the factory: 24,576 B until T70; the generic catalogue (index spec §8, T70) takes it to 28,236 B, so the bound
        // reads its baseline row (the ceiling is 65,536 B, owner 2026-10-21)
        assertLe(address(f).code.length, sizeBaseline("OpenFactory"));
        // Transitional (P1d D2): over EIP-170 until the size work (the only ceiling: 65,536 B, owner 2026-10-21); +973 B:
        // typed-signing R1's `UAKinds.uaSig`, as above
        assertLe(address(wrappedImpl).code.length, sizeBaseline("WrappedToken"));
    }
}

/// Answers both role views and the id: in neither position (ZTX-0025).
contract BothRolesVerifier {
    function proofSystemIdTax() external pure returns (bytes32) {
        return ZetherTaxLib.PSID_TAX;
    }

    function taxRolePool() external pure returns (bool) {
        return true;
    }

    function taxRoleBalance() external pure returns (bool) {
        return true;
    }
}

/// The balance's role with another proof system's id.
contract OtherIdTaxVerifier {
    function proofSystemIdTax() external pure returns (bytes32) {
        return keccak256("another proof system");
    }

    function taxRoleBalance() external pure returns (bool) {
        return true;
    }
}

/// A taxed verifier in its role (`pool`: position 6's) whose `proofSystemIdTax()` answers, or reverts with, `ret`.
contract RawIdTaxVerifier {
    bytes internal ret;
    bool internal immutable FAILS;
    bool internal immutable POOL;

    constructor(bytes memory ret_, bool fails, bool pool) {
        (ret, FAILS, POOL) = (ret_, fails, pool);
    }

    fallback() external {
        bytes memory r = ret;
        bool ok = !FAILS;
        if (msg.sig != bytes4(keccak256("proofSystemIdTax()"))) {
            ok = msg.sig == (POOL ? bytes4(keccak256("taxRolePool()")) : bytes4(keccak256("taxRoleBalance()")));
            r = abi.encode(true);
        }
        assembly ("memory-safe") {
            if ok { return(add(r, 32), mload(r)) }
            revert(add(r, 32), mload(r))
        }
    }
}

/// Answers each probe of `ZetherTaxLib.validateEnv` as the position it is asked for wants, told apart by a slot's warmth:
/// `taxRoleBalance()` the first time only, `taxRolePool()` from the second time on. "No answer" returns nothing instead of
/// reverting (a revert would make the slot cold again). Only the comparison of the two addresses refuses it.
contract AdaptiveTaxVerifier {
    function proofSystemIdTax() external pure returns (bytes32) {
        return ZetherTaxLib.PSID_TAX;
    }

    function taxRoleBalance() external view returns (bool) {
        _answerIf(0, true);
    }

    function taxRolePool() external view returns (bool) {
        _answerIf(1, false);
    }

    function _answerIf(uint256 slot, bool cold) private view {
        assembly ("memory-safe") {
            let g := gas()
            mstore(0, add(sload(slot), 1)) // the word it answers: an unused read is optimized away
            if eq(gt(sub(g, gas()), 1000), cold) { return(0, 32) }
            return(0, 0)
        }
    }
}

/// `OpenFactory` and the taxed releases of kinds 10 and 11 (ZTX-0025, CTR-TOK-0029): six dependencies without the pool, seven
/// with it, no other length; the two taxed verifiers each in its position. UNAUDITED.
contract FactoryTaxedReleaseTest is ZetherRegFixture {
    IOpenFactory.TokenKind[2] internal kinds =
        [IOpenFactory.TokenKind.NORMAL_ZETHER_REGULATED, IOpenFactory.TokenKind.WRAPPED_ZETHER_REGULATED];

    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    /// The fixture's env with `n` dependencies: the curve's four, position 4 the pool's set or zero, 5 and 6 the taxed
    /// verifiers, an eighth with code.
    function _env(uint256 n, bool pool) internal returns (IFactoryToken.Env memory e) {
        e = _zenv();
        address[8] memory all = [
            e.deps[0],
            e.deps[1],
            e.deps[2],
            e.deps[3],
            pool ? address(new PoolVerifierTwin(address(0x0b), address(0x0c), address(0x0f))) : address(0),
            Catalogue.taxVerifier(e.deps[2]),
            Catalogue.poolTaxVerifier(Catalogue.taxVerifier(e.deps[2])),
            address(this)
        ];
        e.deps = new address[](n);
        for (uint256 i; i < n; ++i) {
            e.deps[i] = all[i];
        }
    }

    function _check(IFactoryToken.Env memory e, bool ok, string memory what) internal {
        IFactoryToken.ChainEnv memory c = instanceEnv(e, ZUID, address(0));
        for (uint256 i; i < 2; ++i) {
            address impl = factory.implementationOf(kinds[i], 1);
            (bool got, bytes memory ret) = impl.staticcall(abi.encodeCall(IFactoryToken.validateEnv, (c)));
            assertEq(got, ok, what);
            if (!ok) assertEq(ret, abi.encodeWithSelector(IZetherToken.BadInit.selector), what);
        }
    }

    function test_env_taxedRelease_lengths() public {
        assertEq(ChainEnvCode.MAX_DEPS, 7, "the cap");
        for (uint256 i; i < 2; ++i) {
            assertEq(
                factory.tokenEnvOf(kinds[i], 1).deps.length, 6, "the fixture's release: published and deployed on six"
            );
        }
        _check(_env(6, false), true, "six, no pool");
        _check(_env(7, true), true, "seven, the pool");
        _check(_env(6, true), false, "six with the pool: its taxed verifier is due");
        _check(_env(7, false), false, "seven without the pool");
        for (uint256 n = 3; n < 6; ++n) {
            _check(_env(n, true), false, "a base kind's length");
        }
        IFactoryToken.Env memory e = _env(7, true);
        e.deps[4] = address(0x1234);
        _check(e, false, "a pool set without code: ZetherLib's own check");
        bytes32 uid = EnvKit.uidOf(address(factory));
        IFactoryToken.Env memory seven = _env(7, true);
        IFactoryToken.Env memory eight = _env(8, true);
        vm.startPrank(registrar);
        factory.publishTokenEnv(kinds[0], 2, uid, seven);
        vm.expectRevert(IOpenFactory.EnvInvalid.selector);
        factory.publishTokenEnv(kinds[0], 3, uid, eight);
        vm.stopPrank();
    }

    /// Each verifier in its position, by what it answers and what it does not; every row is one change of a valid env.
    function test_env_taxVerifierRoles() public {
        IFactoryToken.Env memory e = _env(7, true);
        (address bal, address pool) = (e.deps[5], e.deps[6]);
        address both = address(new BothRolesVerifier());
        address adaptive = address(new AdaptiveTaxVerifier());
        _roles(bal, pool, true, "control");
        _roles(pool, bal, false, "swapped");
        _roles(bal, bal, false, "the balance's in both");
        _roles(pool, pool, false, "the pool's in both");
        _roles(both, pool, false, "both roles at 5");
        _roles(bal, both, false, "both roles at 6");
        _roles(adaptive, adaptive, false, "an adaptive verifier in both: the addresses differ");
        _roles(address(new OtherIdTaxVerifier()), pool, false, "another id");
        _roles(address(0x1234), pool, false, "no code at 5");
        _roles(bal, address(0x1234), false, "no code at 6");
        e = _env(6, false);
        _check(e, true, "control: six");
        e.deps[5] = pool;
        _check(e, false, "six with the pool's taxed verifier at 5");
    }

    /// ZTX-0025: an id that is not answered, in either position, is `BadInit` as another id is: a call that fails, with
    /// or without a reason, and an answer that is not one word. Control: the same contract answering the one word.
    function test_env_taxVerifierIdUnanswered() public {
        IFactoryToken.Env memory e = _env(7, true);
        bytes32 id = ZetherTaxLib.PSID_TAX;
        for (uint256 i; i < 2; ++i) {
            bool pool = i == 1;
            _idAnswer(e, abi.encode(id), false, pool, true, "control: the id");
            _idAnswer(e, abi.encodeWithSignature("Error(string)", "no"), true, pool, false, "reverts with a reason");
            _idAnswer(e, "", true, pool, false, "reverts without one");
            _idAnswer(e, abi.encode(id), true, pool, false, "reverts with the id");
            _idAnswer(e, "", false, pool, false, "nothing");
            _idAnswer(e, abi.encodePacked(bytes31(id)), false, pool, false, "31 bytes");
            _idAnswer(e, abi.encode(id, id), false, pool, false, "two words");
        }
    }

    function _idAnswer(IFactoryToken.Env memory e, bytes memory ret, bool fails, bool pool, bool ok, string memory what)
        private
    {
        address v = address(new RawIdTaxVerifier(ret, fails, pool));
        _roles(pool ? e.deps[5] : v, pool ? v : e.deps[6], ok, string.concat(pool ? "at 6: " : "at 5: ", what));
    }

    function _roles(address five, address six, bool ok, string memory what) internal {
        IFactoryToken.Env memory e = _env(7, true);
        (e.deps[5], e.deps[6]) = (five, six);
        _check(e, ok, what);
    }
}

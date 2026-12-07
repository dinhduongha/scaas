// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {OpenFactory} from "../../src/factory/OpenFactory.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {NormalToken} from "../../src/metatx/NormalToken.sol";
import {WrappedToken} from "../../src/metatx/WrappedToken.sol";
import {Catalogue, plainEnv, pinned, withModules} from "../helpers/Catalogue.sol";
import {deployKindModules} from "../../script/KindModules.sol";
import {EnvKit} from "../helpers/EnvKit.sol";
import {nid} from "../helpers/Ids.sol";
import {UID_, normalInit} from "./helpers/V2Fixture.sol";

/// The factory with its public-notice check (PWR-0017) reachable: `createPublicWraps` (Task A3), its only caller, does not
/// exist yet, so this harness runs the internal check on the kind's latest release.
contract NoticeFactory is OpenFactory {
    constructor(bytes32 admin_) OpenFactory(admin_) {}

    function checkNotice(TokenKind kind) external view {
        _checkPublicNotice(kind, this.latestVersion(kind));
    }
}

/// PWR-0017, the public notice (public wraps plan, Task A2; spec section 10 test 8, the rows that need no entry): the
/// kind's first release at once, a newer one `min(usableFrom, publication + 7 days)`, the first release kept in
/// `_firstVersion` (written once per kind, by `deployTokenImplementation`). `createToken` on the same release is the
/// control: its `usableFrom` is unchanged. UNAUDITED.
contract PublicWrapsNoticeTest is Test {
    IOpenFactory.TokenKind internal constant NORMAL = IOpenFactory.TokenKind.NORMAL;
    IOpenFactory.TokenKind internal constant WRAPPED = IOpenFactory.TokenKind.WRAPPED;
    /// `_firstVersion`'s slot: appended after `_approvals` (slot 25), the last sequential state variable before it
    /// (test/v2/layout/OpenFactory.json pins it).
    uint256 internal constant FIRST_SLOT = 26;
    address internal registrar = address(0xF00D);
    address internal alice = address(0xA11CE);
    address internal bob = address(0xB0B);

    function _factory(uint64 notice) internal returns (NoticeFactory f) {
        f = new NoticeFactory(nid(registrar));
        EnvKit.configure(f, UID_, notice, address(0));
    }

    function _deploy(NoticeFactory f, IOpenFactory.TokenKind kind, uint64 version) internal {
        bytes memory code = kind == NORMAL ? type(NormalToken).creationCode : type(WrappedToken).creationCode;
        Catalogue.plain(f, kind, version, code, address(0), address(0), false);
    }

    function _first(NoticeFactory f, IOpenFactory.TokenKind kind) internal view returns (uint64) {
        return uint64(uint256(vm.load(address(f), keccak256(abi.encode(uint8(kind), FIRST_SLOT)))));
    }

    function _usableFrom(NoticeFactory f, uint64 version) internal view returns (uint64) {
        return f.releaseOf(NORMAL, version).usableFrom;
    }

    function _createToken(NoticeFactory f, uint64 version) internal returns (bool ok, bytes memory ret) {
        bytes memory n = abi.encode(normalInit("N", "N", 0, 1000, alice, address(0)));
        vm.prank(alice);
        (ok, ret) = address(f).call(abi.encodeCall(f.createToken, (NORMAL, version, n, bytes32(uint256(version)))));
    }

    function _refused(NoticeFactory f, uint64 version, uint64 publicFrom) internal {
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.VersionNotYetUsable.selector, NORMAL, version, publicFrom));
        f.checkNotice(NORMAL);
    }

    /// `_firstVersion` is written by the kind's first deploy and by no later one (a second and a third release leave
    /// it); each kind has its own.
    function test_firstVersion_writtenOncePerKind() public {
        NoticeFactory f = _factory(0);
        assertEq(_first(f, NORMAL), 0, "before any release");
        _deploy(f, NORMAL, 1);
        assertEq(_first(f, NORMAL), 1, "the first release");
        _deploy(f, NORMAL, 2);
        _deploy(f, NORMAL, 3);
        assertEq(_first(f, NORMAL), 1, "a second and a third release leave it");
        assertEq(_first(f, WRAPPED), 0, "another kind: none yet");
        _deploy(f, WRAPPED, 4);
        assertEq(_first(f, WRAPPED), 4, "another kind's own first release");
        assertEq(_first(f, NORMAL), 1, "and this kind's unchanged");
    }

    /// A first release numbered above a later one stays first: the latest is still the higher, and it is usable at
    /// once, though its `usableFrom` is 30 days away (`createToken` refused there: the control).
    function test_firstVersion_higherNumberedFirstStaysFirst() public {
        NoticeFactory f = _factory(30 days);
        _deploy(f, NORMAL, 5);
        _deploy(f, NORMAL, 3);
        assertEq(_first(f, NORMAL), 5, "the first deployed");
        assertEq(f.latestVersion(NORMAL), 5, "the latest is the higher");
        f.checkNotice(NORMAL);
        (bool ok, bytes memory ret) = _createToken(f, 5);
        assertFalse(ok, "createToken waits for usableFrom");
        assertEq(
            ret,
            abi.encodeWithSelector(IOpenFactory.VersionNotYetUsable.selector, NORMAL, 5, _usableFrom(f, 5)),
            "createToken's own error"
        );
    }

    /// Two live approvals on a fresh factory, the higher version deployed first by a stranger: it is the first release,
    /// usable at once; the lower one, deployed later, changes nothing.
    function test_twoApprovals_higherDeployedFirst() public {
        NoticeFactory f = _factory(30 days);
        (address[] memory ms, bytes memory args) = deployKindModules(uint8(NORMAL), address(f), "");
        uint16 vn = Catalogue.env(
            f, NORMAL, withModules(pinned(plainEnv(address(f), address(0), UID_, address(0), false), NORMAL), ms)
        );
        bytes memory code = type(NormalToken).creationCode;
        uint32 gen = f.adminGeneration();
        uint64 until = uint64(block.timestamp + 1 days);
        for (uint64 v = 1; v <= 2; v++) {
            vm.prank(registrar);
            f.approveTokenRelease(NORMAL, v, vn, keccak256(code), keccak256(args), UID_, address(f), gen, until);
        }
        vm.prank(bob);
        f.deployTokenImplementation(NORMAL, 2, vn, code, args, UID_);
        vm.prank(bob);
        f.deployTokenImplementation(NORMAL, 1, vn, code, args, UID_);
        assertEq(_first(f, NORMAL), 2, "the higher, deployed first, is the first release");
        assertEq(f.latestVersion(NORMAL), 2, "and the latest");
        f.checkNotice(NORMAL);
    }

    /// `noticePeriod` 30 days: the first release at once; a later one at its publication + 7 days, refused one second
    /// before with that time as the third word, accepted at it, while `createToken` still waits for `usableFrom`.
    function test_notice30Days_publicationPlus7Days() public {
        NoticeFactory f = _factory(30 days);
        _deploy(f, NORMAL, 1);
        f.checkNotice(NORMAL); // the first release: at once
        (bool ok,) = _createToken(f, 1);
        assertFalse(ok, "createToken waits for usableFrom");
        vm.warp(block.timestamp + 100);
        uint64 pub = uint64(block.timestamp);
        _deploy(f, NORMAL, 2);
        uint64 publicFrom = pub + 7 days;
        assertEq(_usableFrom(f, 2), pub + 30 days, "usableFrom unchanged");
        vm.warp(publicFrom - 1);
        _refused(f, 2, publicFrom);
        vm.warp(publicFrom);
        f.checkNotice(NORMAL);
        (ok,) = _createToken(f, 2);
        assertFalse(ok, "createToken still waits for usableFrom");
    }

    /// `noticePeriod` 3 days: the public time is `usableFrom` (the earlier of the two).
    function test_notice3Days_usableFrom() public {
        NoticeFactory f = _factory(3 days);
        _deploy(f, NORMAL, 1);
        vm.warp(block.timestamp + 100);
        _deploy(f, NORMAL, 2);
        uint64 publicFrom = _usableFrom(f, 2);
        assertEq(publicFrom, uint64(block.timestamp) + 3 days, "usableFrom");
        vm.warp(publicFrom - 1);
        _refused(f, 2, publicFrom);
        vm.warp(publicFrom);
        f.checkNotice(NORMAL);
        (bool ok,) = _createToken(f, 2);
        assertTrue(ok, "createToken opens at the same time");
    }

    /// `noticePeriod` 0: both open at the publication.
    function test_notice0_atPublication() public {
        NoticeFactory f = _factory(0);
        _deploy(f, NORMAL, 1);
        vm.warp(block.timestamp + 100);
        uint64 pub = uint64(block.timestamp);
        _deploy(f, NORMAL, 2);
        assertEq(_usableFrom(f, 2), pub, "usableFrom is the publication");
        vm.warp(pub - 1);
        _refused(f, 2, pub);
        vm.warp(pub);
        f.checkNotice(NORMAL);
        (bool ok,) = _createToken(f, 2);
        assertTrue(ok, "createToken opens at the same time");
    }
}

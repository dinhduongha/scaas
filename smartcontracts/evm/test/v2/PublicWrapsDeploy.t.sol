// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {DeployHarness} from "../helpers/DeployHarness.sol";
import {OpenFactory} from "../../src/factory/OpenFactory.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {PublishGuard} from "../../script/pqz/PublishGuard.sol";

/// A factory stand-in whose `publicWraps` answers one non-zero place (the self-check's positive control).
contract PublicWrapsOne {
    uint256 internal immutable at;

    constructor(uint256 at_) {
        at = at_;
    }

    function publicWraps(address) external view returns (address[6] memory w) {
        w[at] = address(0xBEEF);
    }
}

/// Public wraps plan Task A9 (PWR-0016): the deploy's self-check. A full deploy (the harness's `_deployTokenFactory`, which
/// runs the check) leaves `publicWraps` at six zeros and creates no public wrap; the check refuses a factory that answers
/// any non-zero place, each place in turn.
contract PublicWrapsDeployTest is Test {
    DeployHarness internal h;
    OpenFactory internal f;

    function setUp() public {
        vm.warp(1_800_000_000);
        vm.chainId(22779);
        h = new DeployHarness();
        (f,) = h.deploy(keccak256("public-wraps-deploy"), false, address(0));
    }

    function test_deploy_selfCheck_sixZeros() public view {
        address[6] memory w = f.publicWraps(address(0));
        for (uint256 i; i < 6; ++i) {
            assertEq(w[i], address(0));
        }
        h.publicWrapsNone(f);
    }

    function test_selfCheck_refusesAnyNonZeroPlace() public {
        for (uint256 i; i < 6; ++i) {
            OpenFactory one = OpenFactory(address(new PublicWrapsOne(i)));
            vm.expectRevert(bytes("PWR-0016: a fresh factory's publicWraps answers six zeros"));
            h.publicWrapsNone(one);
        }
    }
}

/// A kind 3 / 5 candidate that answers both hooks.
contract BothHooks {
    function publicWrapGas() external pure returns (uint256) {
        return 1;
    }

    function publicWrapConfig(address, uint8) external pure returns (bytes memory) {
        return hex"01";
    }
}

/// A factory stand-in with the entry (six zeros) whose `deployTokenImplementation` admits its admin only, as the
/// factory's own gate does without an approval.
contract AdminOnlyFactory {
    address internal immutable admin;
    address internal immutable hooks = address(new BothHooks());

    constructor(address admin_) {
        admin = admin_;
    }

    function publicWraps(address) external pure returns (address[6] memory) {}

    function chainUid() external pure returns (bytes32) {
        return keccak256("stand-in");
    }

    function deployTokenImplementation(uint8, uint64, uint16, bytes calldata, bytes calldata, bytes32)
        external
        view
        returns (address)
    {
        require(msg.sender == admin, "not the admin");
        return hooks;
    }
}

/// Public wraps B7 (found on anvil): `_requireWrapHooks` under a broadcast deploys in its snapshot as the broadcast's
/// sender. The prank went to `f.chainUid()`, an argument of the deploy, so every `DEPLOY_ZETHER` deploy on a chain
/// reverted `ReleaseNotApproved` (the script's own address, not the admin). **UNAUDITED.**
contract PublicWrapsDeployHookCheckTest is Test {
    function test_requireWrapHooks_deploysAsTheBroadcastSender() public {
        DeployHarness h = new DeployHarness();
        address adm = makeAddr("admin");
        OpenFactory f = OpenFactory(address(new AdminOnlyFactory(adm)));
        h.requireWrapHooksAs(adm, f, IOpenFactory.TokenKind.WRAPPED_ZETHER, "", "");
        h.requireWrapHooksAs(adm, f, IOpenFactory.TokenKind.WRAPPED_PQZ, "", "");
        // the control: the stand-in refuses any other sender
        vm.expectRevert(bytes("not the admin"));
        h.requireWrapHooksAs(makeAddr("other"), f, IOpenFactory.TokenKind.WRAPPED_ZETHER, "", "");
    }
}

/// A candidate with neither hook.
contract NoHooks {}

/// `AdminOnlyFactory` whose candidate answers no hook.
contract HooklessFactory {
    address internal immutable impl = address(new NoHooks());

    function publicWraps(address) external pure returns (address[6] memory) {}

    /// No release yet: the next version of a PQZ kind is 1.
    function latestVersion(IOpenFactory.TokenKind) external pure returns (uint64) {}

    function chainUid() external pure returns (bytes32) {
        return keccak256("stand-in");
    }

    function deployTokenImplementation(uint8, uint64, uint16, bytes calldata, bytes calldata, bytes32)
        external
        view
        returns (address)
    {
        return impl;
    }
}

/// Review D-2 / Codex G-7 (PWR-0016, plan B6): the deploy's release of a kind 3 / 5 candidate without the hooks, on a
/// factory with the entry, reverts `PUBLISH_WRAP_HOOKLESS` through `_release` itself under a broadcast, before the
/// release is sent; the hook candidate, the control, is released. **UNAUDITED.**
contract PublicWrapsDeployReleaseTest is Test {
    function test_release_refusesAHooklessWrapCandidate() public {
        DeployHarness h = new DeployHarness();
        address adm = makeAddr("admin");
        string memory why =
            string.concat(PublishGuard.WRAP_HOOKLESS, ": ", PublishGuard.remedy(PublishGuard.WRAP_HOOKLESS));
        OpenFactory bare = OpenFactory(address(new HooklessFactory()));
        for (uint8 k = 3; k <= 5; k += 2) {
            vm.expectRevert(bytes(why));
            h.releaseAs(adm, bare, IOpenFactory.TokenKind(k), "WrappedZetherToken", "", "");
            vm.stopBroadcast(); // the refusal reverts inside the broadcast `releaseAs` opened
        }
        OpenFactory f = OpenFactory(address(new AdminOnlyFactory(adm)));
        assertTrue(
            h.releaseAs(adm, f, IOpenFactory.TokenKind.WRAPPED_ZETHER, "WrappedZetherToken", "", "") != address(0)
        );
    }
}

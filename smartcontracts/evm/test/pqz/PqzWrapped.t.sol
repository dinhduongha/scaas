// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {sizeBaseline} from "../../script/SizeBaseline.sol";
import {EnvKit} from "../helpers/EnvKit.sol";
import {NormalPqzToken} from "../../src/pqz/NormalPqzToken.sol";

import {noVerdict} from "./helpers/PqzVerdicts.sol";
import {console2, Vm} from "forge-std/Test.sol";
import {IWrappedToken} from "../../src/metatx/IWrappedToken.sol";
import {IConfidentialWrappedToken} from "../../src/confidential/IConfidentialToken.sol";
import {PqzFixture} from "./helpers/PqzFixture.sol";
import {MockERC20} from "../helpers/Mocks.sol";
import {WrappedPqzToken} from "../../src/pqz/WrappedPqzToken.sol";
import {PqzLayer} from "../../src/pqz/PqzLayer.sol";
import {PqzCore} from "../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../src/pqz/PqzCt.sol";
import {IPqzToken} from "../../src/pqz/IPqzToken.sol";
import {GovernanceLib} from "../../src/governance/GovernanceLib.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {TokenStore} from "../../src/metatx/TokenStore.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {IMetaTx} from "../../src/metatx/IMetaTx.sol";
import {HookLeg} from "../zether/ZetherWrapped.t.sol";
import {Catalogue, pqzEnv} from "../helpers/Catalogue.sol";

/// `WRAPPED_PQZ` (P6g plan Task 6): a leg's underlying straight into a TRIVIAL pending entry (plan 5h D18) and a burn straight out to a
/// leg, the direct binding of the leg and `minOut` (D12), the reserve invariant.
contract PqzWrappedTest is PqzFixture {
    MockERC20 internal usd;
    WrappedPqzToken internal w;

    function setUp() public {
        _stack();
        Catalogue.release(
            factory,
            IOpenFactory.TokenKind.WRAPPED_PQZ,
            1,
            pqzEnv(address(factory), PQZ_UID_(), address(reg), address(pqv)),
            type(WrappedPqzToken).creationCode
        );
        usd = new MockERC20("USD", "USD", 6);
        IFactoryToken.TokenConfig memory c = _cfg(uint256(1) << 40);
        c.features = (1 << GovernanceBits.PAYABLE);
        c.lockedFeatures = 0; // the fixture locks MINTABLE for its minter (B-06); this token has neither
        c.roles.minter = 0;
        c.legs = new IFactoryToken.Leg[](1);
        c.legs[0] = IFactoryToken.Leg(address(usd), 1, 1);
        w = WrappedPqzToken(payable(factory.createToken(IOpenFactory.TokenKind.WRAPPED_PQZ, 1, abi.encode(c), "w")));
        tok = NormalPqzToken(address(w));
    }

    function PQZ_UID_() internal pure returns (bytes32) {
        return 0x24e43dcbfc9624b23bf89409acd104d6e5671e2c41d8c192373d65519321c464;
    }

    function test_wrapShieldAndUnshieldUnwrap() public {
        assertEq(w.kind(), 5);
        usd.mint(address(this), 1_000 * SCALE + 1);
        usd.approve(address(w), type(uint256).max);
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.AmountNotScaled.selector, SCALE + 1, SCALE));
        w.mtxWrapShield(address(usd), SCALE + 1, alice);
        uint256 g = gasleft();
        w.mtxWrapShield(address(usd), 1_000 * SCALE, alice);
        console2.log("mtxWrapShield gas", g - gasleft());
        assertEq((w.pqzPending(alice, 0, 0) >> 96) & type(uint64).max, 1_000, "the same TRIVIAL entry as a shield");
        assertEq(w.totalSupply(), 1_000 * SCALE, "minted to SHIELD_POOL (D19)");
        assertEq(w.totalShielded(), 1_000);
        assertEq(usd.balanceOf(address(w)), 1_000 * SCALE);

        bytes memory nb = _blob(21, PqzCt.CT);
        bytes memory pl = bytes.concat(abi.encode(uint256(1), block.number + 5, uint256(0), alice, bytes32(0)), nb);
        IConfidentialWrappedToken.Unwrap memory x = IConfidentialWrappedToken.Unwrap(
            address(usd), bytes32(uint256(uint160(address(0xD00D)))), 400, 400 * SCALE
        );
        bytes memory st = w.unshieldUnwrapStatement(_bs(pl), x, 0);
        assertEq(bytes32(_cut(st, 544, 32)), w.unwrapBinding(address(usd), 400 * SCALE), "direct: leg and minOut bound");
        assertEq(uint256(bytes32(_cut(st, 288, 32))), 400);
        vm.expectCall(PQZ, abi.encodePacked(uint8(2), uint32(ST_BURN), st, hex"c0de"));
        g = gasleft();
        w.mtxUnshieldUnwrap(_bs(pl), x, hex"c0de", _pqAuth(), "", noVerdict());
        console2.log("mtxUnshieldUnwrap (mocked proof) gas", g - gasleft());
        assertEq(usd.balanceOf(address(0xD00D)), 400 * SCALE);
        assertEq(w.totalShielded(), 600);
        // round 3zc (CTR-GOV-0030): the shield-wrap counted, the unshield-unwrap's burn left the counter (a pure wrap)
        assertEq(IWrappedToken(address(w)).totalWrapped(), w.totalSupply(), "the counter is the supply");
        assertEq(IWrappedToken(address(w)).totalWrapped(), 600 * SCALE);
        assertGe(usd.balanceOf(address(w)), w.totalSupply(), "reserve invariant (the pool is in totalSupply)");
        // minOut above the quote
        pl = bytes.concat(abi.encode(uint256(1), block.number + 5, uint256(0), alice, bytes32(0)), _blob(22, PqzCt.CT));
        x = IConfidentialWrappedToken.Unwrap(
            address(usd), bytes32(uint256(uint160(address(0xD00D)))), 10, 10 * SCALE + 1
        );
        vm.expectRevert();
        w.mtxUnshieldUnwrap(_bs(pl), x, hex"c0de", _pqAuth(), "", noVerdict());
        // an unknown leg
        x = IConfidentialWrappedToken.Unwrap(address(0xBAD), bytes32(uint256(uint160(address(0xD00D)))), 10, 0);
        vm.expectRevert();
        w.mtxUnshieldUnwrap(_bs(pl), x, hex"c0de", _pqAuth(), "", noVerdict());
    }

    /// W-Q(f) / CTR-MTX-0018: the kind's restated `disableFeature` and `executeRate` carry the guard too; a hook leg that
    /// calls either mid-pull gets `Reentrancy` (before 5g: the entry's own refusal).
    function test_reentryIntoTheRestatedAdminEntriesRefused() public {
        HookLeg hook = new HookLeg();
        IFactoryToken.TokenConfig memory c = _cfg(uint256(1) << 40);
        c.features = (1 << GovernanceBits.PAYABLE);
        c.lockedFeatures = 0; // the fixture locks MINTABLE for its minter (B-06); this token has neither
        c.roles.minter = 0;
        c.legs = new IFactoryToken.Leg[](1);
        c.legs[0] = IFactoryToken.Leg(address(hook), 1, 1);
        WrappedPqzToken z =
            WrappedPqzToken(payable(factory.createToken(IOpenFactory.TokenKind.WRAPPED_PQZ, 1, abi.encode(c), "hook")));
        hook.mint(address(this), SCALE);
        hook.approve(address(z), SCALE);
        bytes[2] memory calls = [
            abi.encodeCall(z.disableFeature, (GovernanceBits.RATE_ADJUSTABLE, EnvKit.codeUidOf(address(z)))),
            abi.encodeCall(z.executeRate, (EnvKit.codeUidOf(address(z))))
        ];
        for (uint256 i; i < 2; ++i) {
            hook.arm(address(z), calls[i]);
            vm.expectRevert(IMetaTx.Reentrancy.selector);
            z.mtxWrapShield(address(hook), SCALE, alice);
        }
    }

    function test_publicWrapThenShield() public {
        usd.mint(address(this), 50 * SCALE);
        usd.approve(address(w), type(uint256).max);
        w.wrap(address(usd), 50 * SCALE);
        w.mtxShield(bob, 20);
        assertEq(w.totalSupply(), 50 * SCALE, "the shield moved 20 to the pool");
        assertEq(w.totalShielded(), 20);
        // burn through mtxUnshield moves public units out of the pool (supply unchanged)
        bytes memory pl =
            bytes.concat(abi.encode(uint256(1), block.number + 5, uint256(0), bob, bytes32(0)), _blob(23, PqzCt.CT));
        w.mtxUnshield(_bs(pl), 5, bytes32(uint256(uint160(address(this)))), hex"c0de", _pqAuth(), "", noVerdict());
        assertEq(w.totalSupply(), 50 * SCALE);
        assertEq(w.balanceOf(address(this)), 35 * SCALE);
        assertEq(usd.balanceOf(address(w)), w.totalSupply());
    }

    /// The largest implementation (`WrappedPqzToken`, plan 5g-Z) fits one transaction's regular-gas cap as `deploy.sh`
    /// sends a deploy (gas limit = forge's estimate × `--gas-estimate-multiplier 105`; forge's estimate ran ~1.05× the
    /// measured CREATE2 + intrinsic + calldata, ZetherDeploy.t; Osaka: the limit itself, ×1.30 did not fit). Init code over EIP-3860's 49,152
    /// fits 22779 / anvil (131,072 with `--code-size-limit 65536`).
    /// Plan 5g-Z2: measured through `OpenFactory.deployTokenImplementation` itself (the env appended, the release's checks),
    /// as the registrar's transaction: intrinsic + calldata + the call.
    function test_largestImplementationFitsOneOsakaTx() public {
        bytes memory code = type(WrappedPqzToken).creationCode;
        bytes memory args = Catalogue.argsOn(factory, IOpenFactory.TokenKind.WRAPPED_PQZ, 1, ""); // T66b: env 1's modules
        // PWR-0016 (pqz-pool L2 Task 24b): the release deploys under the complete schedule, the fixture's tokens after it not
        Catalogue.PoolSchedule memory was = Catalogue.poolScheduleOn();
        vm.prank(registrar);
        address a = factory.deployTokenImplementation(
            IOpenFactory.TokenKind.WRAPPED_PQZ, 2, 1, code, args, EnvKit.uidOf(address(factory))
        );
        // F185: the call is its own transaction (`isolate`); under Amsterdam EIP-7825's 2^24 caps the REGULAR gas, which
        // `lastCallGas` reports with the intrinsic and the calldata (or the EIP-7976 floor), and EIP-8037 state gas (the
        // 64 KiB of code, the new slots) comes apart: it needs a limit above 2^24, which a transaction may have.
        Vm.Gas memory vg = vm.lastCallGas();
        Catalogue.poolScheduleOff(was);
        uint256 txGas = vg.gasTotalUsed;
        emit log_named_uint(
            "WrappedPqzToken deployTokenImplementation state gas (EIP-8037)", uint256(int256(vg.gasStateUsed))
        );
        uint256 init = code.length + abi.encode(address(factory), args).length; // chain-neutral: no env appended
        emit log_named_uint("WrappedPqzToken init code bytes (with the factory's append)", init);
        emit log_named_uint("WrappedPqzToken runtime bytes", a.code.length);
        emit log_named_uint("WrappedPqzToken deployTokenImplementation tx gas", txGas);
        // T66b (controller 2026-11-09: a migration, old -> new): the face's init code fell from 63,531 B (+ the factory's
        // append; d142b57c) to 28,126 B, under EIP-3860's 49,152: the largest implementation fits every chain now
        assertLe(init, 49_152, "T66b: within EIP-3860");
        assertLe(init, 131_072);
        assertLt(txGas * 105 * 105 / 10_000, 1 << 24, "regular gas fits EIP-7825 with --gas-estimate-multiplier 105");
        // C5-1: regular + state gas against the block gas limit NET-EVM-0006 / the deploy gate require for this release
        // controller call 21 (owner 2026-12-13): the baseline row is the release build's (via-IR face, 18,133 B), which
        // the deploy sends and its gate prices; this suite deploys the default (legacy) build of the same source, so its
        // budget is the gate's formula over the runtime it deployed (was the row: 44,520,706 < 44,584,378 measured)
        uint256 need = a.code.length * 1530 + (1 << 24);
        assertLe(sizeBaseline("WrappedPqzToken"), a.code.length, "the release build is no larger than the default one");
        emit log_named_uint("WrappedPqzToken release block gas limit needed (NET-EVM-06)", need);
        assertLe(txGas + uint256(int256(vg.gasStateUsed)), need, "regular + state gas fits the deploy gate's budget");
    }
}

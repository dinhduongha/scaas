// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {kindArgs} from "../../script/KindModules.sol";
import {RelayFeeRouter} from "../../src/metatx/RelayFeeRouter.sol";
import {NormalToken} from "../../src/metatx/NormalToken.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {UARegistry} from "../../src/ua/UARegistry.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {EnvKit} from "../helpers/EnvKit.sol";
import {nid} from "../helpers/Ids.sol";
import {normalInit} from "../v2/helpers/V2Fixture.sol";
import {PQZ_UID} from "../pqz/helpers/PqzRegistryBase.sol";
import {PublicWrapsBase} from "../v2/PublicWraps.t.sol";
import {domainOf} from "./NamedEntry.t.sol";

/// Public wraps spec section 10 "Relay" (plan Task A4; PWR-0014, CTR-MTX-0027): `createPublicWraps` as the inner call of
/// the built `RelayFeeRouter.relay`, on the stub release (reserve `R`) of test/v2/PublicWraps.t.sol. The fee token is a
/// `NORMAL` clone; the payer alice signs `UARelayFee` with her own key (a native id), open mode (`payee` = the router), so
/// the fee reaches the relayer. `relay` runs the inner call first and charges the fee after it: a reverting inner call
/// moves no fee. UNAUDITED.
contract PublicWrapsRelayTest is PublicWrapsBase {
    uint256 internal constant ALICE_PK = 0xA11CE;
    address internal constant REL = address(0xBEEF);
    uint256 internal constant FEE = 25;
    uint256 internal constant RF_LANE = 2;
    bytes32 internal constant UA_RELAY_FEE = keccak256(
        "UARelayFee(bytes32 from,address target,bytes32 callDataHash,bytes32 payee,uint256 value,uint256 batch,uint256 nonce,uint256 validUntil,address relayer)"
    );

    RelayFeeRouter internal router;
    NormalToken internal tok;
    address internal alice = vm.addr(ALICE_PK);
    address internal u;

    function setUp() public {
        vm.chainId(22779);
        vm.warp(1_800_000_000);
        _factory(0);
        _std(WZ, 1);
        u = _u(18);
        UARegistry reg = new UARegistry(
            PQZ_UID, address(0), false, 12_000_000, 1 << 24, address(0), true, new UARegistry.KindConfig[](0)
        );
        tok = NormalToken(
            EnvKit.clone(
                address(new NormalToken(address(this), kindArgs(0, address(this), ""))),
                EnvKit.env(PQZ_UID, address(reg), address(0), false)
            )
        );
        tok.initialize(
            nid(address(this)), 1, abi.encode(normalInit("Points", "PTS", 6, 1_000_000, alice, address(this)))
        );
        router = new RelayFeeRouter();
    }

    function _cd() internal view returns (bytes memory) {
        return abi.encodeCall(IOpenFactory.createPublicWraps, (u, ZETHER));
    }

    /// alice's `UARelayFee` signature of `value` for the entry's call at `nonce`, valid until `vu` (relayer = the router).
    function _auth(uint256 value, uint256 nonce, uint256 vu) internal view returns (IUARegistry.UASig memory auth) {
        bytes32 h = keccak256(
            abi.encode(
                UA_RELAY_FEE,
                MetaTxLib.pad(alice),
                address(f),
                keccak256(_cd()),
                MetaTxLib.pad(address(router)),
                value,
                RF_LANE,
                nonce,
                vu,
                address(router)
            )
        );
        (uint8 v, bytes32 r, bytes32 s) =
            vm.sign(ALICE_PK, keccak256(abi.encodePacked(hex"1901", domainOf(address(tok)), h)));
        auth.signature = abi.encodePacked(r, s, v);
    }

    /// The relay's calldata: alice pays `value` at her lane's next nonce, open mode (`payee` = the router).
    function _relayData(uint256 value) internal view returns (bytes memory) {
        uint256 nonce = tok.mtxNonce(MetaTxLib.pad(alice), RF_LANE);
        uint256 vu = block.timestamp + 300;
        return abi.encodeCall(
            RelayFeeRouter.relay,
            (
                address(f),
                _cd(),
                address(tok),
                MetaTxLib.pad(alice),
                MetaTxLib.pad(address(router)),
                value,
                RF_LANE,
                nonce,
                vu,
                _auth(value, nonce, vu)
            )
        );
    }

    function _send(bytes memory data, uint256 g) internal returns (bool ok, bytes memory ret) {
        vm.prank(REL);
        (ok, ret) = address(router).call{gas: g}(data);
    }

    function _balances() internal view returns (uint256, uint256) {
        return (tok.balanceOf(alice), tok.balanceOf(REL));
    }

    function _threeMade() internal view {
        address[6] memory w = f.publicWraps(u);
        address[3] memory e = _three(u, WZ);
        for (uint256 i; i < 3; ++i) {
            assertEq(w[i], e[i], "a wrap of the relay");
        }
    }

    /// A relay with a fee creates the three and pays the fee once, to the relayer.
    function test_relay_createsAndPaysOnce() public {
        (uint256 a0, uint256 r0) = _balances();
        (bool ok, bytes memory ret) = _send(_relayData(FEE), AMPLE);
        assertTrue(ok, _why(ret));
        _threeMade();
        (uint256 a1, uint256 r1) = _balances();
        assertEq(a0 - a1, FEE, "the payer paid once");
        assertEq(r1 - r0, FEE, "the relayer got it");
    }

    /// The same signed relay replayed reverts as a whole, `PublicWrapsComplete` inside (the inner call runs first), and
    /// moves no fee.
    function test_relay_identicalReplay_completeNoFee() public {
        bytes memory data = _relayData(FEE);
        (bool ok, bytes memory ret) = _send(data, AMPLE);
        assertTrue(ok, _why(ret));
        (uint256 a0, uint256 r0) = _balances();
        (ok, ret) = _send(data, AMPLE);
        assertFalse(ok, "the replay");
        assertEq(ret, _complete(), "PublicWrapsComplete inside");
        (uint256 a1, uint256 r1) = _balances();
        assertEq(a1, a0, "no fee from the payer");
        assertEq(r1, r0, "no fee to the relayer");
    }

    /// A new signature after completion reverts as a whole, `PublicWrapsComplete` inside, and moves no fee. With the
    /// entry returning instead (spec M41) this relay pays a second fee: the test that can fail.
    function test_relay_newSignatureAfterCompletion_completeNoFee() public {
        (bool ok, bytes memory ret) = _send(_relayData(FEE), AMPLE);
        assertTrue(ok, _why(ret));
        (uint256 a0, uint256 r0) = _balances();
        (ok, ret) = _send(_relayData(FEE), AMPLE);
        assertFalse(ok, "a new signature after completion");
        assertEq(ret, _complete(), "PublicWrapsComplete inside");
        (uint256 a1, uint256 r1) = _balances();
        assertEq(a1, a0, "no fee from the payer");
        assertEq(r1, r0, "no fee to the relayer");
    }

    /// A relay given gas under the reserve reverts as a whole, `PublicWrapGasLow` inside, and moves no fee; the same
    /// signed relay at ample gas then runs (control).
    function test_relay_underTheReserve_gasLowNoFee() public {
        bytes memory data = _relayData(FEE);
        (uint256 a0, uint256 r0) = _balances();
        (bool ok, bytes memory ret) = _send(data, 2_000_000);
        assertFalse(ok, "under the reserve");
        assertEq(ret, abi.encodeWithSelector(IOpenFactory.PublicWrapGasLow.selector, R), "PublicWrapGasLow inside");
        (uint256 a1, uint256 r1) = _balances();
        assertEq(a1, a0, "no fee from the payer");
        assertEq(r1, r0, "no fee to the relayer");
        for (uint256 i; i < 6; ++i) {
            assertEq(f.publicWraps(u)[i], address(0), "nothing created");
        }
        (ok, ret) = _send(data, AMPLE);
        assertTrue(ok, _why(ret));
        _threeMade();
    }

    /// A fee of 0 is accepted by the contract: the wraps are created, nothing moves.
    function test_relay_feeZero() public {
        (uint256 a0, uint256 r0) = _balances();
        (bool ok, bytes memory ret) = _send(_relayData(0), AMPLE);
        assertTrue(ok, _why(ret));
        _threeMade();
        (uint256 a1, uint256 r1) = _balances();
        assertEq(a1, a0, "nothing from the payer");
        assertEq(r1, r0, "nothing to the relayer");
    }
}

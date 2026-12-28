// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {console} from "forge-std/Script.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {MetaTxLib} from "../src/common/MetaTxLib.sol";
import {IOpenFactory} from "../src/factory/IOpenFactory.sol";
import {IWrappedToken} from "../src/metatx/IWrappedToken.sol";
import {IUARegistry} from "../src/ua/IUARegistry.sol";
import {UAKinds} from "../src/ua/UAKinds.sol";
import {WrappedZetherToken} from "../src/zether/WrappedZetherToken.sol";
import {IZetherPool} from "../src/zether/pool/IZetherPool.sol";
import {ZetherPoolTypes} from "../src/zether/pool/ZetherPoolTypes.sol";
import {MockERC20} from "../test/helpers/Mocks.sol";
import {ZetherKeys} from "../test/zether/helpers/ZetherKeys.sol";
import {ZetherE2E} from "./ZetherE2E.s.sol";

/// @title Public wraps plan B6's first item on a local chain (review E-2), kind 3 (`scripts/e2e-public-wraps.sh`), on a chain
///        deployed with `DEPLOY_ZETHER=1`; the helpers and the real provers of `ZetherE2E` (`--ffi`). **UNAUDITED**.
/// @notice `wraps()` (broadcast): (1) test 13's reference creation over the release keys: `createPublicWraps` of a
///         0-decimal ERC-20 named "USD" / "USDC", one place, its regular / state split read after by `gasSplit`; (2) on
///         the d = 2 public wrap of a 6-decimal ERC-20 (rate `10^4`), created by `createPublicWraps` here: wrap `K`, shield
///         `K` to alice, roll-over, alice's hidden pool deposit `V`, a stranger's `rescue(U)` moves 0 (the wrap's and
///         `rescueTo`'s underlying balances unchanged), the note withdrawn whole to the deployer (`PUBLIC` leg), alice's
///         remaining `K − V` unshielded to the deployer, then `unwrap(U, K)` pays `K · 10^4` in full; each step checked
///         by decryption or balance. Mutant `PW-B6-1` (the leg's `reserve` not raised on wrap) is killed by the rescue.
contract PublicWrapsE2E is ZetherE2E {
    using stdJson for string;

    uint256 internal constant K = 5000; // wrapped units (2 decimals)
    uint64 internal constant V = 1000; // the pool note
    uint256 internal constant RATE = 1e4; // 10^(D - d), D = 6, d = 2
    uint256 internal constant RHO = 0xb6e1;
    uint256 internal constant STRANGER_PK = uint256(keccak256("scaas.e2e.public-wraps.stranger"));
    uint256 internal constant ONE_CREATION = 9_500_000; // over one reserve (7,866,000), under two

    function wraps() external {
        uint256 pk = vm.envUint("PRIVATE_KEY");
        (me, pk_) = (vm.addr(pk), pk);
        _load();
        _poolProofsInit(cli);
        vm.startBroadcast(pk);
        _register();
        MockERC20 ref = new MockERC20("USD", "USDC", 0);
        address[3] memory r = fac.createPublicWraps{gas: ONE_CREATION}(address(ref), IOpenFactory.PublicWrapKind.ZETHER);
        require(r[0] != address(0) && r[1] == address(0) && r[2] == address(0), "test 13: one place");
        console.log(string.concat("ok    test 13 reference creation (D = 0): ", vm.toString(r[0])));
        address pw = _wrapOfD2();
        _poolPath(pw);
        vm.stopBroadcast();
        _poolProofsDone();
        console.log("e2e-public-wraps: PW-B6-1 path passed");
    }

    /// The d = 2 public wrap of a 6-decimal ERC-20: two calls of one creation each (d = 0, then d = 2).
    function _wrapOfD2() internal returns (address pw) {
        MockERC20 m = new MockERC20("E2E USD", "eUSD", 6);
        und = address(m);
        m.mint(me, K * RATE);
        fac.createPublicWraps{gas: ONE_CREATION}(und, IOpenFactory.PublicWrapKind.ZETHER);
        pw = fac.createPublicWraps{gas: ONE_CREATION}(und, IOpenFactory.PublicWrapKind.ZETHER)[1];
        require(pw != address(0) && IZetherPool(pw).poolOn(), "the d = 2 public wrap, its pool on");
        (uint96 num, uint96 den,,,,) = IWrappedToken(pw).legOf(und);
        require(num == 1 && den == RATE, "the d = 2 rate");
        console.log(string.concat("ok    d = 2 public wrap ", vm.toString(pw), ", pool on, rate 1 : 10^4"));
    }

    function _poolPath(address pw) internal {
        IERC20(und).approve(pw, K * RATE);
        IWrappedToken(pw).wrap(und, K * RATE);
        require(IERC20(pw).balanceOf(me) == K, "wrap: K minted");
        (,, uint256 reserve,,,) = IWrappedToken(pw).legOf(und);
        console.log(
            string.concat(
                "ok    wrap ", vm.toString(K * RATE), " -> ", vm.toString(K), ", reserve ", vm.toString(reserve)
            )
        );
        WrappedZetherToken(payable(pw)).mtxShield(uas[0], K);
        WrappedZetherToken(payable(pw)).mtxRollOver(uas[0], 1);
        _expect(pw, 0, K, 0, "shield K to alice + roll-over");
        uint64 vub = uint64(block.number + 100_000);
        bytes32 label = _hidden(pw, vub);
        _strangerRescue(pw);
        _withdrawWhole(pw, label, vub);
        _unshieldRest(pw);
        uint256 before = IERC20(und).balanceOf(me);
        (uint256 out,) = WrappedZetherToken(payable(pw)).unwrap(und, K, me, K * RATE);
        require(out == K * RATE && IERC20(und).balanceOf(me) == before + K * RATE, "unwrap: K * 10^4 in full");
        require(IERC20(und).balanceOf(pw) == 0 && IERC20(pw).totalSupply() == 0, "unwrap: nothing left");
        console.log(string.concat("ok    unwrap ", vm.toString(K), " paid ", vm.toString(out), " in full"));
    }

    function _hidden(address pw, uint64 vub) internal returns (bytes32 label) {
        HiddenCall memory k = _proveHidden(HiddenIn(pw, xs[0], uas[0], K, V, _right(RHO), vub, false));
        IUARegistry.UASig memory auth;
        auth.signature = ZetherKeys.schnorr(
            xs[0],
            reg.uaMessage(UAKinds.ZETHER_BLS12381, ZetherPoolTypes.PURPOSE_ZETHER_POOL, _hiddenSigned(pw, k)),
            true
        );
        label = IZetherPool(pw)
            .mtxPoolDepositHidden(k.m, k.transferProof, k.leaf, k.sigma, k.depositProof, k.delivery, vub, auth);
        require(label == k.label, "hidden deposit: label");
        _expect(pw, 0, K - V, 0, "hidden deposit V (release key 18): alice");
    }

    /// PW-B6-1: anyone may call `rescue` on a public wrap; with the pool holding value it moves nothing.
    function _strangerRescue(address pw) internal {
        address stranger = vm.addr(STRANGER_PK);
        payable(stranger).transfer(1 ether);
        address to = WrappedZetherToken(payable(pw)).rescueTo();
        (uint256 inPw, uint256 inTo) = (IERC20(und).balanceOf(pw), IERC20(und).balanceOf(to));
        vm.stopBroadcast();
        vm.startBroadcast(STRANGER_PK);
        WrappedZetherToken(payable(pw)).rescue(und);
        vm.stopBroadcast();
        vm.startBroadcast(pk_);
        require(
            IERC20(und).balanceOf(pw) == inPw && IERC20(und).balanceOf(to) == inTo,
            "PW-B6-1: the stranger's rescue moved value"
        );
        console.log(string.concat("ok    a stranger's rescue(U) moved 0 (wrap holds ", vm.toString(inPw), ")"));
    }

    function _withdrawWhole(address pw, bytes32 label, uint64 vub) internal {
        WithdrawIn memory w; // circuit 0 (LINEAGE), leaf 0, the PUBLIC leg to the deployer, no relayer
        (w.t, w.label, w.v, w.rho, w.leg) = (pw, label, V, RHO, ZetherPoolTypes.LEG_PUBLIC);
        (w.recipient, w.amount, w.vub) = (MetaTxLib.pad(me), V, vub);
        (ZetherPoolTypes.ZetherPoolWithdraw memory f, bytes memory proof,) = _proveWithdraw(w, "");
        uint256 pub = IERC20(pw).balanceOf(me);
        (bool ok,) = pw.call(_withdrawCall(f, proof));
        require(ok, "withdraw reverted");
        require(IERC20(pw).balanceOf(me) == pub + V, "withdraw: V public to the deployer");
        console.log(string.concat("ok    pool withdraw ", vm.toString(V), " (release key 0) to the deployer"));
    }

    function _unshieldRest(address pw) internal {
        uint256 pub = IERC20(pw).balanceOf(me);
        string memory out = _cli(
            "proveBurn",
            _req(pw, K - V, string.concat(',"amount":', vm.toString(K - V), ",", _q("recipient", vm.toString(me))))
        );
        (bool ok,) = pw.call(out.readBytes(".directCalldata"));
        require(ok, "unshield reverted");
        require(IERC20(pw).balanceOf(me) == pub + K - V, "unshield: public balance");
        _expect(pw, 0, 0, 0, "unshield K - V to the deployer");
    }
}

// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PayMetaKit} from "../helpers/PayMetaKit.sol";
import {UACall} from "./UACall.sol";
import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {UARegistry} from "../../src/ua/UARegistry.sol";
import {NormalToken} from "../../src/metatx/NormalToken.sol";
import {WrappedToken} from "../../src/metatx/WrappedToken.sol";
import {MetaTokenBase} from "../../src/metatx/MetaTokenBase.sol";
import {IUALedger} from "../../src/metatx/IUALedger.sol";
import {MockERC20} from "../helpers/Mocks.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {FeeMode} from "../../src/common/FeePolicy.sol";
import {UALedgerBase} from "./UALedgerBase.sol";
import {EnvKit} from "../helpers/EnvKit.sol";

/// Random mixes of native moves, mints, burns, `transferToUA`, the UA transfer entries (`mtxExecuteTransfer`, the named
/// `mtxTransfer` / `mtxTransferWithFee`, `mtxBatchTransfer`; any side native or derived, with or without a fee) on the NORMAL
/// clone and on the 1:1 WRAPPED clone `wrp`, plus wrap, wrap→UA and the burn under a derived UA (`unwrap` through
/// `mtxExecute` or the named `mtxUnwrap`, optionally with a fee after the self-call), and the `UA_POOL` `transferFrom` refusal.
/// UA-5a (CTR-UA-0028, CTR-UA-0026, CTR-MTX-0005): `wrapToUA` on `wrp` and on the native-leg `wrpN`, `mintToUA`,
/// `payWithFeeToUA`, `burn` under a derived UA, wraps of the ledger-leg `wrpL` (leg `tok` at 3/2, wrapped by this
/// handler, a contract; `wrap` or `wrapToUA`), `unwrapToUA` from `wrpL` (direct by a native, or under `uaExecute` by a
/// UA), `mtxPayWithPayeeFee`. On `wrpL` the handler checks minted ⌊a·n/d⌋, out ⌊w·d/n⌋, burned ⌈out·n/d⌉ and the reserve
/// against the balances per call.
/// After every call the handler replays the tokens' `Transfer` logs per native holder and `UATransfer` logs per
/// derived id, and checks `UATransfer` is emitted exactly for the moves with a derived side.
contract UALedgerHandler is Test {
    bytes32 internal constant TRANSFER_SIG = keccak256("Transfer(address,address,uint256)");
    bytes32 internal constant UATRANSFER_SIG = keccak256("UATransfer(bytes32,bytes32,uint256)");
    address internal constant RELAYER = address(0xBEEF);
    address internal constant FEE_TO = address(0xFEE);

    NormalToken internal immutable tok;
    NormalToken internal immutable wrp;
    NormalToken internal immutable wrpL;
    NormalToken internal immutable wrpN;
    MockERC20 internal immutable und;
    UARegistry internal immutable reg;
    address internal immutable minter;
    uint256[3] internal pks = [uint256(0xA11CE), 0xB0B, 0xCA401];
    bytes32[2] public uas;
    bytes[2] internal keys;
    uint16[2] internal kinds;
    mapping(address => mapping(address => int256)) public replay; // token => native holder
    mapping(address => mapping(bytes32 => int256)) public uaReplay; // token => derived id
    uint256 internal refs;

    constructor(
        NormalToken tok_,
        WrappedToken wrp_,
        WrappedToken wrpL_,
        WrappedToken wrpN_,
        MockERC20 und_,
        UARegistry reg_,
        address minter_,
        bytes32[2] memory uas_,
        bytes[2] memory keys_,
        uint16[2] memory kinds_
    ) {
        (tok, wrp, wrpL, wrpN, und, reg, minter) =
        (
            tok_,
            NormalToken(address(wrp_)),
            NormalToken(address(wrpL_)),
            NormalToken(address(wrpN_)),
            und_,
            reg_,
            minter_
        );
        (uas, keys, kinds) = (uas_, keys_, kinds_);
        replay[address(tok_)][vm.addr(pks[0])] = int256(tok_.balanceOf(vm.addr(pks[0])));
        vm.recordLogs();
    }

    /// Every native holder of every tracked token: `wrpL` holds `tok` (its reserve), this handler wraps `wrpL`.
    function natives() public view returns (address[8] memory a) {
        a = [
            vm.addr(pks[0]),
            vm.addr(pks[1]),
            vm.addr(pks[2]),
            RELAYER,
            FEE_TO,
            MetaTxLib.UA_POOL,
            address(wrpL),
            address(this)
        ];
    }

    // ----- ops: NORMAL clone -----

    function mint(uint256 who, uint256 amount) external {
        amount = bound(amount, 0, 1e12);
        vm.prank(minter);
        NormalToken(address(tok)).mint(vm.addr(pks[who % 3]), amount, EnvKit.codeUidOf(address(tok)));
        _settle(tok, 0, 1);
    }

    function burn(uint256 who, uint256 amount) external {
        address a = vm.addr(pks[who % 3]);
        amount = bound(amount, 0, tok.balanceOf(a));
        vm.prank(a);
        NormalToken(address(tok)).burn(amount);
        _settle(tok, 0, 1);
    }

    function nativeTransfer(uint256 from, uint256 to, uint256 amount) external {
        address a = vm.addr(pks[from % 3]);
        amount = bound(amount, 0, tok.balanceOf(a));
        vm.prank(a);
        tok.transfer(vm.addr(pks[to % 3]), amount);
        _settle(tok, 0, 1);
    }

    function transferToUA(uint256 from, uint256 ua, uint256 amount) external {
        address a = vm.addr(pks[from % 3]);
        amount = bound(amount, 0, tok.balanceOf(a));
        vm.prank(a);
        tok.transferToUA(uas[ua % 2], amount);
        _settle(tok, 1, 1);
    }

    // ----- ops: WRAPPED clone (1:1, one leg) -----

    function wrapNative(uint256 who, uint256 amount) external {
        address a = vm.addr(pks[who % 3]);
        amount = bound(amount, 1, 1e12); // wrap(0) reverts
        und.mint(a, amount);
        vm.startPrank(a);
        und.approve(address(wrp), amount);
        WrappedToken(address(wrp)).wrap(amount);
        vm.stopPrank();
        _settle(wrp, 0, 1);
    }

    function wrpToUA(uint256 from, uint256 ua, uint256 amount) external {
        address a = vm.addr(pks[from % 3]);
        amount = bound(amount, 0, wrp.balanceOf(a));
        vm.prank(a);
        wrp.transferToUA(uas[ua % 2], amount);
        _settle(wrp, 1, 1);
    }

    /// The burn under a derived UA, `amt` to `recipient`: `unwrap(und, amt, recipient, 0)` as `uaExecute` or `unwrap(amt,
    /// recipient, 0)` as the named `mtxUnwrap` (TS-D14), optionally with a 1 % fee paid after the self-call. `amt + fee` is
    /// bounded to the UA's balance.
    function unwrapUnder(uint256 fromIdx, uint256 amount, bool withFee, bool viaNamed) external {
        bytes32 f = uas[fromIdx % 2];
        uint256 have = wrp.balanceOfUA(f);
        // fee = amt / 100 exactly: amt is a multiple of 100 and `amt + amt / 100 ≤ have`
        amount = bound(amount, 0, have * 100 / 101) / 100 * 100;
        if (amount == 0) return;
        address recipient = vm.addr(pks[1]);
        uint256 fee = withFee ? amount / 100 : 0;
        MetaTxLib.UAMetaTransaction memory m = MetaTxLib.UAMetaTransaction({
            from: f,
            data: abi.encodeWithSignature(
                "unwrap(address,uint256,address,uint256)", address(und), amount, recipient, 0
            ),
            batch: 1,
            nonce: wrp.mtxNonce(f, 1),
            validUntil: block.timestamp + 300,
            mode: MetaTxLib.MODE_RESTRICT_RELAYER,
            relayer: RELAYER,
            fee: 0,
            feeRecipient: address(0)
        });
        if (fee != 0) {
            m.mode |= MetaTxLib.MODE_RESTRICT_FEE_RECIPIENT | MetaTxLib.MODE_FEE_PERCENT;
            (m.fee, m.feeRecipient) = (10_000, FEE_TO);
        }
        if (viaNamed) {
            MetaTxLib.UAEnvelope memory e =
                MetaTxLib.UAEnvelope(f, m.batch, m.nonce, m.validUntil, m.mode, m.relayer, m.fee, m.feeRecipient);
            bytes memory sig = _auth(3 + fromIdx % 2, _unwrapDigest(e, amount, recipient));
            vm.prank(RELAYER);
            WrappedToken(address(wrp)).mtxUnwrap(e, amount, recipient, 0, UACall.auth(f, sig));
        } else {
            bytes memory auth = _auth(3 + fromIdx % 2, wrp.mtxDigest(m));
            vm.prank(RELAYER);
            wrp.mtxExecute(m, UACall.auth(m.from, auth));
        }
        uint256 n = fee != 0 ? 2 : 1; // the burn, and the fee move out of the UA
        _settle(wrp, n, n);
    }

    /// The `UAUnwrap` digest under `wrp`'s domain (ERC-5267), as a wallet computes it; relayer and fee recipient bound.
    function _unwrapDigest(MetaTxLib.UAEnvelope memory e, uint256 wrapped, address recipient)
        internal
        view
        returns (bytes32)
    {
        bytes32 structHash = keccak256(
            bytes.concat(
                abi.encode(
                    keccak256(
                        "UAUnwrap(bytes32 from,uint256 wrapped,address recipient,uint256 minOut,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
                    ),
                    e.from,
                    wrapped,
                    recipient,
                    uint256(0)
                ),
                abi.encode(e.batch, e.nonce, e.validUntil, e.mode, e.relayer, e.fee, e.feeRecipient)
            )
        );
        (, string memory name, string memory version, uint256 chainId, address vc, bytes32 salt,) = wrp.eip712Domain();
        return keccak256(
            abi.encodePacked(
                hex"1901",
                keccak256(
                    abi.encode(
                        keccak256(
                            "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)"
                        ),
                        keccak256(bytes(name)),
                        keccak256(bytes(version)),
                        chainId,
                        vc,
                        salt
                    )
                ),
                structHash
            )
        );
    }

    // ----- ops: UA-5a receivers, the UA allowlist, payee fee -----

    /// `wrapToUA` by a native: on `wrp` (ERC-20 leg) or on `wrpN` (the native coin, `msg.value`).
    function wrapToUA(uint256 who, uint256 ua, uint256 amount, bool nativeLeg) external {
        address a = vm.addr(pks[who % 3]);
        amount = bound(amount, 1, 1e12);
        vm.startPrank(a);
        if (nativeLeg) {
            vm.deal(a, amount);
            WrappedToken(address(wrpN)).wrapToUA{value: amount}(address(0), amount, uas[ua % 2]);
        } else {
            und.mint(a, amount);
            und.approve(address(wrp), amount);
            WrappedToken(address(wrp)).wrapToUA(address(und), amount, uas[ua % 2]);
        }
        vm.stopPrank();
        _settle(nativeLeg ? wrpN : wrp, 1, 1);
    }

    function mintToUA(uint256 ua, uint256 amount) external {
        amount = bound(amount, 0, 1e12);
        vm.prank(minter);
        NormalToken(address(tok)).mintToUA(uas[ua % 2], amount, EnvKit.codeUidOf(address(tok)));
        _settle(tok, 1, 1);
    }

    /// A native pays a UA with an optional FIXED fee of 1 % to `FEE_TO` on top.
    function payWithFeeToUA(uint256 from, uint256 ua, uint256 amount, bool withFee) external {
        address a = vm.addr(pks[from % 3]);
        amount = bound(amount, 0, tok.balanceOf(a) * 100 / 101);
        uint256 fee = withFee ? amount / 100 : 0;
        vm.prank(a);
        tok.payWithFeeToUA(
            uas[ua % 2],
            amount,
            fee != 0 ? FeeMode.FIXED : FeeMode.NONE,
            fee,
            FEE_TO,
            PayMetaKit.ref(keccak256("pay")),
            PayMetaKit.meta(keccak256("pay"))
        );
        _settle(tok, 1, fee != 0 ? 2 : 1);
    }

    /// `burn` under a derived UA (`uaExecute`), optionally with the `AMOUNT(0)` fee of 1 % after the self-call.
    function burnUnderUA(uint256 fromIdx, uint256 amount, bool withFee) external {
        bytes32 f = uas[fromIdx % 2];
        amount = bound(amount, 0, tok.balanceOfUA(f) * 100 / 101) / 100 * 100;
        uint256 fee = withFee ? amount / 100 : 0;
        MetaTxLib.UAMetaTransaction memory m = _uaCall(tok, f, abi.encodeCall(NormalToken.burn, (amount)), fee);
        bytes memory auth = _auth(3 + fromIdx % 2, tok.mtxDigest(m));
        vm.prank(RELAYER);
        tok.mtxExecute(m, UACall.auth(m.from, auth));
        uint256 n = fee != 0 ? 2 : 1;
        _settle(tok, n, n);
    }

    /// `wrpL` units for a native or a UA: this handler (a contract, so it may approve) gets `tok` from the minter, wraps
    /// it and passes the units on (`transfer`, or `transferToUA`), or wraps straight into the UA (`wrapToUA`).
    function wrapLedger(uint256 to, uint256 amount, bool oneStep) external {
        amount = bound(amount, 1, 1e12);
        to %= 5;
        (uint256 n, uint256 d, uint256 r0) = _legL();
        uint256 want = amount * n / d;
        if (want == 0) return; // WrapTooSmall
        vm.prank(minter);
        NormalToken(address(tok)).mint(address(this), amount, EnvKit.codeUidOf(address(tok)));
        tok.approve(address(wrpL), amount);
        uint256 b0 = _balL(to);
        if (to > 2 && oneStep) {
            assertEq(WrappedToken(address(wrpL)).wrapToUA(address(tok), amount, _id(to)), want, "minted");
            _settle2(tok, 0, 2, wrpL, 1, 1);
        } else {
            assertEq(WrappedToken(address(wrpL)).wrap(amount), want, "minted");
            if (to > 2) wrpL.transferToUA(_id(to), want);
            else wrpL.transfer(vm.addr(pks[to]), want);
            _settle2(tok, 0, 2, wrpL, to > 2 ? 1 : 0, 2);
        }
        assertEq(_balL(to) - b0, want, "credited");
        (,, uint256 r1) = _legL();
        assertEq(r1 - r0, amount, "reserve += received");
    }

    /// `wrpL` balance of id index `i` (0–2 a native, 3–4 a UA).
    function _balL(uint256 i) internal view returns (uint256) {
        return i > 2 ? wrpL.balanceOfUA(_id(i)) : wrpL.balanceOf(vm.addr(pks[i]));
    }

    /// `wrpL`'s leg: rate and reserve.
    function _legL() internal view returns (uint256 n, uint256 d, uint256 r) {
        (uint96 n_, uint96 d_, uint256 r_,,,) = WrappedToken(address(wrpL)).legOf(address(tok));
        (n, d, r) = (n_, d_, r_);
    }

    /// Checks one `unwrapToUA` of `wrapped` against the balances: `debited` (burned + fee) off the subject, `out` into
    /// `to` in `tok`, `out` off the reserve.
    function _checkUnwrapToUA(uint256 wrapped, uint256 fee, uint256 debited, uint256 credited, uint256 r0)
        internal
        view
    {
        (uint256 n, uint256 d, uint256 r1) = _legL();
        uint256 out = wrapped * d / n;
        assertEq(credited, out, "out");
        assertEq(debited, (out * n + d - 1) / d + fee, "burned + fee");
        assertEq(r0 - r1, out, "reserve -= out");
    }

    /// `unwrapToUA` from `wrpL` into a UA of `tok`: direct by a native, or under `uaExecute` by a UA (optionally with
    /// the `AMOUNT(1)` fee of 1 %).
    function unwrapToUA(uint256 fromIdx, uint256 toUa, uint256 amount, bool viaUA, bool withFee) external {
        bytes32 to = uas[toUa % 2];
        uint256 c0 = tok.balanceOfUA(to);
        (uint256 rn, uint256 rd, uint256 r0) = _legL();
        if (!viaUA) {
            address a = vm.addr(pks[fromIdx % 3]);
            amount = bound(amount, 0, wrpL.balanceOf(a));
            if (amount * rd / rn == 0) return; // UnwrapTooSmall
            uint256 b0 = wrpL.balanceOf(a);
            vm.prank(a);
            WrappedToken(address(wrpL)).unwrapToUA(address(tok), amount, to, 0);
            _settle2(wrpL, 0, 1, tok, 1, 1);
            _checkUnwrapToUA(amount, 0, b0 - wrpL.balanceOf(a), tok.balanceOfUA(to) - c0, r0);
            return;
        }
        bytes32 f = uas[fromIdx % 2];
        uint256 have = wrpL.balanceOfUA(f);
        amount = bound(amount, 0, have * 100 / 101) / 100 * 100;
        if (amount == 0) return;
        uint256 fee = withFee ? amount / 100 : 0;
        _unwrapToUAUnder(fromIdx, f, to, amount, fee);
        _checkUnwrapToUA(amount, fee, have - wrpL.balanceOfUA(f), tok.balanceOfUA(to) - c0, r0);
    }

    function _unwrapToUAUnder(uint256 fromIdx, bytes32 f, bytes32 to, uint256 amount, uint256 fee) internal {
        MetaTxLib.UAMetaTransaction memory m =
            _uaCall(wrpL, f, abi.encodeCall(WrappedToken.unwrapToUA, (address(tok), amount, to, 0)), fee);
        bytes memory auth = _auth(3 + fromIdx % 2, wrpL.mtxDigest(m));
        vm.prank(RELAYER);
        wrpL.mtxExecute(m, UACall.auth(m.from, auth));
        uint256 n = fee != 0 ? 2 : 1;
        _settle2(wrpL, n, n, tok, 1, 1);
    }

    /// Payee fee on `tok`: payer and payee index 0–2 a native, 3–4 a UA (distinct); the payee pays `fee` (1 … value)
    /// to `FEE_TO` out of the payment.
    function mtxPayWithPayeeFee(uint256 payer, uint256 payee, uint256 amount, uint256 fee) external {
        (payer, payee) = (payer % 5, payee % 5);
        if (payer == payee) return;
        bytes32 p = _id(payer);
        bytes32 q = _id(payee);
        amount = bound(amount, 0, tok.balanceOfUA(p));
        if (amount == 0) return;
        fee = bound(fee, 1, amount);
        bytes32 seed = keccak256(abi.encode("scaas.ua5a.inv", ++refs));
        bytes32 ref = PayMetaKit.ref(seed); // pay-meta-tax T37: the commitment of `PayMetaKit.meta(seed)`
        MetaTxLib.UAMetaTransfer memory x = MetaTxLib.UAMetaTransfer({
            from: p,
            to: q,
            value: amount,
            entryRef: ref,
            batch: tok.payLane(ref),
            nonce: 0,
            validUntil: block.timestamp + 300,
            mode: MetaTxLib.MODE_RESTRICT_RELAYER,
            relayer: RELAYER,
            fee: 0,
            feeRecipient: address(0)
        });
        bytes32 d = tok.mtxTransferDigest(x);
        bytes memory payerAuth = _auth(payer, d);
        bytes memory payeeAuth =
            _sign(payee, UAKinds.PURPOSE_PAYEE_FEE, tok.payeeFeeDigest(x, fee, FEE_TO, block.timestamp));
        vm.prank(RELAYER);
        tok.mtxPayWithPayeeFee(
            x,
            UACall.auth(x.from, payerAuth),
            fee,
            FEE_TO,
            block.timestamp,
            UACall.auth(x.to, payeeAuth),
            PayMetaKit.meta(seed)
        );
        bool pUA = payer > 2;
        bool qUA = payee > 2;
        // the payment (UATransfer iff a derived side, Transfer iff a native side), then the fee from the payee to FEE_TO
        _settle(tok, (pUA || qUA ? 1 : 0) + (qUA ? 1 : 0), (pUA && qUA ? 0 : 1) + 1);
    }

    // ----- ops: UA transfers on either token -----

    /// `from`/`to` index 0–2 a native holder, 3–4 a UA; `withFee` adds a FIXED fee to `FEE_TO` (1 % cap). `seed` picks
    /// the token (NORMAL or `wrp`) and the entry (`mtxExecuteTransfer`, the named form, `mtxBatchTransfer`).
    function mtxTransfer(uint256 from, uint256 to, uint256 amount, bool withFee, uint256 seed) external {
        NormalToken t_ = seed % 2 == 0 ? tok : wrp;
        bytes32 f = _id(from % 5);
        bytes32 t = _id(to % 5);
        uint256 have = t_.balanceOfUA(f);
        MetaTxLib.UAMetaTransfer memory x = MetaTxLib.UAMetaTransfer({
            from: f,
            to: t,
            value: bound(amount, 0, have),
            entryRef: 0,
            batch: 1,
            nonce: t_.mtxNonce(f, 1),
            validUntil: block.timestamp + 300,
            mode: MetaTxLib.MODE_RESTRICT_RELAYER,
            relayer: RELAYER,
            fee: 0,
            feeRecipient: address(0)
        });
        uint256 fee = withFee ? x.value / 100 : 0;
        if (fee != 0 && x.value + fee <= have) {
            x.mode |= MetaTxLib.MODE_RESTRICT_FEE_RECIPIENT | MetaTxLib.MODE_FEE_FIXED;
            (x.fee, x.feeRecipient) = (fee, FEE_TO);
        } else {
            fee = 0;
        }
        bytes memory auth = _auth(from % 5, t_.mtxTransferDigest(x));
        vm.prank(RELAYER);
        _submit(t_, x, auth, (seed / 2) % 3);
        bool fromUA = from % 5 > 2;
        bool toUA = to % 5 > 2;
        uint256 moves = fee != 0 ? 2 : 1;
        // derived side ⇒ UATransfer per move; a native side ⇒ Transfer per move (the fee always lands natively)
        _settle(t_, fromUA || toUA ? (fromUA ? moves : 1) : 0, fromUA && toUA ? moves - 1 : moves);
    }

    /// A contract spender cannot pull from `UA_POOL` outside a UA self-call: `transferFrom(UA_POOL, x, 0)` reverts.
    function poolTransferFrom(uint256 seed, uint256 to) external {
        NormalToken t_ = seed % 2 == 0 ? tok : wrp;
        try t_.transferFrom(MetaTxLib.UA_POOL, vm.addr(pks[to % 3]), 0) returns (bool) {
            revert("transferFrom(UA_POOL) must revert");
        } catch (bytes memory err) {
            assertEq(bytes4(err), IUALedger.UAPoolNotPayable.selector, "UAPoolNotPayable");
        }
    }

    // ----- helpers -----

    function _submit(NormalToken t_, MetaTxLib.UAMetaTransfer memory x, bytes memory auth, uint256 entry) internal {
        if (entry == 1 && x.fee == 0) {
            t_.mtxTransfer(
                x.from, x.to, x.value, x.batch, x.nonce, x.validUntil, x.mode, x.relayer, UACall.auth(x.from, auth)
            );
        } else if (entry == 1) {
            t_.mtxTransferWithFee(
                x.from,
                x.to,
                x.value,
                x.batch,
                x.nonce,
                x.validUntil,
                x.mode,
                x.relayer,
                x.fee,
                x.feeRecipient,
                UACall.auth(x.from, auth)
            );
        } else if (entry == 2) {
            MetaTxLib.UAMetaTransfer[] memory xs = new MetaTxLib.UAMetaTransfer[](1);
            bytes[] memory as_ = new bytes[](1);
            (xs[0], as_[0]) = (x, auth);
            t_.mtxBatchTransfer(xs, UACall.auths(xs, as_));
        } else {
            t_.mtxExecuteTransfer(x, UACall.auth(x.from, auth));
        }
    }

    function _id(uint256 i) internal view returns (bytes32) {
        return i < 3 ? bytes32(uint256(uint160(vm.addr(pks[i])))) : uas[i - 3];
    }

    function _auth(uint256 i, bytes32 digest) internal view returns (bytes memory) {
        return _sign(i, UAKinds.PURPOSE_METATX, digest);
    }

    /// A native signs `digest` itself; a UA `ua_msg(kind, purpose, digest)` (the stand-in verifier's "signature").
    function _sign(uint256 i, bytes32 purpose, bytes32 digest) internal view returns (bytes memory) {
        if (i < 3) {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(pks[i], digest);
            return abi.encodePacked(r, s, v);
        }
        bytes memory k = keys[i - 3];
        bytes32 message = reg.uaMessage(kinds[i - 3], purpose, digest);
        return abi.encode(k, abi.encodePacked(keccak256(abi.encode(k, message))));
    }

    /// A `UAMetaTransaction` of `f` on `t_`, lane 1, with a bound FIXED fee to `FEE_TO` when `fee ≠ 0`.
    function _uaCall(NormalToken t_, bytes32 f, bytes memory data, uint256 fee)
        internal
        view
        returns (MetaTxLib.UAMetaTransaction memory m)
    {
        m = MetaTxLib.UAMetaTransaction({
            from: f,
            data: data,
            batch: 1,
            nonce: t_.mtxNonce(f, 1),
            validUntil: block.timestamp + 300,
            mode: MetaTxLib.MODE_RESTRICT_RELAYER,
            relayer: RELAYER,
            fee: 0,
            feeRecipient: address(0)
        });
        if (fee != 0) {
            m.mode |= MetaTxLib.MODE_RESTRICT_FEE_RECIPIENT | MetaTxLib.MODE_FEE_FIXED;
            (m.fee, m.feeRecipient) = (fee, FEE_TO);
        }
    }

    /// Replays this call's `Transfer` and `UATransfer` logs and checks the event counts.
    function _settle(NormalToken t_, uint256 wantUATransfers, uint256 wantTransfers) internal {
        _replay(vm.getRecordedLogs(), t_, wantUATransfers, wantTransfers);
        vm.recordLogs();
    }

    /// The same for a call that moves two tokens.
    function _settle2(NormalToken a, uint256 uaA, uint256 trA, NormalToken b, uint256 uaB, uint256 trB) internal {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        _replay(logs, a, uaA, trA);
        _replay(logs, b, uaB, trB);
        vm.recordLogs();
    }

    function _replay(Vm.Log[] memory logs, NormalToken t_, uint256 wantUATransfers, uint256 wantTransfers) internal {
        uint256 transfers;
        uint256 uaTransfers;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter != address(t_)) continue;
            if (logs[i].topics[0] == UATRANSFER_SIG) {
                ++uaTransfers;
                bytes32 f = logs[i].topics[1];
                bytes32 t = logs[i].topics[2];
                int256 u = int256(abi.decode(logs[i].data, (uint256)));
                if (!UAKinds.inNativeSpace(f)) uaReplay[address(t_)][f] -= u;
                if (!UAKinds.inNativeSpace(t)) uaReplay[address(t_)][t] += u;
                continue;
            }
            if (logs[i].topics[0] != TRANSFER_SIG) continue;
            ++transfers;
            address from = address(uint160(uint256(logs[i].topics[1])));
            address to = address(uint160(uint256(logs[i].topics[2])));
            int256 v = int256(abi.decode(logs[i].data, (uint256)));
            if (from != address(0)) replay[address(t_)][from] -= v;
            if (to != address(0)) replay[address(t_)][to] += v;
        }
        assertEq(uaTransfers, wantUATransfers, "UATransfer iff a side is derived");
        assertEq(transfers, wantTransfers, "Transfer iff a native balance changes");
    }
}

/// T-V3-2, on the NORMAL clone and on the WRAPPED clones (`wrp` 1:1; UA-5a: the ledger-leg `wrpL` at 3/2, the
/// native-leg `wrpN` 1:1): `totalSupply == Σ balanceOf(native incl. UA_POOL)`, `balanceOf(UA_POOL) == Σ balanceOfUA`, replaying
/// `Transfer` logs equals `balanceOf` for every native holder (`UA_POOL` included), replaying `UATransfer` logs equals
/// `balanceOfUA` for every tracked UA; `UATransfer` iff a side is derived (checked per call by the handler); `wrp` and
/// `wrpN` backed 1:1 by their leg; `wrpL`'s leg balance equal to its reserve and the wrapper solvent (CTR-TOK-0005) over
/// `unwrapToUA`'s pay-outs into `tok`'s UA ledger.
contract UALedgerInvariantTest is UALedgerBase {
    UALedgerHandler internal h;

    function setUp() public override {
        super.setUp();
        bytes32[2] memory u = [uaP, uaB];
        bytes[2] memory k = [_key(UAKinds.P256), _key(UAKinds.BIP340)];
        uint16[2] memory kd = [UAKinds.P256, UAKinds.BIP340];
        wrpL = _wrapperAt(address(tok), 3, 2); // a non-unit rate: minted, burned and out differ
        h = new UALedgerHandler(tok, wrp, wrpL, wrpN, und, lreg, address(this), u, k, kd); // this fixture is tok's minter
        targetContract(address(h));
    }

    function _check(NormalToken t) internal view {
        address[8] memory a = h.natives();
        uint256 sum;
        for (uint256 i; i < a.length; ++i) {
            sum += t.balanceOf(a[i]);
            assertEq(h.replay(address(t), a[i]), int256(t.balanceOf(a[i])), "Transfer replay");
        }
        assertEq(t.totalSupply(), sum, "supply");
        uint256 uaSum;
        for (uint256 i; i < 2; ++i) {
            bytes32 ua = h.uas(i);
            uaSum += t.balanceOfUA(ua);
            assertEq(h.uaReplay(address(t), ua), int256(t.balanceOfUA(ua)), "UATransfer replay");
        }
        assertEq(t.balanceOf(POOL), uaSum, "pool");
    }

    function invariant_T_V3_2_normal() public view {
        _check(tok);
    }

    function invariant_T_V3_2_wrapped() public view {
        _check(NormalToken(address(wrp)));
        assertEq(wrp.totalSupply(), und.balanceOf(address(wrp)), "1:1 backing");
    }

    function invariant_T_V3_2_ledgerLeg() public view {
        _check(NormalToken(address(wrpL)));
        (,, uint256 reserve,,,) = wrpL.legOf(address(tok));
        assertEq(tok.balanceOf(address(wrpL)), reserve, "leg balance == reserve (no donation)");
    }

    function invariant_T_V3_2_nativeLeg() public view {
        _check(NormalToken(address(wrpN)));
        assertEq(wrpN.totalSupply(), address(wrpN).balance, "1:1 backing");
    }

    /// CTR-TOK-0005 on the ledger leg: the leg balance covers the reserve, the reserve covers the supply.
    function invariant_ledgerLegSolvent() public view {
        (,, uint256 reserve,,,) = wrpL.legOf(address(tok));
        assertGe(tok.balanceOf(address(wrpL)), reserve, "leg balance >= reserve");
        assertGe(wrpL.collateralValue(), wrpL.totalSupply(), "collateral >= supply");
    }
}

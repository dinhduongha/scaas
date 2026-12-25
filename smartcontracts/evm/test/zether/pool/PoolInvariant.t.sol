// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {NormalZetherToken} from "../../../src/zether/NormalZetherToken.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {ZetherPoolLib} from "../../../src/zether/pool/ZetherPoolLib.sol";
import {IZetherPool} from "../../../src/zether/pool/IZetherPool.sol";
import {ZetherPoolStore} from "../../../src/zether/pool/ZetherPoolStore.sol";
import {ZetherPoolTypes} from "../../../src/zether/pool/ZetherPoolTypes.sol";
import {ZetherKeys} from "../helpers/ZetherKeys.sol";
import {PoolHiddenBase} from "./harness/PoolHiddenFixture.t.sol";
import {PoolRagequitBase} from "./harness/PoolRagequitFixture.t.sol";
import {PoolEntryBase} from "./harness/PoolEntryFixture.t.sol";
import {PoolTaxEntryBase} from "./harness/PoolTaxEntryFixture.t.sol";

/// @notice zether-pool L2 Task 27 (anonymity contract spec ZAP-0014; controller call 33): the pool's ledger under an
///         invariant handler that runs the proved rows of Tasks 19, 20 and 22 in any order (a row refused in the order
///         drawn changes nothing) beside fresh public deposits, on `PoolHiddenBase`'s scenario (W0, W1, W2, H0 … H3). The
///         handler knows every amount: per token the shielded units outside notes (`acc + pending` of its accounts,
///         `ap`) and the live notes' values (`live`). `invariant_poolConserves`: `ap + live == totalShielded` per token and
///         `Σ deposits == Σ (w + fee) + Σ ragequits + Σ live`; `invariant_shieldPoolBacksTotal`:
///         `balanceOf(SHIELD_POOL) == totalShielded · scale` per token. The hidden deposit, whose rows are another
///         scenario's (Task 18), is `PoolHiddenDepositInvariantTest`'s. UNAUDITED.
contract PoolLedgerInvariantTest is PoolHiddenBase, PoolRagequitBase {
    /// `ZetherPoolStore.Layout`'s `deposits` mapping (`PoolRagequit.t.sol`'s)
    uint256 constant DEPOSITS = 72;
    uint256 constant FEE_H = 5;
    uint256 constant MAX_DEPOSITS = 8; // per token: the rows' roots stay in the window of 30

    string wdAll;
    string rqAll;
    address[7] toks;
    mapping(address => uint256) ap;
    mapping(address => uint256) live;
    mapping(address => uint256) fresh;
    uint256 deposited;
    uint256 withdrawn;
    uint256 ragequitted;
    uint256 liveAll;
    uint256[4] hits; // deposits, withdraws, hidden withdraws, ragequits accepted

    function setUp() public {
        _hiddenScenario();
        _hLoad();
        wdAll = vm.readFile(_path(WITHDRAWS));
        rqAll = vm.readFile(_path(RAGEQUITS));
        (toks[0], toks[1], toks[2]) = (wtok[0], wtok[1], wtok[2]);
        for (uint256 i; i < 4; ++i) {
            toks[3 + i] = htok[i];
        }
        // ragequit row 2's note made a hidden source (its record: alice, source 1), as `PoolRagequit.t.sol` does
        bytes32 label = _labelOf(wtok[0], 1);
        vm.store(wtok[0], _depositSlot(label, 0), ZetherTypes.UA.unwrap(alice.ua));
        bytes32 w2 = vm.load(wtok[0], _depositSlot(label, 2));
        vm.store(wtok[0], _depositSlot(label, 2), bytes32((uint256(w2) & ~(uint256(0xff) << 64)) | (uint256(1) << 64)));
        // every leaf so far a note of `V`; the rest of `totalShielded` is the accounts'
        for (uint256 i; i < 7; ++i) {
            address t = toks[i];
            live[t] = uint256(IZetherPool(t).poolNextIndex()) * V;
            ap[t] = _shielded(t) - live[t];
            liveAll += live[t];
        }
        deposited = liveAll;
        targetContract(address(this));
        bytes4[] memory s = new bytes4[](4);
        (s[0], s[1], s[2], s[3]) =
        (
            this.handleDeposit.selector,
            this.handleWithdraw.selector,
            this.handleHidden.selector,
            this.handleRagequit.selector
        );
        targetSelector(FuzzSelector(address(this), s));
    }

    function _depositSlot(bytes32 label, uint256 word) internal pure returns (bytes32) {
        return bytes32(uint256(keccak256(abi.encode(label, uint256(ZetherPoolStore.SLOT) + DEPOSITS))) + word);
    }

    function _shielded(address t) internal view returns (uint256) {
        return NormalZetherToken(t).totalShielded();
    }

    // ------------------------------------------------------------------ the entries (each one call; refused: no change)

    function doDeposit(address t, uint256 rho) external {
        _deposit(t, rho);
    }

    function doWithdraw(uint256 i) external {
        Case memory c = _case(i);
        string memory p = string.concat(".rows[", vm.toString(i), "].");
        ZetherPoolTypes.ZetherPoolWithdraw memory w;
        w.chainUid = vm.parseJsonBytes32(wdAll, string.concat(p, "w.chainUid"));
        w.root = vm.parseJsonBytes32(wdAll, string.concat(p, "w.root"));
        w.aspRoot = vm.parseJsonBytes32(wdAll, string.concat(p, "w.aspRoot"));
        w.nullifier = vm.parseJsonBytes32(wdAll, string.concat(p, "w.nullifier"));
        w.changeLeaf = vm.parseJsonBytes32(wdAll, string.concat(p, "w.changeLeaf"));
        (w.leg, w.recipient, w.amount, w.relayer, w.fee, w.validUntilBlock) =
        (c.leg, c.recipient, c.amount, c.relayer, c.fee, VUB);
        ZetherPoolTypes.ZetherPoolAuditorLink memory link;
        IZetherPool(wtok[c.tokenIx])
            .mtxPoolWithdraw(w, _delivery(c.delivery), link, vm.parseJsonBytes(wdAll, string.concat(p, "proof")));
    }

    function doHidden(uint256 i) external {
        _send(_hrow(i));
    }

    function doRagequit(uint256 i) external {
        RqCase memory c = _rq(i);
        address t = wtok[c.tokenIx];
        string memory p = string.concat(".rows[", vm.toString(i), "].");
        bytes32 label = vm.parseJsonBytes32(rqAll, string.concat(p, "label"));
        bytes32 nf = vm.parseJsonBytes32(rqAll, string.concat(p, "nullifier"));
        bytes memory proof = vm.parseJsonBytes(rqAll, string.concat(p, "proof"));
        bytes32 signed = _rqSigned(t, c, label, nf, proof);
        IUARegistry.UASig memory auth = i == 2 ? _alice(signed) : _native(signed);
        IZetherPool(t).mtxPoolRagequit(label, c.leafIndex, c.amount, nf, VUB, proof, auth);
    }

    /// Alice's Zether key's signature over `signed` (the hidden-source row's depositor).
    function _alice(bytes32 signed) internal view returns (IUARegistry.UASig memory auth) {
        auth.signature =
            ZetherKeys.schnorr(alice.x, reg.uaMessage(_zkind(), ZetherPoolTypes.PURPOSE_ZETHER_POOL, signed), bls);
    }

    /// The native depositor's signature over `signed`.
    function _native(bytes32 signed) internal view returns (IUARegistry.UASig memory auth) {
        (uint8 v, bytes32 r, bytes32 s) =
            vm.sign(DK, reg.uaAuthDigest(dep, ZetherPoolTypes.PURPOSE_ZETHER_POOL, signed));
        auth.signature = abi.encodePacked(r, s, v);
    }

    function _rqSigned(address t, RqCase memory c, bytes32 label, bytes32 nf, bytes memory proof)
        internal
        view
        returns (bytes32)
    {
        (bytes32 sep, bytes32 uid) = _separator(t);
        (bytes32 sh,) = th.ragequitStatement(ZetherPoolLib.Typed(sep, uid), label, c.leafIndex, c.amount, nf, VUB);
        return th.ragequitSigned(sep, sh, proof);
    }

    // ------------------------------------------------------------------ the handler

    function handleDeposit(uint256 seed) external {
        address t = toks[seed % 7];
        if (fresh[t] >= MAX_DEPOSITS) return;
        try this.doDeposit(t, 0x5000 + 0x100 * (seed % 7) + fresh[t]) {
            ++fresh[t];
            _note(t, V, true);
            deposited += V;
            ++hits[0];
        } catch {}
    }

    function handleWithdraw(uint256 seed) external {
        uint256 i = seed % 8;
        Case memory c = _case(i);
        address t = wtok[c.tokenIx];
        try this.doWithdraw(i) {
            _note(t, V, false);
            _note(t, V - c.amount - c.fee, true);
            if (c.leg == ZetherPoolTypes.LEG_ZETHER) ap[t] += c.amount;
            withdrawn += uint256(c.amount) + c.fee;
            ++hits[1];
        } catch {}
    }

    function handleHidden(uint256 seed) external {
        uint256 i = seed % 7;
        address t = htok[_hcase(i).tokenIx];
        try this.doHidden(i) {
            _note(t, V, false);
            _note(t, V - W - FEE_H, true);
            ap[t] += W;
            withdrawn += W + FEE_H;
            ++hits[2];
        } catch {}
    }

    function handleRagequit(uint256 seed) external {
        uint256 i = seed % 6;
        RqCase memory c = _rq(i);
        address t = wtok[c.tokenIx];
        try this.doRagequit(i) {
            _note(t, c.amount, false);
            if (i == 2) ap[t] += c.amount;
            ragequitted += c.amount;
            ++hits[3];
        } catch {}
    }

    function _note(address t, uint256 v, bool add) internal {
        if (add) (live[t], liveAll) = (live[t] + v, liveAll + v);
        else (live[t], liveAll) = (live[t] - v, liveAll - v);
    }

    // ------------------------------------------------------------------ the invariants

    /// ZAP-0014: per token the accounts' shielded units and the live notes are `totalShielded`; over every token the
    /// deposits are what left by withdraws (with their fees) and ragequits, and what is still in notes.
    /// forge-config: default.invariant.runs = 16
    /// forge-config: default.invariant.depth = 24
    function invariant_poolConserves() public view {
        for (uint256 i; i < 7; ++i) {
            address t = toks[i];
            assertEq(ap[t] + live[t], _shielded(t), "acc + pending + live notes == totalShielded");
        }
        assertEq(deposited, withdrawn + ragequitted + liveAll, "deposits == (w + fee) + ragequits + live notes");
    }

    /// ZAP-0014: the shield pool's public units back `totalShielded` exactly.
    /// forge-config: default.invariant.runs = 16
    /// forge-config: default.invariant.depth = 24
    function invariant_shieldPoolBacksTotal() public view {
        for (uint256 i; i < 7; ++i) {
            address t = toks[i];
            assertEq(
                NormalZetherToken(t).balanceOf(MetaTxLib.SHIELD_POOL), _shielded(t) * SCALE, "SHIELD_POOL backs total"
            );
        }
    }

    /// The handler reaches every entry: each row run once in an order where both ragequit sources and the change note's
    /// ragequit land, the accepted counts as the rows say, both invariants after each step.
    function test_handlerReachesEveryEntry() public {
        // W0's note 0 out with its change at leaf 4, that change note ragequit; W0's note 1 (the hidden source) and W1's
        // note ragequit before their withdraws; then the other withdraws, the hidden ones, the fresh deposits
        _step(1, 0);
        _step(3, 1);
        _step(3, 2);
        _step(3, 3);
        for (uint256 i = 1; i < 8; ++i) {
            _step(1, i);
        }
        _step(3, 4);
        _step(3, 5);
        for (uint256 i; i < 7; ++i) {
            _step(2, i);
        }
        for (uint256 i; i < 7; ++i) {
            _step(0, i);
        }
        assertEq(hits[0], 7, "a deposit on every token");
        assertEq(hits[1], 5, "withdraw rows 0, 2, 3, 6, 7 (1 and 5 spent by ragequits, 4 the foreign word)");
        assertEq(hits[2], 5, "every hidden row but the two forged");
        assertEq(hits[3], 3, "ragequit rows 1 (the change note), 2 (hidden source), 3 (4 spent, 5 foreign)");
    }

    function _step(uint256 kind, uint256 seed) internal {
        if (kind == 0) this.handleDeposit(seed);
        if (kind == 1) this.handleWithdraw(seed);
        if (kind == 2) this.handleHidden(seed);
        if (kind == 3) this.handleRagequit(seed);
        invariant_poolConserves();
        invariant_shieldPoolBacksTotal();
    }

    /// `_poolMove`: a payout above `SHIELD_POOL`'s units reverts (W0's pool units drained by a cheat first).
    function test_payoutAboveShieldPoolReverts() public {
        address t = wtok[0];
        uint256 slot = _balanceSlot(t, MetaTxLib.SHIELD_POOL);
        vm.store(t, bytes32(slot), bytes32(uint256(100 * SCALE)));
        assertEq(NormalZetherToken(t).balanceOf(MetaTxLib.SHIELD_POOL), 100 * SCALE, "the slot is the balance");
        vm.expectRevert();
        this.doWithdraw(0);
    }

    /// The ERC-20 balance slot of `a` on `t`, found by probing the first 64 mapping slots.
    function _balanceSlot(address t, address a) internal returns (uint256) {
        uint256 b = NormalZetherToken(t).balanceOf(a);
        for (uint256 s; s < 64; ++s) {
            bytes32 k = keccak256(abi.encode(a, s));
            bytes32 old = vm.load(t, k);
            if (uint256(old) != b) continue;
            vm.store(t, k, bytes32(b + 1));
            bool hit = NormalZetherToken(t).balanceOf(a) == b + 1;
            vm.store(t, k, old);
            if (hit) return uint256(k);
        }
        revert("no balance slot");
    }
}

/// @notice The hidden deposit under the same ledger (ZAP-0014; controller call 33): the rows of `entries.json` (Task 18's
///         scenario) in any order beside `PoolLedgerInvariantTest`'s; a deposit moves `V` from the depositor's `acc` into a
///         note; with a beneficiary the inner fee (`confidentialFee`) leaves `acc` too, paid in public units out of
///         `SHIELD_POOL` (`totalShielded − fee`). Beside it, Task 35's payee: carol's transfers to bob with a native id
///         as the fee's beneficiary. UNAUDITED.
contract PoolHiddenDepositInvariantTest is PoolEntryBase {
    /// Task 35's payee in the ledger: a native id (no registration) as the inner fee's beneficiary
    bytes32 constant NAT = bytes32(uint256(uint160(address(0xFEE0))));
    uint256 constant FV = 10;
    uint256 constant MAX_FEES = 4;

    mapping(address => uint256) ap;
    mapping(address => uint256) live;
    uint256 hit;
    uint256 feeHits;
    uint256 carolAcc = B_ACC; // carol's `acc` on A (her hidden row is the forged one), as the prover needs it

    function setUp() public {
        _scenario();
        entries = vm.readFile(_path(ENTRIES));
        for (uint256 i; i < 4; ++i) {
            address t = ptok[i];
            live[t] = uint256(IZetherPool(t).poolNextIndex()) * V;
            ap[t] = NormalZetherToken(t).totalShielded() - live[t];
        }
        targetContract(address(this));
        bytes4[] memory s = new bytes4[](2);
        (s[0], s[1]) = (this.handleHiddenDeposit.selector, this.handleFeeToNativeId.selector);
        targetSelector(FuzzSelector(address(this), s));
    }

    function doHiddenDeposit(uint256 i) external {
        _send(_row(i));
    }

    function handleHiddenDeposit(uint256 seed) external {
        uint256 i = seed % ROWS;
        Case memory c = _case(i);
        address t = ptok[c.tokenIx];
        // with a beneficiary the inner fee leaves the shielded side to it (`confidentialFee`, public units)
        uint256 fee = c.beneficiary == 0 ? 0 : NormalZetherToken(t).confidentialFee();
        try this.doHiddenDeposit(i) {
            ap[t] -= V + fee;
            live[t] += V;
            ++hit;
        } catch {}
    }

    /// forge-config: default.invariant.runs = 16
    /// forge-config: default.invariant.depth = 24
    /// carol sends `FV` to bob on A with a native id as the inner fee's beneficiary (Task 35, CTR-ZTH-0005's Change):
    /// the fee leaves `acc` and `totalShielded`, paid in public units out of `SHIELD_POOL`.
    function doFeeTransfer() external {
        NormalZetherToken t = NormalZetherToken(ptok[0]);
        ZetherTypes.UA b = ZetherTypes.UA.wrap(NAT);
        Tx memory x = _proveTransfer(t, carol, bob, FV, carolAcc, b, 0);
        t.mtxConfidentialTransferSingle(_zSingle(x.payload, b), _namedAud(_zSingle(x.payload, b)), 0, x.proof);
    }

    function handleFeeToNativeId(uint256) external {
        if (feeHits >= MAX_FEES) return;
        address t = ptok[0];
        uint256 fee = NormalZetherToken(t).confidentialFee();
        try this.doFeeTransfer() {
            carolAcc -= FV + fee;
            ap[t] -= fee; // `FV` stays shielded (bob's pending)
            ++feeHits;
        } catch {}
    }

    function invariant_poolConserves() public view {
        for (uint256 i; i < 4; ++i) {
            address t = ptok[i];
            assertEq(
                ap[t] + live[t], NormalZetherToken(t).totalShielded(), "acc + pending + live notes == totalShielded"
            );
        }
    }

    /// forge-config: default.invariant.runs = 16
    /// forge-config: default.invariant.depth = 24
    function invariant_shieldPoolBacksTotal() public view {
        for (uint256 i; i < 4; ++i) {
            address t = ptok[i];
            assertEq(
                NormalZetherToken(t).balanceOf(MetaTxLib.SHIELD_POOL),
                NormalZetherToken(t).totalShielded() * SCALE,
                "SHIELD_POOL backs total"
            );
        }
    }

    function test_handlerReachesTheHiddenDeposit() public {
        for (uint256 i; i < ROWS; ++i) {
            this.handleHiddenDeposit(i);
            invariant_poolConserves();
            invariant_shieldPoolBacksTotal();
        }
        assertEq(hit, 5, "every row but the forged one (row 5) and row 6 (row 4's state, stale after it)");
        uint256 paid = NormalZetherToken(ptok[0]).balanceOfUA(NAT);
        this.handleFeeToNativeId(0);
        invariant_poolConserves();
        invariant_shieldPoolBacksTotal();
        assertEq(feeHits, 1, "the fee to a native id");
        assertEq(
            NormalZetherToken(ptok[0]).balanceOfUA(NAT),
            paid + NormalZetherToken(ptok[0]).confidentialFee() * SCALE,
            "the native id paid fee x scale"
        );
    }
}

/// @notice ZPX-0012 under the same ledger: the taxed payments of `tax-entries.json` on tokens of kinds 10 and 11, in any order
///         and again after they landed, beside fresh public deposits. A payment moves `N + T + F` from a note into three
///         accounts' `pending` and its public fee out of the shielded side. UNAUDITED.
contract PoolTaxedInvariantTest is PoolTaxEntryBase {
    uint256 constant MAX_DEPOSITS = 6; // per token: the rows' roots stay in the window of 30

    address[] toks;
    mapping(address => uint256) ap;
    mapping(address => uint256) live;
    mapping(address => uint256) fresh;
    mapping(address => uint256[3]) got; // the payee's, the tax account's, the fee payee's
    mapping(bytes32 => uint256) spent;
    uint256 hit;
    uint256 twice;

    function setUp() public {
        _taxScenario();
        _kemRecords();
        toks = [t10, t11, tOpt, tNone, tDear, tEpoch1];
        for (uint256 i; i < toks.length; ++i) {
            live[toks[i]] = uint256(IZetherPool(toks[i]).poolNextIndex()) * V;
            ap[toks[i]] = NormalZetherToken(toks[i]).totalShielded() - live[toks[i]];
        }
        targetContract(address(this));
        bytes4[] memory s = new bytes4[](2);
        (s[0], s[1]) = (this.handleDeposit.selector, this.handleTaxed.selector);
        targetSelector(FuzzSelector(address(this), s));
    }

    function doDeposit(address t, uint256 rho) external {
        _deposit(t, rho);
    }

    function doTaxed(string memory name) external returns (bytes32) {
        TCall memory c = _ready(name);
        _pay(c);
        return c.p.nullifier;
    }

    function handleDeposit(uint256 seed) external {
        address t = toks[seed % toks.length];
        if (fresh[t] >= MAX_DEPOSITS) return;
        this.doDeposit(t, 0x7000 + 0x100 * (seed % toks.length) + fresh[t]++);
        live[t] += V;
    }

    function handleTaxed(uint256 seed) external {
        TRow memory r = trows[seed % trows.length];
        try this.doTaxed(r.name) returns (bytes32 nf) {
            uint256 w = uint256(_net(r)) + _tax(r) + _hiddenFee(r);
            live[r.t] -= w + _publicFee(r);
            ap[r.t] += w;
            got[r.t][0] += _net(r);
            got[r.t][1] += _tax(r);
            got[r.t][2] += _hiddenFee(r);
            if (spent[nf]++ != 0) ++twice;
            ++hit;
        } catch {}
    }

    /// `acc + pending` and the live notes are `totalShielded`, `SHIELD_POOL` backs it, the credits hold what the rows paid, and no
    /// note is spent twice.
    /// forge-config: default.invariant.runs = 8
    /// forge-config: default.invariant.depth = 24
    function invariant_taxedPoolConserves() public view {
        for (uint256 i; i < toks.length; ++i) {
            NormalZetherToken z = NormalZetherToken(toks[i]);
            assertEq(ap[toks[i]] + live[toks[i]], z.totalShielded(), "acc + pending + live notes == totalShielded");
            assertEq(z.balanceOf(MetaTxLib.SHIELD_POOL), z.totalShielded() * SCALE, "SHIELD_POOL backs total");
            assertTrue(_holds(z, bob, got[toks[i]][0], false), "the payee's credits");
            assertTrue(_holds(z, taxU, got[toks[i]][1], false), "the tax account's credits");
            assertTrue(_holds(z, dave, got[toks[i]][2], false), "the fee payee's credits");
        }
        assertEq(twice, 0, "a nullifier spent twice");
    }

    /// Every honest row lands once, each refused again; the two forged rows never land.
    function test_taxedHandlerReachesEveryRow() public {
        for (uint256 i; i < 2 * trows.length; ++i) {
            this.handleTaxed(i % trows.length);
            if (i % 4 == 0) this.handleDeposit(i / 4);
            invariant_taxedPoolConserves();
        }
        assertEq(hit, 18, "twenty rows less the two forged");
    }
}

// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MetaTxLib} from "../../../../src/common/MetaTxLib.sol";
import {SSTORE2} from "../../../../src/common/SSTORE2.sol";
import {IFactoryToken} from "../../../../src/factory/IFactoryToken.sol";
import {IOpenFactory} from "../../../../src/factory/IOpenFactory.sol";
import {GovernanceBits} from "../../../../src/governance/GovernanceBits.sol";
import {PqzCore} from "../../../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../../../src/pqz/PqzSet.sol";
import {IPqzToken} from "../../../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../../../src/pqz/NormalPqzToken.sol";
import {WrappedPqzToken} from "../../../../src/pqz/WrappedPqzToken.sol";
import {IPqzPool} from "../../../../src/pqz/pool/IPqzPool.sol";
import {
    POOL_SINK,
    PqzPoolDigest,
    PqzPoolLink,
    PqzPoolLinkOpen,
    PqzPoolOutput,
    PqzPoolPublicDeposit,
    PqzPoolRagequit,
    PqzPoolWithdraw,
    PqzPoolWithdrawHidden,
    PqzPoolWithdrawStepA,
    PqzPoolWithdrawStepB
} from "../../../../src/pqz/pool/PqzPoolTypes.sol";
import {ZetherTypes} from "../../../../src/zether/ZetherTypes.sol";
import {IUALedger} from "../../../../src/metatx/IUALedger.sol";
import {EnvKit} from "../../../helpers/EnvKit.sol";
import {nid} from "../../../helpers/Ids.sol";
import {noVerdict} from "../../helpers/PqzVerdicts.sol";
import {PqzPoolAssocBase} from "../PqzPoolAssoc.t.sol";

/// @notice pqz-pool L2 Task 23 (PQP-0009's accounting paragraph): the pool's ledger as an invariant. A handler drives every
///         entry but the merged hidden withdraw (the public deposit, both steps of the hidden deposit with a top-up and op 1's
///         fees, the public withdraw, step A, the link, step B, the ragequit's two payouts, the exclusion) in any order on two
///         `OFFCHAIN` `CUSTOM` tokens (verdicts signed by the test verifier, the tree on the Solidity path, so no op 13 call):
///         a plain kind 4 token and a linked `CHAIN_DERIVED` kind 13 token, `shieldScale` 10,000, every fee non-zero. Its
///         shadow ledger moves one component between exactly two balances per receipt. After every receipt:
///         `invariant_shieldPoolBalance` (`balanceOf(SHIELD_POOL) == totalShielded · shieldScale`),
///         `invariant_ledgerPartition` (deposited = pending sink credits + live notes + waiting for the link + waiting for
///         step B + paid out; `totalShielded` = the accounts' units + the pool's four held components; the public payouts
///         on the payees' balances), `invariant_reserved` (`reservedLeaves` = the sink credits not consumed),
///         `invariant_capacity` (the leaves and deposits counted, below 2^32),
///         `invariant_payoutCredits` (each hidden payout one pending slot of its receiver, holding its entry's blob). The merged form's ledger line is
///         `test_mergedWithdraw_ledger`'s, once, on a `PRECOMPILE` token where the set merges. Positive control:
///         `FAULT=fee` makes the handler misbook every fee-carrying receipt, turning each invariant red. UNAUDITED.
contract PqzPoolLedgerTest is PqzPoolAssocBase {
    uint64 internal constant V1 = 3000; // a step-1 credit's value
    uint64 internal constant AMT = 1000; // a public withdraw's amount
    uint64 internal constant W = 500; // step A's payout
    uint64 internal constant FEEW = 10; // fee, the withdraw's and step A's
    uint64 internal constant FEEL = 3;
    uint64 internal constant FEEB = 7;
    uint256 internal constant TOPUP = 20; // step 1's shieldIn on kind 4
    uint64 internal constant VFEE = 5; // the verifier fee (op 1's, OFFCHAIN)
    uint256 internal constant MAXN = 24; // notes per run

    struct Note {
        uint8 tok;
        uint64 v;
        bool orig; // a deposit's own note (ragequit may exit it)
        uint64 depositNo;
        uint32 leaf;
        bool live;
    }

    struct Pend {
        uint8 tok;
        uint64 depositNo;
        bool open;
    }

    struct Wait {
        uint8 tok;
        PqzPoolDigest nf;
        uint64 link; // owed at the link (0: none or paid)
        bool stepB; // step B owed
        uint64 feeB; // its public fee
    }

    /// a hidden payout's credit: its receiver's pending slot and the record it came from
    struct Credit {
        uint8 tok;
        bytes32 ua;
        uint64 slot;
        PqzPoolDigest nf;
    }

    address[2] internal toks; // 0: kind 4 plain, 1: kind 13 linked CHAIN_DERIVED
    bool internal fault;
    uint256 internal seq;
    uint64 internal feeB = FEEB; // the next step A's public fee of step B
    Note[] internal notes;
    Pend[] internal pends;
    Wait[] internal waits;
    Credit[] internal credits;
    mapping(bytes32 ua => uint64)[2] internal pendN; // pending slots, per token and receiver

    // the shadow ledger, per token
    int256[2] internal acc; // the accounts' shielded units
    uint256[2] internal sinkV; // pending sink credits
    uint256[2] internal live; // live notes
    uint256[2] internal waitL; // waiting for the link
    uint256[2] internal waitB; // waiting for step B
    uint256[2] internal paidPub; // paid out, public
    uint256[2] internal paidHid; // paid out, a PQZ credit
    uint256[2] internal deposited;
    uint256[2] internal outside; // op 1's public fees (from an account, not the pool)
    uint256[2] internal nPend; // sink credits not consumed
    uint256[2] internal leaves;
    uint256[2] internal deposits;
    uint256[2] internal pub0; // the payees' public units at the start
    uint256[9][2] internal hits; // public, step 1, step 2, withdraw, step A, link, step B, ragequit, exclusion

    function setUp() public virtual override {
        super.setUp();
        fault = keccak256(bytes(vm.envOr("FAULT", string("")))) == keccak256("fee");
        (vFee, vFeeMax) = (VFEE, 9);
        toks[0] = _make(V(4, true, 0, ALL, false, false, false));
        toks[1] = _make13();
        (vFee, vFeeMax) = (0, 0);
        _public(NormalPqzToken(toks[0]), address(this), 1 << 40);
        for (uint256 i; i < 2; ++i) {
            acc[i] = int256(NormalPqzToken(toks[i]).totalShielded());
            pub0[i] = _payeeUnits(i);
            pendN[i][alice] = IPqzToken(toks[i]).pqzAccount(alice, 0).pendingCount;
            pendN[i][bob] = IPqzToken(toks[i]).pqzAccount(bob, 0).pendingCount;
        }
        targetContract(address(this));
        bytes4[] memory s = new bytes4[](9);
        (s[0], s[1], s[2], s[3], s[4]) =
        (
            this.handlePublic.selector,
            this.handleStep1.selector,
            this.handleStep2.selector,
            this.handleWithdraw.selector,
            this.handleStepA.selector
        );
        (s[5], s[6], s[7], s[8]) =
        (this.handleLink.selector, this.handleStepB.selector, this.handleRagequit.selector, this.handleExclude.selector);
        targetSelector(FuzzSelector(address(this), s));
    }

    /// Kind 13 (`WRAPPED_PQZ_REGULATED`, one leg `usd` 1:1), `OFFCHAIN` with its own key, `CHAIN_DERIVED` on Cauchy,
    /// `CREATOR`, the auditor on and the link; the verifier fee `VFEE`; `FUND` wrap-shielded to `alice`.
    function _make13() internal returns (address t) {
        _releaseWrapped();
        aMode = uint8(ZetherTypes.AuditorMode.OPTIONAL);
        (vMode, vUA, vOwnKey) = (PqzCore.OFFCHAIN, nid(address(0x0FF5EE)), true);
        IFactoryToken.TokenConfig memory c = _regCfg();
        c.features = (1 << GovernanceBits.PAYABLE) | (c.features & ~uint256(0x1F));
        (c.lockedFeatures, c.roles.minter) = (0, 0);
        c.legs = new IFactoryToken.Leg[](1);
        c.legs[0] = IFactoryToken.Leg(address(usd), 1, 1);
        c.conf.maxShielded = MAX_SHIELDED;
        _wrap13(c);
        IFactoryToken.PqzPoolConfig memory p;
        (p.mode, p.hashMatrix, p.ragequitMode, p.associationMode, p.auditorLink, p.maxFee) =
        (1, 0, 1, CHAIN, true, MAX_FEE);
        p.denominations = new uint64[](2);
        (p.denominations[0], p.denominations[1]) = (1_000_000, 1_000_000_000);
        c.conf.pqzPool = p;
        t = factory.createToken(IOpenFactory.TokenKind.WRAPPED_PQZ_REGULATED, 1, abi.encode(c), "ledger-13");
        assertEq(IPqzPool(t).poolAssocStep(), 1, "CHAIN_DERIVED on Cauchy: step 1");
        _holders(t);
        (vMode, vUA, vOwnKey) = (0, bytes32(0), false);
        _kitReset(0);
        usd.mint(address(this), 1 << 120);
        usd.approve(t, type(uint256).max);
        WrappedPqzToken(payable(t)).mtxWrapShield(address(usd), FUND * SCALE, alice); // the accounts' units, as kind 4's
    }

    /// More settings of the kind 13 token (`PqzPoolTaxInvariantsTest`'s).
    function _wrap13(IFactoryToken.TokenConfig memory c) internal virtual {}

    // ------------------------------------------------------------------ the entries (each one external call: a refusal changes nothing)

    function doPublic(uint8 i, uint256 s) external {
        address t = toks[i];
        PqzPoolPublicDeposit memory p = _pub(t, D1, 0, s);
        if (i == 0) _give(t, alice, uint256(D1) * SCALE);
        else WrappedPqzToken(payable(t)).wrapToUA(address(usd), uint256(D1) * SCALE, alice);
        _send(t, p);
    }

    function doStep1(uint8 i, uint256 s) external {
        address t = toks[i];
        _land(t, _args(t, POOL_SINK, bob, i == 0 ? TOPUP : 0, s, i == 1), _c(s), _dEmpty());
    }

    function doStep2(uint8 i, uint64 n, uint256 s) external {
        _complete(toks[i], _n(toks[i], n, _c(s)));
    }

    function doWithdraw(uint8 i, uint256 s) external {
        address t = toks[i];
        PqzPoolWithdraw memory w = _w(t, s);
        (w.amount, w.fee) = (AMT, FEEW);
        if (i == 1) (w.aspRoot, w.linkCommit, w.feeL) = (_assocRoot(t), _c(s + 5), FEEL);
        _withdraw(t, w);
    }

    function doStepA(uint8 i, uint256 s) external {
        address t = toks[i];
        PqzPoolWithdrawStepA memory a;
        (a.chainUid, a.token, a.root) = (EnvKit.codeUidOf(t), t, _root(t));
        (a.nullifier, a.changeLeaf, a.salt) = (_c(s), _c(s + 1), bytes16(uint128(s)));
        (a.recipient, a.cw, a.wMemo) = (bob, _c(s + 2), bytes8(uint64(W)));
        (a.fee, a.feeRecipient, a.feeB, a.validUntilBlock) = (FEEW, _feeTo(), feeB, uint64(_vub()));
        if (i == 1) (a.aspRoot, a.linkCommit, a.feeL) = (_assocRoot(t), _c(s + 5), FEEL);
        IPqzPool(t).mtxPoolWithdrawStepA(a, P, _poolVerdict(t, IPqzPool(t).poolStepAStatement(a), P));
    }

    function doLink(uint8 i, PqzPoolDigest memory nf, uint256 s) external {
        address t = toks[i];
        PqzPoolLink memory k = PqzPoolLink(PqzCt.packMem(_blob(s, PqzCt.PK)), PqzCt.packMem(_blob(s + 1, PqzCt.V)));
        PqzPoolLinkOpen memory o;
        (o.chainUid, o.token, o.nullifier, o.linkHash) = (EnvKit.codeUidOf(t), t, nf, keccak256(abi.encode(k)));
        (o.feeRecipient, o.validUntilBlock) = (_feeTo(), uint64(_vub()));
        IPqzPool(t).mtxPoolLink(o, k, P, _poolVerdict(t, IPqzPool(t).poolLinkStatement(o, k), P));
    }

    function doStepB(uint8 i, PqzPoolDigest memory nf, uint256 s) external {
        address t = toks[i];
        PqzPoolWithdrawStepB memory b;
        (b.chainUid, b.token, b.nullifier) = (EnvKit.codeUidOf(t), t, nf);
        (b.feeRecipient, b.validUntilBlock) =
        (IPqzPool(t).poolStepA(nf).feeB == 0 ? bytes32(0) : _feeTo(), uint64(_vub()));
        PqzPoolOutput memory o = _outR(s, i == 1).o;
        IPqzPool(t).mtxPoolWithdrawStepB(b, o, P, _poolVerdict(t, IPqzPool(t).poolStepBStatement(b, o), P));
    }

    function doRagequit(uint8 i, uint64 n, uint32 idx, uint8 payout, uint64 amount, uint256 s) external {
        address t = toks[i];
        PqzPoolRagequit memory r = _rq(t, n, idx, payout, s);
        r.amount = payout == 1 ? amount : 0;
        _land(t, r, payout == 2 ? _outR(s + 3, i == 1).o : _none());
    }

    function doExclude(uint64 n) external {
        _excl(toks[1], n);
    }

    // ------------------------------------------------------------------ the handler

    function handlePublic(uint256 seed) external {
        uint8 i = uint8(seed % 2);
        if (notes.length >= MAXN) return;
        uint64 n = _depositCount(toks[i]);
        uint32 idx = uint32(IPqzPool(toks[i]).poolNextIndex());
        try this.doPublic(i, _next()) {
            if (i == 1) _kitSet(n, _aleaf(toks[1], n));
            notes.push(Note(i, D1, true, n, idx, true));
            deposited[i] += D1;
            live[i] += D1;
            ++leaves[i];
            ++deposits[i];
            ++hits[i][0];
        } catch {}
    }

    function handleStep1(uint256 seed) external {
        uint8 i = uint8(seed % 2);
        if (pends.length >= MAXN) return;
        uint64 n = _depositCount(toks[i]);
        try this.doStep1(i, _next()) {
            if (i == 1 && _step(toks[1]) == 1) _kitSet(n, _aleaf(toks[1], n));
            pends.push(Pend(i, n, true));
            uint256 top = i == 0 ? TOPUP : 0;
            uint256 fees = FEE + VFEE;
            acc[i] += int256(top) - int256(fees) - int256(uint256(V1));
            outside[i] += fees;
            deposited[i] += V1;
            sinkV[i] += V1;
            ++nPend[i];
            ++deposits[i];
            ++hits[i][1];
            _fault(i, fees);
        } catch {}
    }

    function handleStep2(uint256 seed) external {
        (bool ok, uint256 k) = _pick(seed, pends.length, 0);
        if (!ok) return;
        Pend storage p = pends[k];
        uint8 i = p.tok;
        uint32 idx = uint32(IPqzPool(toks[i]).poolNextIndex());
        try this.doStep2(i, p.depositNo, _next()) {
            p.open = false;
            notes.push(Note(i, V1, true, p.depositNo, idx, true));
            sinkV[i] -= V1;
            live[i] += V1;
            --nPend[i];
            ++leaves[i];
            ++hits[i][2];
        } catch {}
    }

    function handleWithdraw(uint256 seed) external {
        (bool ok, uint256 k) = _liveNote(seed, uint256(AMT) + FEEW + FEEL);
        if (!ok) return;
        Note storage x = notes[k];
        uint8 i = x.tok;
        uint256 s = _next();
        try this.doWithdraw(i, s) {
            uint64 out = AMT + FEEW + (i == 1 ? FEEL : 0);
            _spendNote(k, out);
            if (i == 1) {
                waitL[i] += out;
                waits.push(Wait(i, _c(s), out, false, 0));
            } else {
                paidPub[i] += out;
            }
            ++hits[i][3];
            _fault(i, FEEW);
        } catch {}
    }

    function handleStepA(uint256 seed) external {
        (bool ok, uint256 k) = _liveNote(seed, uint256(W) + FEEW + FEEB + FEEL);
        if (!ok) return;
        uint8 i = notes[k].tok;
        uint256 s = _next();
        try this.doStepA(i, s) {
            uint64 fees = FEEW + (i == 1 ? FEEL : 0);
            _spendNote(k, W + feeB + fees);
            waitB[i] += W + feeB;
            if (i == 1) {
                waitL[i] += fees;
                waits.push(Wait(i, _c(s), fees, true, feeB));
            } else {
                paidPub[i] += fees;
                waits.push(Wait(i, _c(s), 0, true, feeB));
            }
            ++hits[i][4];
            _fault(i, FEEW);
        } catch {}
    }

    function handleLink(uint256 seed) external {
        (bool ok, uint256 k) = _pick(seed, waits.length, 1);
        if (!ok) return;
        Wait storage x = waits[k];
        uint8 i = x.tok;
        try this.doLink(i, x.nf, _next()) {
            waitL[i] -= x.link;
            paidPub[i] += x.link;
            x.link = 0;
            ++hits[i][5];
            _fault(i, FEEL);
        } catch {}
    }

    function handleStepB(uint256 seed) external {
        (bool ok, uint256 k) = _pick(seed, waits.length, 2);
        if (!ok) return;
        Wait storage x = waits[k];
        uint8 i = x.tok;
        try this.doStepB(i, x.nf, _next()) {
            _paidB(x);
            _expectCredit(i, bob, x.nf);
            ++hits[i][6];
        } catch {}
    }

    /// Step B of `x` landed in either form: its value in the accounts, its public fee paid.
    function _paidB(Wait storage x) internal {
        uint8 i = x.tok;
        waitB[i] -= W + x.feeB;
        paidPub[i] += x.feeB;
        paidHid[i] += W;
        acc[i] += int256(uint256(W));
        x.stepB = false;
        _fault(i, x.feeB);
    }

    function handleRagequit(uint256 seed) external {
        (bool ok, uint256 k) = _pick(uint128(seed), notes.length, 3);
        if (!ok) return;
        Note storage x = notes[k];
        uint8 i = x.tok;
        uint8 payout = uint8(1 + (seed >> 128) % 2);
        uint256 s = _next();
        try this.doRagequit(i, x.depositNo, x.leaf, payout, x.v, s) {
            uint64 v = x.v;
            x.live = false;
            live[i] -= v;
            if (payout == 1) {
                paidPub[i] += v;
            } else {
                paidHid[i] += v;
                acc[i] += int256(uint256(v));
                _expectCredit(i, alice, _c(s));
            }
            ++hits[i][7];
        } catch {}
    }

    function handleExclude(uint256 seed) external {
        uint256 d = deposits[1];
        if (d == 0) return;
        uint64 n = uint64(seed % d);
        if (_excluded(toks[1], n)) return;
        try this.doExclude(n) {
            ++hits[1][8];
        } catch {}
    }

    // ------------------------------------------------------------------ the shadow's helpers

    /// A hidden payout under `nf` owes `ua` one pending slot, the next.
    function _expectCredit(uint8 i, bytes32 ua, PqzPoolDigest memory nf) internal {
        credits.push(Credit(i, ua, pendN[i][ua]++, nf));
    }

    /// The positive control (`FAULT=fee`): a fee-carrying receipt misbooked once in each ledger the invariants read: the
    /// fee kept in `totalShielded` though paid (`invariant_shieldPoolBalance`, `invariant_ledgerPartition`), a sink credit
    /// and a leaf counted for it (`invariant_reserved`, `invariant_capacity`).
    function _fault(uint8 i, uint256 fee) internal {
        if (!fault) return;
        address t = toks[i];
        vm.store(t, bytes32(PQZ_ROOT + 6), bytes32(NormalPqzToken(t).totalShielded() + fee));
        ++nPend[i];
        ++leaves[i];
    }

    function _next() internal returns (uint256) {
        return 7000 + 16 * ++seq;
    }

    /// The first item from `seed` (cyclic) of a list of `n` open for `what`: 0 a sink credit not consumed, 1 a link owed,
    /// 2 a step B owed after its link (`PoolLinkPending`), 3 a live deposit note.
    function _pick(uint256 seed, uint256 n, uint8 what) internal view returns (bool, uint256) {
        for (uint256 j; j < n; ++j) {
            uint256 k = (seed % n + j) % n;
            bool open = what == 0
                ? pends[k].open
                : what == 1
                    ? waits[k].link != 0
                    : what == 2 ? waits[k].stepB && waits[k].link == 0 : notes[k].live && notes[k].orig;
            if (open) return (true, k);
        }
        return (false, 0);
    }

    /// A live note of at least `need` from `seed`, if any.
    function _liveNote(uint256 seed, uint256 need) internal view returns (bool, uint256) {
        uint256 n = notes.length;
        for (uint256 j; j < n; ++j) {
            uint256 k = (seed % n + j) % n;
            if (notes[k].live && notes[k].v >= need) return (true, k);
        }
        return (false, 0);
    }

    /// Note `k` spent for `out`; its change a new live note (the change leaf always inserted).
    function _spendNote(uint256 k, uint64 out) internal {
        Note storage x = notes[k];
        uint8 i = x.tok;
        x.live = false;
        uint64 change = x.v - out;
        live[i] -= out;
        notes.push(Note(i, change, false, 0, 0, true));
        ++leaves[i];
    }

    /// The payees' public units on token `i`: the withdraw's recipient, the fee recipient (every pool fee),
    /// op 1's beneficiary, the verifier, the depositor's UA-ledger balance (a ragequit's payout 1).
    function _payeeUnits(uint256 i) internal view returns (uint256 u) {
        address t = toks[i];
        u = _bal(t, _payee()) + _bal(t, _feeTo()) + NormalPqzToken(t).balanceOf(address(0x0FF5EE))
            + IUALedger(t).balanceOfUA(alice) + IUALedger(t).balanceOfUA(bob);
    }

    // ------------------------------------------------------------------ the invariants

    /// forge-config: default.invariant.runs = 16
    /// forge-config: default.invariant.depth = 32
    function invariant_shieldPoolBalance() public view {
        for (uint256 i; i < 2; ++i) {
            NormalPqzToken t = NormalPqzToken(toks[i]);
            assertEq(
                t.balanceOf(MetaTxLib.SHIELD_POOL), t.totalShielded() * SCALE, "SHIELD_POOL == totalShielded * scale"
            );
        }
    }

    /// forge-config: default.invariant.runs = 16
    /// forge-config: default.invariant.depth = 32
    function invariant_ledgerPartition() public view {
        for (uint256 i; i < 2; ++i) {
            uint256 held = sinkV[i] + live[i] + waitL[i] + waitB[i];
            assertEq(deposited[i], held + paidPub[i] + paidHid[i], "deposited = held + paid out");
            assertEq(
                int256(NormalPqzToken(toks[i]).totalShielded()),
                acc[i] + int256(held),
                "totalShielded = accounts + held"
            );
            assertEq(_payeeUnits(i), pub0[i] + (paidPub[i] + outside[i]) * SCALE, "the public payouts on the payees");
        }
    }

    /// forge-config: default.invariant.runs = 16
    /// forge-config: default.invariant.depth = 32
    function invariant_reserved() public view {
        for (uint256 i; i < 2; ++i) {
            assertEq(IPqzPool(toks[i]).poolReservedLeaves(), nPend[i], "reservedLeaves = sink credits not consumed");
        }
    }

    /// forge-config: default.invariant.runs = 16
    /// forge-config: default.invariant.depth = 32
    function invariant_capacity() public view {
        for (uint256 i; i < 2; ++i) {
            IPqzPool p = IPqzPool(toks[i]);
            assertEq(p.poolNextIndex(), leaves[i], "leaves inserted");
            assertEq(p.poolDepositCount(), deposits[i], "deposits numbered");
            assertLt(uint256(p.poolNextIndex()) + p.poolReservedLeaves(), uint256(1) << 32, "within the tree");
        }
    }

    /// Review E-4: every hidden payout is a pending credit of its receiver: the count (no other entry of the run credits
    /// `alice` or `bob`), and each slot holds its own entry's blob.
    /// forge-config: default.invariant.runs = 16
    /// forge-config: default.invariant.depth = 32
    function invariant_payoutCredits() public view {
        for (uint256 i; i < 2; ++i) {
            IPqzToken t = IPqzToken(toks[i]);
            assertEq(t.pqzAccount(alice, 0).pendingCount, pendN[i][alice], "the ragequits' credits");
            assertEq(t.pqzAccount(bob, 0).pendingCount, pendN[i][bob], "step B's credits");
        }
        for (uint256 k; k < credits.length; ++k) {
            Credit storage c = credits[k];
            address t = toks[c.tok];
            bytes32 ref = keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", EnvKit.codeUidOf(t), t, c.nf));
            bytes memory blob = IPqzToken(t).pqzEntryBlob(ref);
            assertGt(blob.length, 0, "the entry's blob");
            address at = address(uint160(IPqzToken(t).pqzPending(c.ua, 0, c.slot) >> 96));
            assertEq(keccak256(SSTORE2.read(at)), keccak256(blob), "the slot is the entry's");
        }
    }

    function _all() internal view virtual {
        invariant_payoutCredits();
        invariant_shieldPoolBalance();
        invariant_ledgerPartition();
        invariant_reserved();
        invariant_capacity();
    }

    // ------------------------------------------------------------------ scripted

    /// The handler reaches every entry in one scripted order, the four invariants after each receipt: on both tokens every
    /// entry but the link and the exclusion, which are kind 13's (kind 4 has no link and association mode `ALL`).
    /// A seed of `2^256 − 1` picks without an overflow (a found sequence: a public deposit, two step As, the link).
    function test_maxSeed_picks() public {
        this.handlePublic(44703823708112829946345931765306470);
        this.handleStepA(type(uint256).max);
        this.handleStepA(type(uint256).max - 1);
        this.handleLink(type(uint256).max);
        this.handleRagequit(type(uint256).max);
        _all();
    }

    function test_handlerReachesEveryEntry() public {
        if (fault) return;
        for (uint8 i; i < 2; ++i) {
            for (uint256 k; k < 3; ++k) {
                _h(0, i); // three public deposits
            }
            _h(1, i); // step 1, then its step 2
            _h(2, pends.length - 1);
            _h(3, _noteOf(i, uint256(AMT) + FEEW + FEEL)); // a withdraw
            _h(4, _noteOf(i, uint256(W) + FEEW + FEEB + FEEL)); // step A
        }
        for (uint256 k; k < waits.length; ++k) {
            _h(5, k); // the links (kind 13's withdraw and step A)
        }
        for (uint256 k; k < waits.length; ++k) {
            _h(6, k); // step B on both
        }
        for (uint8 i; i < 2; ++i) {
            _h(7, _origOf(i)); // a ragequit, payout 1
            _h(7, _origOf(i) | (uint256(1) << 128)); // payout 2
        }
        assertEq(credits.length, 4, "a step B and a hidden ragequit on each token");
        _h(8, 0); // an exclusion on kind 13
        for (uint256 i; i < 2; ++i) {
            for (uint256 j; j < 9; ++j) {
                if (i == 0 && (j == 5 || j == 8)) continue;
                assertGt(hits[i][j], 0, string.concat("token ", vm.toString(i), " entry ", vm.toString(j), " reached"));
            }
        }
    }

    /// The first live note of token `i` worth at least `need`.
    function _noteOf(uint8 i, uint256 need) internal view returns (uint256 k) {
        for (; k < notes.length; ++k) {
            if (notes[k].tok == i && notes[k].live && notes[k].v >= need) return k;
        }
        revert("no note");
    }

    /// The first live deposit note of token `i`.
    function _origOf(uint8 i) internal view returns (uint256 k) {
        for (; k < notes.length; ++k) {
            if (notes[k].tok == i && notes[k].live && notes[k].orig) return k;
        }
        revert("no deposit note");
    }

    function _h(uint256 kind, uint256 seed) internal {
        if (kind == 0) this.handlePublic(seed);
        if (kind == 1) this.handleStep1(seed);
        if (kind == 2) this.handleStep2(seed);
        if (kind == 3) this.handleWithdraw(seed);
        if (kind == 4) this.handleStepA(seed);
        if (kind == 5) this.handleLink(seed);
        if (kind == 6) this.handleStepB(seed);
        if (kind == 7) this.handleRagequit(seed);
        if (kind == 8) this.handleExclude(seed);
        _all();
    }

    /// The merged hidden withdraw's ledger line (PQP-0027), once, on a `PRECOMPILE` token where the set merges, after its
    /// scripted op 10 receipt: the shield pool backs `totalShielded`, the deposit is the fee paid plus the hidden payout
    /// (the payout a PQZ credit: `totalShielded − fee`), no reserve.
    function test_mergedWithdraw_ledger() public {
        if (!PqzSet.POOL_MERGED_WITHDRAW) return;
        address m = _make(V(4, false, 0, ALL, true, false, true));
        uint256 total = NormalPqzToken(m).totalShielded();
        MerkleRow memory row = _merkleRows(PqzSet.NAME, "append-seq", "mds")[0];
        pq.loadRow(row.input, row.output);
        PqzPoolWithdrawHidden memory w;
        (w.chainUid, w.token, w.root, w.nullifier) = (EnvKit.codeUidOf(m), m, _root(m), _c(9010));
        (w.changeLeaf.w0, w.changeLeaf.w1) =
        (uint256(bytes32(_slice(row.input, 32, 32))), uint256(bytes32(_slice(row.input, 64, 32))));
        (w.salt, w.recipient, w.fee, w.feeRecipient) = (bytes16(uint128(9010)), bob, FEEW, _feeTo());
        w.validUntilBlock = uint64(_vub());
        PqzPoolOutput memory o = _outR(9020, true).o;
        bytes memory st = IPqzPool(m).poolWithdrawHiddenStatement(w, o);
        pq.accept(abi.encodePacked(uint8(10), uint32(st.length), st, P));
        uint256 feeTo0 = _bal(m, _feeTo());
        IPqzPool(m).mtxPoolWithdrawHidden(w, o, P, noVerdict());
        assertEq(
            NormalPqzToken(m).balanceOf(MetaTxLib.SHIELD_POOL), NormalPqzToken(m).totalShielded() * SCALE, "balance"
        );
        assertEq(NormalPqzToken(m).totalShielded(), total - FEEW, "partition: only the fee leaves the shielded set");
        assertEq(_bal(m, _feeTo()), feeTo0 + uint256(FEEW) * SCALE, "the fee paid");
        assertEq(IPqzPool(m).poolReservedLeaves(), 0, "reserved");
    }
}

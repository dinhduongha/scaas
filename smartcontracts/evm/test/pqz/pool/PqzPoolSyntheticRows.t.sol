// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IPqzPoolSigned} from "./PqzPoolDepositHidden.t.sol";
import {PqzPoolScriptBase} from "./PqzPoolGas.t.sol";
import {PoolPrices} from "./PqzPoolSecondAuditorGas.t.sol";
import {transferJson} from "../../merge/PqzPairs.t.sol";
import {schedulePrice, scheduleWord} from "../helpers/PqzPrices.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {sgPinKey} from "../../gas/SdkGasOps.sol";
import {nid} from "../../helpers/Ids.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IPqzSecondAuditor} from "../../../src/pqz/IPqzSecondAuditor.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {
    PqzPoolAspRoot,
    PqzPoolDelivery,
    PqzPoolDigest,
    PqzPoolLink,
    PqzPoolLinkOpen,
    PqzPoolNoteIn,
    PqzPoolOutput,
    PqzPoolPublicDeposit,
    PqzPoolRagequit,
    PqzPoolWithdraw,
    PqzPoolWithdrawHidden,
    PqzPoolWithdrawStepA,
    PqzPoolWithdrawStepB
} from "../../../src/pqz/pool/PqzPoolTypes.sol";

/// @notice The pool's rows of the SDK's table that the fixture tokens' scripts leave out, at the design set (the columns of PQP-0118,
///         `clients/scaas-sdk/gas`): every payout with a second auditor C (SAU-0025 to SAU-0027, SAU-0070) on a `PRECOMPILE` and an
///         `OFFCHAIN` token, and every proof-carrying entry without C on an `OFFCHAIN` one, its record with the proof in the call
///         (`PROOF`) and with the proof's hash alone and no proof in the call (`HASH`), with openings where the entry has an output.
///
///         A synthetic entry each, on a token of its own at the entry's dearest state: the first of its kind on the token, every payee
///         holding nothing (step B's fee goes to another payee than step A's), the auditor replaced once, a memo in the creator's
///         mode, a salt, a fee paid in public units (a hidden payout pays no hidden fee: the pool has none). A `PRECOMPILE` token asks a
///         stand-in that costs the row of the tree's own schedule (`PoolPrices`); an `OFFCHAIN` token's precompile is code that stops
///         at once, so none of these calls it, and its verdict is one native signature, in the row (a verifier of another kind adds its
///         own verify row). The execution is the meter's: most of these stand on the calldata's floor (EIP-7976). Pinned in the SDK's
///         file alone, by the scripts' names with what they do not name after them: `_public` or `_hidden`, `_delivery`, `_hash`,
///         `_opening`. UNAUDITED.
contract PqzPoolSyntheticRowsTest is PqzPoolScriptBase {
    enum Entry {
        HiddenIn,
        Complete,
        PublicIn,
        Withdraw,
        StepA,
        StepB,
        Link,
        ExitPublic,
        ExitHidden,
        Merged
    }

    bytes32 internal constant PAY_ID = keccak256("payment");
    bytes internal constant SEEN = "the proof the verifier had";
    bytes32 internal cAud;
    /// The settings of the rows of one test.
    bool internal withC;
    bool internal open;

    function setUp() public override {
        vm.skip(keccak256(bytes(PqzSet.NAME)) != keccak256("n2304-kmax4096"));
        super.setUp();
        cAud = _pqzUA(_pk(190), 190);
    }

    // ------------------------------------------------------------------ the tokens of one test

    /// Every token of the entry's columns, on kind `kind`, then every mock out and each token's row. An `OFFCHAIN` token's rows are
    /// of both hash matrices, `matrix` and the other.
    function _rows(Entry e, uint8 kind, bool off, uint8 matrix) internal {
        V[] memory vs = _columns(e, kind, off, matrix);
        if (off) {
            (V[] memory one, V[] memory two) = (vs, _columns(e, kind, off, 1 - matrix));
            vs = new V[](2 * one.length);
            for (uint256 i; i < one.length; ++i) {
                (vs[i], vs[one.length + i]) = (one[i], two[i]);
            }
        }
        address[] memory ts = new address[](vs.length);
        vOpening = open;
        for (uint256 i; i < vs.length; ++i) {
            // without the merged form's conditions broken a `PRECOMPILE` token has the two steps with a tax feature alone
            bool taxOnly = !off && e != Entry.Merged && vs[i].assoc == ALL && !vs[i].l && matrix == 0;
            ts[i] = taxOnly ? _makeTaxed(vs[i], "-TAX") : _make(vs[i]);
            if (off && withC) _scoped(cAud, ts[i], _spk(++keySeed), open);
        }
        vOpening = false;
        _unmock(); // after every token: a creation reads the mocked answers
        for (uint256 i; i < vs.length; ++i) {
            uint256 fmp; // each row's memory released after it, as `PqzPoolScriptBase._from`
            assembly ("memory-safe") { fmp := mload(0x40) }
            uint256 snap = vm.snapshotState();
            if (vs[i].u) _auditorReplaced(ts[i]);
            if (off) vm.etch(PQZ, hex"fe");
            _entryRow(e, vs[i], ts[i], false);
            vm.revertToState(snap);
            bool delivers = e == Entry.HiddenIn || e == Entry.PublicIn
                || (vs[i].c && (e == Entry.Withdraw || e == Entry.StepA || e == Entry.Merged));
            if (delivers) {
                snap = vm.snapshotState();
                if (vs[i].u) _auditorReplaced(ts[i]);
                if (off) vm.etch(PQZ, hex"fe");
                _entryRow(e, vs[i], ts[i], true);
                vm.revertToState(snap);
            }
            assembly ("memory-safe") { mstore(0x40, fmp) }
        }
    }

    /// The tokens the entry's columns tell apart.
    function _columns(Entry e, uint8 kind, bool off, uint8 matrix) internal view returns (V[] memory vs) {
        vs = new V[](12);
        uint256 n;
        if (e == Entry.HiddenIn || e == Entry.Complete || e == Entry.PublicIn) {
            // the association tree's step: none, 1 under Cauchy, 2 under Poseidon2
            for (uint256 i; i < 4; ++i) {
                if (i & 1 != 0 && e != Entry.HiddenIn) continue; // the auditor's copy is the hidden deposit's alone
                bool chain = i & 2 != 0;
                vs[n++] = V(12, off, matrix, chain ? CHAIN : ALL, chain, false, i & 1 != 0);
            }
        } else {
            for (uint256 i; i < 12; ++i) {
                (bool named, bool c, uint256 lu) = (i >= 6, (i / 3) & 1 != 0, i % 3); // no link without the auditor
                (bool l, bool u) = (lu == 2, lu != 0);
                if (e == Entry.Link && !l) continue;
                if (e == Entry.Merged && (named || l)) continue;
                // the public withdraw names no auditor without its link; an exit has neither link nor association
                if (e == Entry.Withdraw && lu == 0) continue;
                if ((e == Entry.ExitPublic || e == Entry.ExitHidden) && (named || l)) continue;
                vs[n++] = V(kind, off, matrix, named ? NAMED : ALL, c, l, u);
                if (!off && e != Entry.Merged && !named && !l && matrix == 0) vs[n - 1].kind = 12;
            }
        }
        assembly ("memory-safe") { mstore(vs, n) }
    }

    // ------------------------------------------------------------------ one row

    function _off(address t) internal view returns (bool) {
        return IPqzToken(t).pqzVerifyConfig().pqzVerifyMode == PqzCore.OFFCHAIN;
    }

    /// The call's proof of `n` bytes, none where the token keeps the proof's hash alone.
    function _proofOf(uint256 n) internal view returns (bytes memory) {
        return pCarry == PqzCore.CARRY_HASH ? bytes("") : _filler(n);
    }

    /// The answer to `proof` over `st`: the verifier's verdict, or the precompile at the schedule's price of `op`.
    function _answer(address t, uint8 op, bytes32 psid, bytes memory st, bytes memory proof)
        internal
        returns (IPqzToken.PqzSignedVerdict memory)
    {
        if (_off(t)) return _verdict(t, psid, st, proof.length == 0 ? SEEN : proof);
        bool mds = IPqzPool(t).poolConfig().hashMatrix == 0;
        bytes32 input = keccak256(abi.encodePacked(op, uint32(st.length), st, proof));
        uint256 append = scheduleWord(mds ? "poolAppendMdsGas" : "poolAppendP2Gas");
        vm.etch(PQZ, address(new PoolPrices(schedulePrice(op, psid, st.length), append, _c(0xD), input)).code);
        return noVerdict();
    }

    function _entryRow(Entry e, V memory v, address t, bool full) internal {
        (bytes memory cd, string memory entry) = _call(e, v, t, full);
        string memory k = _key(entry, _name(v));
        if (e == Entry.ExitPublic) k = string.concat(k, "_public");
        if (e == Entry.ExitHidden) k = string.concat(k, "_hidden");
        if (full) k = string.concat(k, "_delivery");
        if (pCarry == PqzCore.CARRY_HASH) k = string.concat(k, "_hash");
        if (open) k = string.concat(k, "_opening");
        uint256 used = meter.measure(t, cd);
        uint256 state = uint256(int256(vm.lastCallGas().gasStateUsed));
        uint256 regular = used - state - meterDelta;
        sgPinKey(string.concat(k, "_regular"), regular);
        sgPinKey(string.concat(k, "_state"), state);
        sgPinKey(k, regular + state);
        sgPinKey(string.concat(k, "_calldata"), cd.length);
    }

    function _call(Entry e, V memory v, address t, bool full) internal returns (bytes memory, string memory) {
        if (e == Entry.HiddenIn) return (_hiddenIn(v, t, full), "mtxPoolDepositHidden_UAEnvelope");
        if (e == Entry.Complete) return (_complete(t), "mtxPoolDepositComplete");
        if (e == Entry.PublicIn) {
            PqzPoolPublicDeposit memory p = _pub(t, D1, 0, 0x5A17);
            if (full) p.delivery = _dFull(900);
            _give(t, alice, uint256(D1) * SCALE);
            return (abi.encodeCall(IPqzPool.mtxPoolDepositPublic, (p, _pqAuth())), "mtxPoolDepositPublic");
        }
        if (e == Entry.Withdraw) return (_out(v, t, full), "mtxPoolWithdraw");
        if (e == Entry.StepA) {
            return
                (
                    _stepACall(v, t, 700, full, false),
                    withC ? "mtxPoolWithdrawStepASecondAuditor" : "mtxPoolWithdrawStepA"
                );
        }
        if (e == Entry.StepB) {
            return (_stepBCall(v, t), withC ? "mtxPoolWithdrawStepBSecondAuditor" : "mtxPoolWithdrawStepB");
        }
        if (e == Entry.Link) {
            _must(t, _out(v, t, false)); // the withdraw: the link pays its amount and both fees
            return (_linkCall(t, _c(700)), "mtxPoolLink");
        }
        if (e == Entry.Merged) return (_mergedCall(v, t, full), "mtxPoolWithdrawHiddenSecondAuditor");
        return (_exit(v, t, e == Entry.ExitPublic ? 1 : 2), "mtxPoolRagequit");
    }

    function _must(address t, bytes memory cd) internal {
        (bool ok, bytes memory ret) = t.call(cd);
        if (!ok) {
            assembly ("memory-safe") { revert(add(ret, 32), mload(ret)) }
        }
    }

    function _po(uint256 seed) internal pure returns (IPqzToken.PqzOpening memory o) {
        (o.mlkemCt, o.x25519Eph, o.sealedSeed) =
        (_blob(seed, PqzCore.MLKEM_CT), keccak256(abi.encode("eph", seed)), _blob(seed + 1, PqzCore.SEALED_SEED));
    }

    /// The output of a hidden payout, its openings on a token that carries them; `hash` over them and, if given, C's.
    function _output(V memory v, uint256 seed, IPqzToken.PqzOpening memory c)
        internal
        view
        returns (PqzPoolOutput memory o, bytes32 hash)
    {
        o = _outH(seed, v.u).o;
        if (!open) return (o, 0);
        o.openingTo = _po(seed + 10);
        if (v.u) o.openingAuditor = _po(seed + 20);
        hash = withC
            ? keccak256(abi.encode(o.openingTo, o.openingAuditor, c))
            : keccak256(abi.encode(o.openingTo, o.openingAuditor));
    }

    function _memoOf(V memory v) internal pure returns (PqzPoolDigest memory m) {
        if (v.c) m.w0 = _c(704).w0 & ~uint256(type(uint128).max); // the two lanes a memo has
    }

    /// The association provider's root where the token has one.
    function _asp(V memory v, address t) internal returns (PqzPoolDigest memory r) {
        if (v.assoc != NAMED) return r;
        r = _c(706);
        IPqzPool(t).mtxPoolPostAspRoot(PqzPoolAspRoot(EnvKit.codeUidOf(t), t, r, 0, 0, uint64(_vub())), _pqAuth());
    }

    // ------------------------------------------------------------------ the deposits

    /// Step 1 by the enveloped entry, signed by a native key, over its own statement under the envelope's binding.
    function _hiddenIn(V memory v, address t, bool full) internal returns (bytes memory) {
        IPqzToken.PqzTransferArgs memory a = _sinkArgs(t, 800, v.u);
        if (open) {
            a.uFrom = _blob(810, PqzCt.PK); // the sink reads no opening: `openingTo` stays empty (PQP-0020)
            if (v.u) a.openingAuditor = _po(821);
        }
        PqzPoolDelivery memory d = full ? _dFull(900) : _dEmpty();
        // the list's word past its end in use: a deposit above number 0 (`PqzPoolScriptBase._inUse`)
        bytes32 list = keccak256(abi.encode(a.fromUA, ROOT + S_DEPOSITS_OF));
        vm.store(t, keccak256(abi.encode(list)), bytes32(type(uint256).max));
        MetaTxLib.UAEnvelope memory u = _uaEnv(NormalPqzToken(t).mtxNonce(MetaTxLib.pad(signer), LANE));
        bytes memory st = IPqzPool(t).poolDepositHiddenStatement(a, _c(801), d, _uaBindingOf(NormalPqzToken(t), u));
        // op 1's largest proof, with openings that of `R_TX_SPLIT` (`PqzThreeKeysGas.t.sol`)
        bytes memory proof = pCarry == PqzCore.CARRY_HASH ? bytes("") : open ? _filler(61_276) : _op1Proof();
        IPqzToken.PqzSignedVerdict memory y =
            _verdict(t, NormalPqzToken(t).proofSystemId(), st, proof.length == 0 ? SEEN : proof);
        x.t = t;
        IUARegistry.UASig memory auth = _twinAuth(u, transferJson(a), _c(801), d, proof);
        return abi.encodeCall(IPqzPoolSigned.mtxPoolDepositHidden, (u, a, _c(801), d, proof, _pqAuth(), "", auth, y));
    }

    /// Step 2 of deposit 1, the token's first completion.
    function _complete(address t) internal returns (bytes memory) {
        for (uint256 i; i < 2; ++i) {
            IPqzToken.PqzTransferArgs memory a = _sinkArgs(t, 830 + 10 * i, false);
            bytes memory st1 = IPqzPool(t).poolDepositHiddenStatement(a, _c(840 + i), _dEmpty(), 0);
            IPqzToken.PqzSignedVerdict memory y1 = _verdict(t, NormalPqzToken(t).proofSystemId(), st1, P);
            IPqzPool(t).mtxPoolDepositHidden(a, _c(840 + i), _dEmpty(), P, _pqAuth(), "", y1);
            vm.roll(block.number + 1);
        }
        PqzPoolNoteIn memory n = _n(t, 1, _c(850));
        bytes memory st = IPqzPool(t).poolNoteInStatement(n);
        bytes memory proof = _proofOf(_maxProof("NOTE-IN"));
        return
            abi.encodeCall(
                IPqzPool.mtxPoolDepositComplete, (n, proof, _answer(t, 8, IPqzPool(t).poolPsid(), st, proof))
            );
    }

    // ------------------------------------------------------------------ the payouts

    function _out(V memory v, address t, bool full) internal returns (bytes memory) {
        PqzPoolWithdraw memory w = _w(t, 700);
        w.aspRoot = _asp(v, t);
        w.vMemo = _memoOf(v);
        if (full) w.delivery = _dFull(900);
        if (v.l) (w.linkCommit, w.feeL) = (_c(705), FEEL);
        bytes memory st = IPqzPool(t).poolWithdrawStatement(w);
        bytes memory proof = _proofOf(_maxProof("WITHDRAW"));
        return abi.encodeCall(IPqzPool.mtxPoolWithdraw, (w, proof, _answer(t, 9, IPqzPool(t).poolPsid(), st, proof)));
    }

    /// `quick`: a step A that is no row, its proof short.
    function _stepACall(V memory v, address t, uint256 seed, bool full, bool quick) internal returns (bytes memory) {
        PqzPoolWithdrawStepA memory w = _sa(t, seed);
        w.aspRoot = _asp(v, t);
        w.vMemo = _memoOf(v);
        if (full) w.delivery = _dFull(900);
        if (v.l) (w.linkCommit, w.feeL) = (_c(705), FEEL);
        bytes memory proof = quick ? P : _proofOf(_maxProof("WITHDRAW-COMMIT"));
        bytes32 id = IPqzPool(t).poolPsid();
        if (!withC) {
            bytes memory st = IPqzPool(t).poolStepAStatement(w);
            return abi.encodeCall(IPqzPool.mtxPoolWithdrawStepA, (w, proof, _answer(t, 9, id, st, proof)));
        }
        IPqzSecondAuditor.PqzPoolWithdrawStepASecondAuditorArgs memory a =
            IPqzSecondAuditor.PqzPoolWithdrawStepASecondAuditorArgs(cAud, PAY_ID);
        bytes memory s2 = IPqzSecondAuditor(t).poolStepASecondAuditorStatement(w, a);
        return abi.encodeCall(
            IPqzSecondAuditor.mtxPoolWithdrawStepASecondAuditor, (w, a, proof, _answer(t, 9, id, s2, proof))
        );
    }

    function _linkCall(address t, PqzPoolDigest memory nf) internal returns (bytes memory) {
        PqzPoolLink memory k = _lk(720).k;
        PqzPoolLinkOpen memory o = _lo(t, nf, k);
        bytes memory st = IPqzPool(t).poolLinkStatement(o, k);
        bytes memory proof = _proofOf(_maxProof("LINK"));
        return abi.encodeCall(IPqzPool.mtxPoolLink, (o, k, proof, _answer(t, 14, IPqzPool(t).poolPsid(), st, proof)));
    }

    function _stepBCall(V memory v, address t) internal returns (bytes memory) {
        _must(t, _stepACall(v, t, 700, false, true));
        if (v.l) _must(t, _linkCall(t, _c(700)));
        PqzPoolWithdrawStepB memory b = _sb(_sa(t, 700));
        b.feeRecipient = nid(address(0xFEE6));
        IPqzSecondAuditor.PqzPoolWithdrawStepBSecondAuditorArgs memory a;
        PqzPoolOutput memory o;
        if (withC && open) a.openingSecondAuditor = _po(760);
        (o, b.openingsHash) = _output(v, 730, a.openingSecondAuditor);
        if (!withC) {
            bytes memory st = IPqzPool(t).poolStepBStatement(b, o);
            bytes memory proof = _proofOf(_maxProof("NOTE-OUT"));
            return abi.encodeCall(
                IPqzPool.mtxPoolWithdrawStepB, (b, o, proof, _answer(t, 11, IPqzPool(t).poolPsid(), st, proof))
            );
        }
        a.vSecondAuditor = PqzCt.packMem(_blob(750, PqzCt.V));
        bytes memory s2 = IPqzSecondAuditor(t).poolStepBSecondAuditorStatement(b, o, a);
        bytes memory p2 = _proofOf(_maxProof("stmts-aud2.json", "NOTE-OUT-AUD2"));
        bytes32 id = IPqzSecondAuditor(t).poolSecondAuditorPsid();
        return
            abi.encodeCall(
                IPqzSecondAuditor.mtxPoolWithdrawStepBSecondAuditor, (b, o, a, p2, _answer(t, 20, id, s2, p2))
            );
    }

    /// The merged payout with C: a `PRECOMPILE` token of the Cauchy matrix alone.
    function _mergedCall(V memory v, address t, bool full) internal returns (bytes memory) {
        PqzPoolWithdrawHidden memory w;
        (w.chainUid, w.token, w.root) = (EnvKit.codeUidOf(t), t, _root(t));
        (w.nullifier, w.changeLeaf, w.vMemo) = (_c(700), _c(701), _memoOf(v));
        w.salt = bytes16(uint128(700));
        (w.recipient, w.fee, w.feeRecipient) = (bob, WFEE, _feeTo());
        if (full) w.delivery = _dFull(900);
        w.validUntilBlock = uint64(_vub());
        PqzPoolOutput memory o = _outH(730, v.u).o;
        IPqzSecondAuditor.PqzPoolWithdrawHiddenSecondAuditorArgs memory a;
        (a.secondAuditorUA, a.payId, a.vSecondAuditor) = (cAud, PAY_ID, PqzCt.packMem(_blob(750, PqzCt.V)));
        bytes memory st = IPqzSecondAuditor(t).poolWithdrawHiddenSecondAuditorStatement(w, o, a);
        bytes memory proof = _filler(_maxProof("stmts-aud2.json", "WITHDRAW-HIDDEN-AUD2"));
        IPqzToken.PqzSignedVerdict memory y = _answer(t, 21, IPqzSecondAuditor(t).poolSecondAuditorPsid(), st, proof);
        return abi.encodeCall(IPqzSecondAuditor.mtxPoolWithdrawHiddenSecondAuditor, (w, o, a, proof, y));
    }

    /// The depositor's exit of a public deposit: its first, as the token's first spend.
    function _exit(V memory v, address t, uint8 payout) internal returns (bytes memory) {
        PqzPoolPublicDeposit memory p = _pub(t, D1, 0, 0x5A17);
        _give(t, alice, uint256(D1) * SCALE);
        IPqzPool(t).mtxPoolDepositPublic(p, _pqAuth());
        PqzPoolRagequit memory r = _rq(t, 0, 0, payout, 700);
        PqzPoolOutput memory o;
        IPqzToken.PqzOpening memory none;
        if (payout == 2) (o, r.openingsHash) = _output(v, 730, none);
        bytes memory st = IPqzPool(t).poolRagequitStatement(r, o);
        bytes memory proof = _proofOf(_maxProof(payout == 1 ? "RAGEQUIT-PUB" : "RAGEQUIT-HID"));
        IPqzToken.PqzSignedVerdict memory y = _answer(t, 12, IPqzPool(t).poolPsid(), st, proof);
        return abi.encodeCall(IPqzPool.mtxPoolRagequit, (r, o, proof, _pqAuth(), y));
    }

    // ------------------------------------------------------------------ the rows: C on a PRECOMPILE token

    function _second(Entry e, uint8 kind, uint8 matrix) internal {
        withC = true;
        _rows(e, kind, false, matrix);
    }

    function test_sdkGas_poolSecond_merged() public {
        _second(Entry.Merged, 4, 0);
    }

    function test_sdkGas_poolSecond_merged_regulated() public {
        _second(Entry.Merged, 12, 0);
    }

    function test_sdkGas_poolSecond_stepA_mds() public {
        _second(Entry.StepA, 4, 0);
    }

    function test_sdkGas_poolSecond_stepA_mds_regulated() public {
        _second(Entry.StepA, 12, 0);
    }

    function test_sdkGas_poolSecond_stepA_p2() public {
        _second(Entry.StepA, 4, 1);
    }

    function test_sdkGas_poolSecond_stepA_p2_regulated() public {
        _second(Entry.StepA, 12, 1);
    }

    function test_sdkGas_poolSecond_stepB_mds() public {
        _second(Entry.StepB, 4, 0);
    }

    function test_sdkGas_poolSecond_stepB_mds_regulated() public {
        _second(Entry.StepB, 12, 0);
    }

    function test_sdkGas_poolSecond_stepB_p2() public {
        _second(Entry.StepB, 4, 1);
    }

    function test_sdkGas_poolSecond_stepB_p2_regulated() public {
        _second(Entry.StepB, 12, 1);
    }

    // ------------------------------------------------------------------ the rows: an OFFCHAIN token, under both hash matrices

    /// `carry` 0 the proof in the call, 1 its hash alone.
    function _offchain(Entry e, bool second_, bool open_, uint8 carry) internal {
        (withC, open, pCarry) = (second_, open_, carry);
        _rows(e, 12, true, 0);
    }

    function test_sdkGas_poolOffchain_depositHidden() public {
        _offchain(Entry.HiddenIn, false, false, 0);
    }

    function test_sdkGas_poolOffchain_depositHidden_hash() public {
        _offchain(Entry.HiddenIn, false, false, 1);
    }

    function test_sdkGas_poolOffchain_depositComplete() public {
        _offchain(Entry.Complete, false, false, 0);
    }

    function test_sdkGas_poolOffchain_depositComplete_hash() public {
        _offchain(Entry.Complete, false, false, 1);
    }

    function test_sdkGas_poolOffchain_depositPublic() public {
        _offchain(Entry.PublicIn, false, false, 0);
    }

    /// No proof in the call, so nothing of it follows the token's setting: a row of its own all the same, as the key names it.
    function test_sdkGas_poolOffchain_depositPublic_hash() public {
        _offchain(Entry.PublicIn, false, false, 1);
    }

    function test_sdkGas_poolOffchain_withdraw() public {
        _offchain(Entry.Withdraw, false, false, 0);
    }

    function test_sdkGas_poolOffchain_withdraw_hash() public {
        _offchain(Entry.Withdraw, false, false, 1);
    }

    function test_sdkGas_poolOffchain_stepA() public {
        _offchain(Entry.StepA, false, false, 0);
    }

    function test_sdkGas_poolOffchain_stepA_hash() public {
        _offchain(Entry.StepA, false, false, 1);
    }

    function test_sdkGas_poolOffchain_stepB() public {
        _offchain(Entry.StepB, false, false, 0);
    }

    function test_sdkGas_poolOffchain_stepB_hash() public {
        _offchain(Entry.StepB, false, false, 1);
    }

    function test_sdkGas_poolOffchain_link() public {
        _offchain(Entry.Link, false, false, 0);
    }

    function test_sdkGas_poolOffchain_link_hash() public {
        _offchain(Entry.Link, false, false, 1);
    }

    function test_sdkGas_poolOffchain_ragequitPublic() public {
        _offchain(Entry.ExitPublic, false, false, 0);
    }

    function test_sdkGas_poolOffchain_ragequitPublic_hash() public {
        _offchain(Entry.ExitPublic, false, false, 1);
    }

    function test_sdkGas_poolOffchain_ragequitHidden() public {
        _offchain(Entry.ExitHidden, false, false, 0);
    }

    function test_sdkGas_poolOffchain_ragequitHidden_hash() public {
        _offchain(Entry.ExitHidden, false, false, 1);
    }

    function test_sdkGas_poolOffchain_depositHidden_opening() public {
        _offchain(Entry.HiddenIn, false, true, 0);
    }

    function test_sdkGas_poolOffchain_depositHidden_opening_hash() public {
        _offchain(Entry.HiddenIn, false, true, 1);
    }

    function test_sdkGas_poolOffchain_stepB_opening() public {
        _offchain(Entry.StepB, false, true, 0);
    }

    function test_sdkGas_poolOffchain_stepB_opening_hash() public {
        _offchain(Entry.StepB, false, true, 1);
    }

    function test_sdkGas_poolOffchain_ragequitHidden_opening() public {
        _offchain(Entry.ExitHidden, false, true, 0);
    }

    function test_sdkGas_poolOffchain_ragequitHidden_opening_hash() public {
        _offchain(Entry.ExitHidden, false, true, 1);
    }

    function test_sdkGas_poolOffchain_second_stepA() public {
        _offchain(Entry.StepA, true, false, 0);
    }

    function test_sdkGas_poolOffchain_second_stepA_hash() public {
        _offchain(Entry.StepA, true, false, 1);
    }

    function test_sdkGas_poolOffchain_second_stepB() public {
        _offchain(Entry.StepB, true, false, 0);
    }

    function test_sdkGas_poolOffchain_second_stepB_hash() public {
        _offchain(Entry.StepB, true, false, 1);
    }

    function test_sdkGas_poolOffchain_second_stepB_opening() public {
        _offchain(Entry.StepB, true, true, 0);
    }

    function test_sdkGas_poolOffchain_second_stepB_opening_hash() public {
        _offchain(Entry.StepB, true, true, 1);
    }
}

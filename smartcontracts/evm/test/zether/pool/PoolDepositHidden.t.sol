// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {IRegulatedToken} from "../../../src/regulated/IRegulatedToken.sol";
import {ComplianceRegistry} from "../../../src/regulated/ComplianceRegistry.sol";
import {NormalZetherToken} from "../../../src/zether/NormalZetherToken.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {IConfidentialToken} from "../../../src/confidential/IConfidentialToken.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {IZetherPool} from "../../../src/zether/pool/IZetherPool.sol";
import {poolAuditorReplaced, poolGasOf, poolGasRowInUse, poolStandIns} from "../../gas/SdkGasConfZetherPool.sol";
import {IZetherVerifier} from "../../../src/zether/IZetherVerifier.sol";
import {PoseidonBls} from "../../../src/zether/pool/PoseidonBls.sol";
import {IZetherPoolVerifier} from "../../../src/zether/pool/IZetherPoolVerifier.sol";
import {ZetherPoolStore} from "../../../src/zether/pool/ZetherPoolStore.sol";
import {ZetherPoolTypes} from "../../../src/zether/pool/ZetherPoolTypes.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {nid} from "../../helpers/Ids.sol";
import {Holder} from "../../as/helpers/RegFixture.sol";
import {ZetherKeys} from "../helpers/ZetherKeys.sol";
import {PoolEntryBase} from "./harness/PoolEntryFixture.t.sol";

/// @notice zether-pool L2 Task 18 (anonymity contract spec §5.1, ZAP-0015, ZAP-0016, ZAP-0005): the hidden deposit on the
///         rows of `entries.json` (zether-prover's transfer under the pool `opTag` over the statement digest, the pool
///         crate's deposit proof, Σ and PoK; each row's token and digests asserted first). The accepted deposit on a
///         `BUNDLE` and a commit-reveal token, with a beneficiary fee, with a delivery under `CREATOR` / `CHAIN_DERIVED`
///         (kind 10); each check of ZAP-0015 in its order with a two-fault row per neighbouring pair; the cheap counters
///         before any verify; the sink never credited; the copied pair refused by both transfer entries; the forged
///         value refused by Σ alone; two depositors' concurrent deposits. UNAUDITED.
contract PoolDepositHiddenTest is PoolEntryBase {
    /// Row 0's whole call (`gasTotalUsed`, the token's first deposit, bundle mode), measured. §10's estimate beside it:
    /// ≈ 7.52 M regular (transfer 3.98, Schnorr 0.15, verify 0.49, Σ 0.08, PoK 0.06, insert 2.69, ...) + ≈ 2.6 M state
    /// ≈ 10.1 M; the token's first deposit ≈ 13.5 M.
    // Task 18b: 6,059,419 -> 6,058,774 (the record's word); 6,058,774 -> 6,058,752 (the registry's dispatch with CTR-UA-0078's views)
    /// ABS-0001 to ABS-0012 (the token's dispatch and auditor checks with the auditor list): 6,058,752 -> 6,059,234.
    /// `UAKinds.name()` compares the derived kinds first: 6,059,234 -> 6,058,857.
    /// ZTX-0022 (the token refused as the beneficiary at a fee of 0 too): 6,058,857 -> 6,058,879.
    /// The second auditor's entries in the token's dispatch (SAU-0030), the SDK's row moved then and this one left behind: 6,062,802 -> 6,062,780.
    uint256 constant GAS_DEPOSIT_HIDDEN = 6_062_780;
    uint64 constant SANCTIONED = 1 << 16;
    /// `scaas.zether`'s namespace root (`namespaces.json` `.zether.root`)
    uint256 constant ZETHER_ROOT = 0xd1eef6cbeb7b383e0a92b3cb723053d5c39c76707d89da6b14ff91b83198ce00;
    /// a stale deposit's whole call, measured; the depositor's Schnorr verify alone adds more (EIP-2537 MSMs)
    uint256 constant CHEAP = 200_000;

    function setUp() public {
        _scenario();
        entries = vm.readFile(_path(ENTRIES));
    }

    function _expect(Row memory r, bytes memory err) internal {
        vm.expectRevert(err);
        _send(r);
    }

    function _sel(bytes4 s) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(s);
    }

    function _hPool(address t) internal view returns (bytes memory) {
        return abi.encode(IZetherPool(t).poolSink());
    }

    // ------------------------------------------------------------------ the accepted deposit

    /// Row 0: the record `R` with `Y_t1 = H_pool`, `acc` debited, `sendCounter + 1`, one leaf, one record, one label;
    /// the deposit proof was made under this call's statement digest (`ctx = D mod r`).
    function test_acceptedDeposit() public {
        Row memory r = _row(0);
        NormalZetherToken z = NormalZetherToken(r.t);
        IZetherToken.AccountState memory before = z.accountState(r.c.from.ua);
        uint256 shielded = z.totalShielded();
        bytes32[] memory zero = new bytes32[](1); // the transfer event's recipient word 0 (the sink is no UA)
        vm.expectEmit(true, true, true, true, r.t);
        emit IConfidentialToken.ConfidentialTransferMulti(
            r.entryRef, ZetherTypes.UA.unwrap(r.c.from.ua), 0, 0, r.m.sendCounter, zero, 1, address(0)
        );
        vm.expectEmit(true, true, false, true, r.t);
        emit IZetherPool.PoolDeposited(r.label, ZetherTypes.UA.unwrap(r.c.from.ua), 0, 1, r.entryRef);
        bytes32 label = _send(r);
        assertEq(label, r.label, "label (ZAP-0024, the transfer's own sendCounter)");
        IZetherToken.AccountState memory a = z.accountState(r.c.from.ua);
        assertEq(a.sendCounter, before.sendCounter + 1, "sendCounter + 1");
        assertTrue(keccak256(a.accC) != keccak256(before.accC), "acc debited");
        ZetherPoolTypes.ZetherPoolDepositRecord memory d = IZetherPool(r.t).poolDeposit(label);
        assertEq(d.depositor, ZetherTypes.UA.unwrap(r.c.from.ua));
        assertEq(d.entryRef, r.entryRef, "ref = entryRef");
        assertEq(d.source, 1, "source hidden");
        assertEq(d.leafIndex, 0);
        assertEq(d.sendCounter, r.m.sendCounter, "the signed counter, before the increment (ZAP-0010)");
        (, ZetherPoolTypes.ZetherPoolDepositRecord[] memory page) = IZetherPool(r.t).poolDeposits(0, 1);
        assertEq(page[0].sendCounter, r.m.sendCounter, "the page's");
        bytes32 slot = keccak256(abi.encode(label, uint256(ZetherPoolStore.SLOT) + 72));
        assertEq(
            uint64(uint256(vm.load(r.t, bytes32(uint256(slot) + 2))) >> 80), r.m.sendCounter, "slot three, byte 10"
        );
        assertEq(IZetherPool(r.t).poolLeaves(0, 1)[0], r.leaf);
        assertEq(IZetherPool(r.t).poolNextIndex(), 1, "one leaf");
        assertEq(IZetherPool(r.t).poolDepositCount(), 1, "one label");
        assertTrue(_contains(z.transferEntry(r.entryRef), _hPool(r.t)), "R holds Y_t1 = H_pool");
        assertEq(z.totalShielded(), shielded, "no fee: nothing leaves the shielded set");
        assertEq(IZetherPool(r.t).poolDeliveryCount(), 0, "a self-deposit stores no delivery");
    }

    /// ABS-0009: the deposit's transfer leg, on the paths of a named payment, reads no word of the list or of an assignment.
    function test_listAndAssignments_notRead() public {
        Row memory r = _row(0);
        bytes32[] memory uas = new bytes32[](1);
        uas[0] = ZetherTypes.UA.unwrap(r.c.from.ua);
        _assignAll(r.t, uas);
        vm.record();
        _send(r);
        _noListRead(r.t, uas);
        assertEq(NormalZetherToken(r.t).entryAuditorUA(r.entryRef), 0, "the shared auditor's entry");
    }

    /// A counter as debits of any kind leave it: above 2^32, its eight bytes all different, not the number of the sender's
    /// hidden deposits (none before it).
    uint64 constant FAR = 0x0102030405060708;

    /// Row `i` as its depositor signs it at the counter `FAR`, the account's own set there by `vm.store`. STAND-INS: the
    /// row's proofs are made at counter 0, so the transfer verifier, the pool's verifier set and G1MSM (the Σ link's and the
    /// opening PoK's equations) answer true from here on. Only what the token keeps and returns is under test; the
    /// control with real proofs, at counters 0 to 4, is `PoolStateVectors.t.sol` (`_checkDeposits`).
    function _rowAt(uint256 i) internal returns (Row memory r) {
        r = _row(i);
        bytes32 dep = ZetherTypes.UA.unwrap(r.c.from.ua);
        bytes32 slot = bytes32(uint256(keccak256(abi.encode(dep, ZETHER_ROOT + 8))) + 4);
        uint256 low = uint256(vm.load(r.t, slot)) & type(uint192).max;
        vm.store(r.t, slot, bytes32(low | (uint256(FAR) << 192)));
        assertEq(NormalZetherToken(r.t).accountState(r.c.from.ua).sendCounter, FAR, "the account's counter");
        r.m.sendCounter = FAR;
        (r.label, r.entryRef) = (_labelOf(r.t, dep, FAR), _entryRefOf(r.t, dep, FAR));
        _sign(r);
        vm.mockCall(
            address(ver), abi.encodeWithSelector(IZetherVerifier.verifyTransferMulti.selector), abi.encode(true)
        );
        vm.mockCall(sets[SET_OK], abi.encodeWithSelector(IZetherPoolVerifier.verify.selector), "");
        vm.mockCall(address(0x0c), bytes(""), new bytes(128));
    }

    /// The third slot of `label`'s record.
    function _packed(address t, bytes32 label) internal view returns (uint256) {
        bytes32 slot = keccak256(abi.encode(label, uint256(ZetherPoolStore.SLOT) + 72));
        return uint256(vm.load(t, bytes32(uint256(slot) + 2)));
    }

    /// ZAP-0010 (review V1-1, V1-3, F-1): the whole signed counter in the stored word, in the keyed view and in the page;
    /// the label and `entryRef` are the ones it gives.
    function test_counterFarFromTheDeposits() public {
        Row memory r = _rowAt(0);
        bytes32 label = _send(r);
        assertEq(label, r.label, "the label from the counter");
        assertEq(uint64(_packed(r.t, label) >> 80), FAR, "the stored counter");
        ZetherPoolTypes.ZetherPoolDepositRecord memory d = IZetherPool(r.t).poolDeposit(label);
        assertEq(d.sendCounter, FAR, "the keyed view's counter");
        assertEq(d.entryRef, r.entryRef, "entryRef from the counter");
        (bytes32[] memory labels, ZetherPoolTypes.ZetherPoolDepositRecord[] memory page) =
            IZetherPool(r.t).poolDeposits(0, 100);
        assertEq(labels.length, 1);
        assertEq(labels[0], label);
        assertEq(page[0].sendCounter, FAR, "the page's counter");
        assertEq(keccak256(abi.encode(page[0])), keccak256(abi.encode(d)), "the page's record is the keyed view's");
        assertEq(
            NormalZetherToken(r.t).accountState(r.c.from.ua).sendCounter, FAR + 1, "the account's, after the increment"
        );
    }

    /// ZAP-0010, ZAP-0025 (review V1-2): excluding a hidden deposit (row 4: kind 10, `CHAIN_DERIVED`) at that counter sets
    /// `excluded` (byte 9) in the packed word and changes nothing else of it.
    function test_exclusionKeepsTheCounter() public {
        Row memory r = _rowAt(4);
        bytes32 label = _send(r);
        uint256 before = _packed(r.t, label);
        assertEq(uint64(before >> 80), FAR);
        bytes32[32] memory siblings; // the only deposit: every sibling an empty subtree
        for (uint256 i; i < 32; ++i) {
            siblings[i] = bytes32(PoseidonBls.zero(i));
        }
        bytes32 word = NormalZetherToken(r.t).chainUid();
        vm.prank(issuer);
        IZetherPool(r.t).poolExclude(label, keccak256("case"), siblings, word);
        assertEq(_packed(r.t, label), before | (uint256(1) << 72), "only `excluded` moved");
        ZetherPoolTypes.ZetherPoolDepositRecord memory d = IZetherPool(r.t).poolDeposit(label);
        assertTrue(d.excluded);
        assertEq(d.sendCounter, FAR, "the counter kept");
    }

    /// Row 2: the inner fee to the beneficiary (its public units out of `SHIELD_POOL`, `totalShielded` lowered).
    function test_acceptedDeposit_beneficiaryFee() public {
        Row memory r = _row(2);
        NormalZetherToken z = NormalZetherToken(r.t);
        uint256 fee = z.confidentialFee();
        assertGt(fee, 0);
        uint256 shielded = z.totalShielded();
        uint256 pool = z.balanceOf(MetaTxLib.SHIELD_POOL);
        _send(r);
        assertEq(z.totalShielded(), shielded - fee, "totalShielded - fee");
        assertEq(z.balanceOf(MetaTxLib.SHIELD_POOL), pool - fee * SCALE, "fee units out of SHIELD_POOL");
    }

    /// CTR-ZTH-0005: the token itself is no beneficiary, on a kind 1, 10 and 11 token each, before the transfer's proof;
    /// beside it another native id gets past to the proof, which the changed statement fails.
    function test_beneficiaryTokenItself_refused() public {
        for (uint256 i; i < 6; ++i) {
            Row memory r = _row(i);
            r.m.beneficiaryUA = MetaTxLib.pad(r.t);
            _sign(r);
            _expect(r, abi.encodeWithSignature("TransferToSelf()"));
            r.m.beneficiaryUA = nid(address(0xFEE0));
            _sign(r);
            _expect(r, _sel(IZetherToken.ProofRejected.selector));
        }
    }

    /// Row 3: commit-reveal; the record and the sender memo zether-prover sealed (its `toUA_1 = 0` inside, sealed to the
    /// sender: L0's `transfer_pool.json` pins the plaintext) stored as sent.
    function test_acceptedDeposit_commitReveal() public {
        Row memory r = _row(3);
        bytes32 label = _send(r);
        bytes memory memo = NormalZetherToken(r.t).transferMemo(r.entryRef);
        assertEq(memo.length, 17 + 40, "salt, the sealed one-leg memo");
        assertEq(keccak256(memo), keccak256(vm.parseJsonBytes(entries, _k(3, "memo"))), "the memo as sent");
        assertTrue(_contains(NormalZetherToken(r.t).transferEntry(r.entryRef), _hPool(r.t)), "R holds Y_t1 = H_pool");
        assertEq(IZetherPool(r.t).poolDeposit(label).source, 1);
    }

    /// Row 4 (kind 10, `CREATOR`, `CHAIN_DERIVED`): the delivery stored with its leaf, the association leaf inserted.
    function test_acceptedDeposit_deliveryAndAssociation() public {
        Row memory r = _row(4);
        bytes32 label = _send(r);
        assertEq(IZetherPool(r.t).poolDeliveryCount(), 1);
        ZetherPoolTypes.ZetherPoolDeliveryRecord[] memory dr = IZetherPool(r.t).poolDeliveries(0, 1);
        assertEq(dr[0].leafIndex, 0);
        assertEq(keccak256(abi.encode(dr[0].delivery)), keccak256(abi.encode(r.delivery)));
        uint256 w = uint256(vm.load(r.t, bytes32(uint256(ZetherPoolStore.SLOT) + 138)));
        assertEq(uint32(w >> 32), 2, "assocWindow: the empty root and the deposit's");
        assertEq(IZetherPool(r.t).poolDeposit(label).source, 1);
    }

    /// Review fable E-2: row 4's signed deposit re-laid by a relayer, `delivery.creatorMemo` moved to the end of the
    /// calldata one byte short (its length word still 49), so a forwarded call's tail would supply the last byte: refused
    /// before any digest, with no reason (the calldata bound of the no-tail admission; before the fix the digests' call
    /// read the separator's first byte there). The same layout with all 49 bytes lands, the memo stored as signed (the
    /// control).
    function test_reLaidDeliveryFieldIntoTheTailRefused() public {
        Row memory r = _row(4);
        assertEq(r.delivery.creatorMemo.length, 49, "a CREATOR delivery");
        bytes memory cd = abi.encodeCall(
            IZetherPool.mtxPoolDepositHidden,
            (r.m, r.transferProof, r.leaf, r.sigma, r.depositProof, r.delivery, r.vub, r.auth)
        );
        uint256 snap = vm.snapshotState();
        (bool ok, bytes memory ret) = r.t.call(_reLaid(cd, 49));
        assertTrue(ok, "the control: the re-laid layout, all 49 bytes, lands");
        ZetherPoolTypes.ZetherPoolDeliveryRecord[] memory dr = IZetherPool(r.t).poolDeliveries(0, 1);
        assertEq(keccak256(dr[0].delivery.creatorMemo), keccak256(r.delivery.creatorMemo), "stored as signed");
        vm.revertToState(snap);
        (ok, ret) = r.t.call(_reLaid(cd, 48));
        assertFalse(ok, "one byte short: refused");
        assertEq(ret.length, 0, "the calldata bound, before any digest or signature check");
    }

    /// Review R1-2 (the relay E-2 names): row 6, row 4's deposit whose signed `creatorMemo` ends with D's separator's
    /// first byte, re-laid one byte short. Before the fix the digests' call read that byte from its tail (the
    /// separator), so the signature held and the deposit landed, the finish storing the byte its own tail starts with
    /// (the label's) as the memo's last; now the no-tail admission refuses it with no reason. The whole layout lands
    /// with the memo stored as signed (the control).
    function test_reLaidMemoEndingInTheSeparatorByteRefused() public {
        Row memory r = _row(6);
        (bytes32 sep,) = _separator(r.t);
        assertEq(r.delivery.creatorMemo[48], sep[0], "the memo ends with the separator's first byte");
        assertTrue(r.label[0] != sep[0], "the finish's tail starts with another byte");
        bytes memory cd = abi.encodeCall(
            IZetherPool.mtxPoolDepositHidden,
            (r.m, r.transferProof, r.leaf, r.sigma, r.depositProof, r.delivery, r.vub, r.auth)
        );
        uint256 snap = vm.snapshotState();
        (bool ok, bytes memory ret) = r.t.call(_reLaid(cd, 49));
        assertTrue(ok, "the control: the re-laid layout, all 49 bytes, lands");
        ZetherPoolTypes.ZetherPoolDeliveryRecord[] memory dr = IZetherPool(r.t).poolDeliveries(0, 1);
        assertEq(keccak256(dr[0].delivery.creatorMemo), keccak256(r.delivery.creatorMemo), "stored as signed");
        vm.revertToState(snap);
        (ok, ret) = r.t.call(_reLaid(cd, 48));
        if (ok) {
            dr = IZetherPool(r.t).poolDeliveries(0, 1);
            assertEq(
                uint8(dr[0].delivery.creatorMemo[48]),
                uint8(r.delivery.creatorMemo[48]),
                "accepted one byte short, the stored memo's last byte from the finish's tail"
            );
        }
        assertFalse(ok, "one byte short: refused");
        assertEq(ret.length, 0, "the calldata bound, before any digest or signature check");
    }

    /// `cd` with its delivery's `creatorMemo` copied to the end (length word 49, then its first `n` bytes) and the
    /// delivery's offset to it moved there; the calldata ends with those bytes.
    function _reLaid(bytes memory cd, uint256 n) internal pure returns (bytes memory out) {
        // the head: t, transferProof, leaf, sigma (23 words inline), depositProof, delivery (word 27), vub, auth
        uint256 dAt = 4 + _word(cd, 4 + 27 * 32);
        require(_word(cd, dAt) == 1, "kemScheme 1: the delivery's head");
        uint256 mAt = dAt + _word(cd, dAt + 96);
        require(_word(cd, mAt) == 49, "creatorMemo's length word");
        bytes memory memo = new bytes(n);
        for (uint256 i; i < n; ++i) {
            memo[i] = cd[mAt + 32 + i];
        }
        out = bytes.concat(cd, bytes32(uint256(49)), memo);
        uint256 rel = cd.length - dAt;
        assembly ("memory-safe") {
            mstore(add(add(out, 32), add(dAt, 96)), rel)
        }
    }

    function _word(bytes memory b, uint256 at) internal pure returns (uint256 w) {
        assembly ("memory-safe") {
            w := mload(add(add(b, 32), at))
        }
    }

    /// Rows 0 and 1: two depositors' deposits prepared on the same state both land (each label from its own counter), in
    /// either order; the second call after a forwarded entry is not refused by the guard.
    function test_labelFromOwnCounter() public {
        Row memory a = _row(0);
        Row memory b = _row(1);
        _send(b);
        _send(a);
        assertEq(IZetherPool(a.t).poolDeposit(a.label).leafIndex, 1);
        assertEq(IZetherPool(a.t).poolDeposit(b.label).leafIndex, 0);
        assertTrue(a.label != b.label);
    }

    /// The kind of `test_p_twoCallsAfterAForwardedEntry`: after the entry reverted, then after it returned, a second
    /// state-writing call into the token in the same transaction is not refused by the guard.
    function test_twoCallsAfterTheEntry() public {
        Row memory r = _row(0);
        Row memory bad = _row(0);
        bad.leaf = bytes32(ZetherPoolTypes.R);
        _expect(bad, _sel(IZetherPool.NotAField.selector));
        _send(r);
        _fund(NormalZetherToken(r.t), alice, 1);
    }

    /// PFS-0008: a shield into a token with a pool in use writes none of the pool's own words: each of its lists moves one.
    function test_shield_writesNoPoolStorage() public {
        Row memory r = _row(0);
        uint256 root = vm.parseJsonUint(vm.readFile("test/v2/layout/namespaces.json"), ".zetherPool.root");
        assertTrue(_writes(r, root, true), "control: a deposit does");
        assertFalse(_writes(r, root, false), "a shield");
    }

    function _writes(Row memory r, uint256 root, bool deposit) private returns (bool hit) {
        _public(NormalZetherToken(r.t), address(this), SCALE);
        vm.record();
        if (deposit) _send(r);
        else NormalZetherToken(r.t).mtxShield(ZetherTypes.UA.unwrap(alice.ua), 1);
        (, bytes32[] memory w) = vm.accesses(r.t);
        assertGt(w.length, 0);
        for (uint256 i; i < w.length; ++i) {
            if (uint256(w[i]) >= root && uint256(w[i]) - root < 256) hit = true;
        }
    }

    /// ZAP-0005: no `pending` slot moves; the sink has no account.
    function test_sinkNeverCredited() public {
        Row memory r = _row(0);
        ZetherTypes.UA sink = ZetherTypes.toUA(_hPool(r.t));
        IZetherToken.AccountState memory s0 = NormalZetherToken(r.t).accountState(sink);
        IZetherToken.AccountState memory b0 = NormalZetherToken(r.t).accountState(bob.ua);
        // the id the transfer's recipient list names for the sink leg (word 0)
        IZetherToken.AccountState memory z0 = NormalZetherToken(r.t).accountState(ZetherTypes.UA.wrap(0));
        _send(r);
        IZetherToken.AccountState memory s1 = NormalZetherToken(r.t).accountState(sink);
        assertEq(keccak256(abi.encode(s1)), keccak256(abi.encode(s0)), "the sink's account unchanged");
        assertEq(
            keccak256(abi.encode(NormalZetherToken(r.t).accountState(ZetherTypes.UA.wrap(0)))),
            keccak256(abi.encode(z0)),
            "the recipient word 0's account unchanged"
        );
        assertEq(
            keccak256(abi.encode(NormalZetherToken(r.t).accountState(bob.ua))), keccak256(abi.encode(b0)), "no other id"
        );
        IZetherToken.AccountState memory a1 = NormalZetherToken(r.t).accountState(alice.ua);
        assertEq(a1.pendingSeq, NormalZetherToken(r.t).accountState(alice.ua).pendingSeq);
        // PFS-0002: it credits nobody, so its reference has no origin; its record stands
        bytes32 ref = _ref(NormalZetherToken(r.t), alice, a1.sendCounter - 1);
        assertGt(NormalZetherToken(r.t).transferEntry(ref).length, 0, "control: it landed");
        (bytes32 from,) = NormalZetherToken(r.t).entryOrigin(ref);
        assertEq(from, 0, "no origin");
    }

    /// ZAP-0005's negative vector, second half: the row's `(t, transferProof)` through each plain transfer entry is refused
    /// (the sink is no registered UA), nothing moved.
    function test_copiedPairRefusedByBothTransferEntries() public {
        for (uint256 i; i < 4; i += 3) {
            Row memory r = _row(i);
            bytes memory err =
                abi.encodeWithSelector(IZetherToken.AccountNotRegistered.selector, ZetherTypes.toUA(_hPool(r.t)));
            vm.expectRevert(err);
            NormalZetherToken(r.t).mtxConfidentialTransfer(r.m, _namedAud(r.m), 0, r.transferProof);
            if (i == 0) {
                vm.expectRevert(err);
                NormalZetherToken(r.t).mtxConfidentialTransferCompact(r.m, _namedAud(r.m), 0, r.transferProof);
            }
            _send(r);
        }
    }

    /// Row 5: the deposit proof opens another value than the transfer's `C_out`: refused by Σ alone (`BadSigma`).
    function test_valueMismatchRefusedBySigma() public {
        _expect(_row(5), _sel(IZetherPool.BadSigma.selector));
    }

    /// A proof byte changed after signing: the registry's `UAUnauthorized` (the signature covers the proofs' hashes).
    function test_signedAfterProving() public {
        Row memory r = _row(0);
        r.transferProof[100] ^= 0x01;
        _expect(r, abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ZetherTypes.UA.unwrap(r.c.from.ua)));
        r = _row(0);
        r.depositProof[100] ^= 0x01;
        _expect(r, abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ZetherTypes.UA.unwrap(r.c.from.ua)));
    }

    /// Controller call 13: `accSeq`, `sendCounter` and `t.validUntilBlock` stale revert before any verify (gas well under
    /// one pairing), by `ZetherLib`'s own pre-check.
    function test_staleCountersCostNoVerify() public {
        Row memory r = _row(0);
        uint64 seq = r.m.accSeq;
        r.m.accSeq = seq + 1;
        _sign(r);
        _cheap(r, abi.encodeWithSelector(IZetherToken.StaleAccSeq.selector, seq, seq + 1));
        r = _row(0);
        uint64 sc = r.m.sendCounter;
        r.m.sendCounter = sc + 1;
        r.label = _labelOf(r.t, ZetherTypes.UA.unwrap(r.c.from.ua), sc + 1);
        _sign(r);
        _cheap(r, abi.encodeWithSelector(IZetherToken.StaleSendCounter.selector, sc, sc + 1));
        r = _row(0);
        r.vub = VUB + 10;
        _sign(r);
        vm.roll(VUB + 1);
        _cheap(r, abi.encodeWithSelector(IZetherToken.TransferExpired.selector, uint256(VUB)));
    }

    function _cheap(Row memory r, bytes memory err) internal {
        vm.expectRevert(err);
        _send(r);
        uint256 used = vm.lastCallGas().gasTotalUsed;
        emit log_named_uint("stale counter revert gas", used);
        assertLt(used, CHEAP, "no verify ran: not the signature's, not the transfer's, not the deposit's");
    }

    /// zether-pool L2 Task 32 (ZAP-0080's hidden-deposit rows): regular and state apart (`poolGasRow`), each from setUp's
    /// state: the token's first deposit (BUNDLE, `ALL`; row 0), the steady one (row 1 after row 0 on the same token),
    /// COMPACT's first (row 3) and kind 10's first with `CREATOR`, `CHAIN_DERIVED` and a delivery (row 4: the note and
    /// association trees' first inserts and the first `deliveryCount`). Every token here has no auditor, which no key says: what one adds
    /// is measured beside each row (`_audited`).
    function test_sdkGas_depositHidden() public {
        uint256 s = vm.snapshotState();
        _gasRow("zether_mtxPoolDepositHidden_fresh_bundle_first", 0);
        _gasRow("zether_mtxPoolDepositHidden_fresh_bundle", 1);
        vm.revertToState(s);
        _gasRow("zether_mtxPoolDepositHidden_fresh_compact_first", 3);
        vm.revertToState(s);
        _gasRow("zether_mtxPoolDepositHidden_fresh_creator_delivery_first", 4);
    }

    function _gasRow(string memory key, uint256 i) internal {
        uint256[2] memory more = _audited(i);
        Row memory r = _row(i);
        _send(r);
        poolGasRowInUse(key, _data(r), more);
    }

    function _data(Row memory r) internal pure returns (bytes memory) {
        return abi.encodeCall(
            IZetherPool.mtxPoolDepositHidden,
            (r.m, r.transferProof, r.leaf, r.sigma, r.depositProof, r.delivery, r.vub, r.auth)
        );
    }

    /// What an auditor adds to row `i`, regular and state: its key read, the leg's copy stored, and the entry's epoch word once the
    /// auditor was replaced. No row is proved with one, so it is the difference of the same call with the transfer's proof, the holder's
    /// signature, the pool's proof and G1MSM answered by stand-ins, with a copy and without (the verifier prices the points at infinity as any other).
    function _audited(uint256 i) internal returns (uint256[2] memory more) {
        uint256 s = vm.snapshotState();
        Row memory r = _row(i);
        vm.mockCall(
            address(ver), abi.encodeWithSelector(IZetherVerifier.verifyTransferMulti.selector), abi.encode(true)
        );
        vm.mockCall(address(reg), abi.encodeWithSelector(reg.requireAuthorized.selector), ""); // the copy is not in what was signed
        poolStandIns(sets[SET_OK]);
        _send(r);
        (uint256 regular, uint256 state) = poolGasOf(_data(r));
        vm.revertToState(s);
        poolStandIns(sets[SET_OK]);
        poolAuditorReplaced(r.t);
        uint256 w = uint256(vm.load(r.t, bytes32(ZETHER_ROOT)));
        vm.store(r.t, bytes32(ZETHER_ROOT), bytes32(w | (uint256(1) << 168))); // `auditorMode` FULL, slot 0 byte 21
        bytes memory key = ZetherKeys.pub(0xB0D1E5, bls);
        vm.store(r.t, bytes32(ZETHER_ROOT + 5), bytes32(key.length * 2 + 1)); // `auditorKey`
        for (uint256 k; k < key.length / 32; ++k) {
            bytes32 word;
            assembly ("memory-safe") { word := mload(add(add(key, 32), mul(k, 32))) }
            vm.store(r.t, bytes32(uint256(keccak256(abi.encode(ZETHER_ROOT + 5))) + k), word);
        }
        assertEq(NormalZetherToken(r.t).auditorKey(), key, "the token's auditor");
        (r.m.legs[0].cAud, r.m.legs[0].dAud) = (r.m.legs[0].cOut, r.m.legs[0].cOut);
        _send(r);
        (uint256 regular1, uint256 state1) = poolGasOf(_data(r));
        vm.clearMockedCalls();
        vm.revertToState(s);
        more = [regular1 - regular, state1 - state];
    }

    function test_gasPin() public {
        Row memory r = _row(0);
        _send(r);
        Vm.Gas memory g = vm.lastCallGas();
        emit log_named_uint("mtxPoolDepositHidden transaction gas (row 0)", g.gasTotalUsed);
        assertEq(g.gasTotalUsed, GAS_DEPOSIT_HIDDEN, "hidden deposit gas pin");
    }

    // ------------------------------------------------------------------ ZAP-0015, check by check

    /// (1) the pool off: `PoolDisabled` (before the expiry).
    function test_check1_PoolDisabled() public {
        IFactoryToken.TokenConfig memory c = _pcfg(2, false, _zp(0));
        address off = factory.createToken(
            IOpenFactory.TokenKind(2), _release(2, SET_NONE), abi.encode(c), bytes32(uint256(0xD15))
        );
        Row memory r = _row(0);
        r.t = off;
        r.vub = 0;
        _expect(r, _sel(IZetherPool.PoolDisabled.selector));
    }

    /// (1) `Expired` (before (2)).
    function test_check1_Expired() public {
        Row memory r = _row(0);
        r.vub = 0;
        r.m.decoyFee = 1;
        _expect(r, abi.encodeWithSelector(IZetherPool.Expired.selector, uint256(0)));
    }

    /// (1) `PAUSE` on kind 10, after the common checks, before (2).
    function test_check1_pause() public {
        Row memory r = _row(4);
        uint64 until = uint64(block.timestamp + 1 days);
        vm.prank(issuer);
        IRegulatedToken(r.t).pause(bytes32(uint256(0x5EF)), until, EnvKit.codeUidOf(r.t));
        r.m.decoyFee = 1;
        _expect(r, abi.encodeWithSelector(IRegulatedToken.TokenPaused.selector, until));
        r.vub = 0;
        _expect(r, abi.encodeWithSelector(IZetherPool.Expired.selector, uint256(0)));
    }

    /// (2) one leg (before the sink key).
    function test_check2_PoolDepositLegs() public {
        Row memory r = _row(0);
        IZetherToken.ZetherLeg[] memory two = new IZetherToken.ZetherLeg[](2);
        (two[0], two[1]) = (r.m.legs[0], r.m.legs[0]);
        r.m.legs = two;
        _expect(r, _sel(IZetherToken.PoolDepositLegs.selector));
        r.m.legs = new IZetherToken.ZetherLeg[](0);
        _expect(r, _sel(IZetherToken.PoolDepositLegs.selector));
    }

    /// (2) the leg's key the sink (before the decoy fee).
    function test_check2_PoolSinkKey() public {
        Row memory r = _row(0);
        r.m.legs[0].yTo = r.m.yFrom;
        r.m.decoyFee = 1;
        _expect(r, _sel(IZetherToken.PoolSinkKey.selector));
    }

    /// (2) no decoy fee (before (3)).
    function test_check2_PoolDecoyFee() public {
        Row memory r = _row(0);
        r.m.decoyFee = 1;
        r.m.yFrom = _g1(ZetherKeys.pub(0x7777, bls));
        _expect(r, _sel(IZetherPool.PoolDecoyFee.selector));
    }

    /// (3) the depositor a registered Zether UA (before (4)).
    function test_check3_AccountNotRegistered() public {
        Row memory r = _row(0);
        bytes memory y = ZetherKeys.pub(0x7777, bls);
        r.m.yFrom = _g1(y);
        r.leaf = bytes32(ZetherPoolTypes.R);
        _expect(r, abi.encodeWithSelector(IZetherToken.AccountNotRegistered.selector, ZetherTypes.toUA(y)));
    }

    /// (3) on kinds 10 / 11: `_regSender` (a frozen depositor), then `_regReceiver` (`NotEligible` under `KYC`), both
    /// before the signature and before (4).
    function test_check3_admission() public {
        address cadmin = address(new Holder());
        ComplianceRegistry creg = new ComplianceRegistry(nid(cadmin), address(0), bytes32(uint256(0x5EC0)));
        address attester = address(0xA77E);
        vm.prank(cadmin);
        creg.setKycProvider(nid(attester), true, EnvKit.regUidOf(address(creg)));
        bytes32 dep = ZetherTypes.UA.unwrap(alice.ua);
        bytes32[] memory as_ = new bytes32[](1);
        (uint64[] memory fl, uint64[] memory vu) = (new uint64[](1), new uint64[](1));
        (as_[0], fl[0], vu[0]) = (dep, SANCTIONED, type(uint64).max);
        vm.prank(attester);
        creg.setCompliance(as_, fl, vu, EnvKit.regUidOf(address(creg)));
        for (uint8 k = 10; k <= 11; ++k) {
            address t = _kycToken(k, creg);
            Row memory r = _row(0);
            r.t = t;
            r.m.legs[0].yTo = IZetherPool(t).poolSink();
            r.leaf = bytes32(ZetherPoolTypes.R);
            r.auth.signature[5] ^= 0x01;
            _expect(r, abi.encodeWithSelector(IRegulatedToken.NotEligible.selector, dep, uint8(0)));
            vm.prank(issuer);
            IRegulatedToken(t).freeze(dep, bytes32(uint256(0x5EF)), 0, EnvKit.codeUidOf(t));
            _expect(r, abi.encodeWithSelector(IRegulatedToken.Frozen.selector, dep));
        }
    }

    function _kycToken(uint8 k, ComplianceRegistry creg) internal returns (address t) {
        IFactoryToken.ZetherPoolConfig memory z = _zp(1);
        z.denominations = new uint64[](1);
        z.denominations[0] = V;
        IFactoryToken.TokenConfig memory c = _pcfg(k, false, z);
        c.lockedFeatures = 0;
        c.admin = nid(address(0x0A11));
        c.grantDelay = 1 days;
        c.features |= REG | (1 << GovernanceBits.KYC);
        (c.roles.issuer, c.roles.compliance) = (nid(issuer), nid(compliance));
        c.reg.termsHash = keccak256("terms");
        (c.reg.complianceRegistry, c.reg.deniedFlags) = (address(creg), SANCTIONED);
        if (k == 11) c.features = (1 << GovernanceBits.PAYABLE) | (c.features & ~uint256(0x1F));
        t = factory.createToken(
            IOpenFactory.TokenKind(k), _release(k, SET_OK), abi.encode(c), bytes32(uint256(0xC0 + k))
        );
    }

    /// (4) `leaf < r` (before the delivery).
    function test_check4_NotAField() public {
        Row memory r = _row(0);
        r.leaf = bytes32(ZetherPoolTypes.R);
        r.delivery.kemScheme = 2;
        _expect(r, _sel(IZetherPool.NotAField.selector));
    }

    /// (4) the delivery well formed (before (5)): a `creatorMemo` on a `LINEAGE` token.
    function test_check4_DeliveryMalformed() public {
        Row memory r = _row(0);
        r.delivery = _delivery(true);
        _expect(r, _sel(IZetherPool.DeliveryMalformed.selector));
    }

    /// (5) the label taken (before the counters, which are stale too on the replay).
    function test_check5_LabelTaken() public {
        Row memory r = _row(0);
        _send(r);
        _expect(r, _sel(IZetherPool.LabelTaken.selector));
    }

    /// (6) the depositor's signature (`UAUnauthorized`, before the transfer).
    function test_check6_UAUnauthorized() public {
        Row memory r = _row(0);
        r.auth.signature[5] ^= 0x01;
        _expect(r, abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ZetherTypes.UA.unwrap(r.c.from.ua)));
    }

    /// (7) the transfer's verify (a proof byte changed and signed again).
    function test_check7_transferProof() public {
        Row memory r = _row(0);
        r.transferProof[r.transferProof.length - 1] ^= 0x01;
        _sign(r);
        _expect(r, _sel(IZetherToken.ProofRejected.selector));
    }

    /// (8) the deposit proof under `ctx = D mod r` (a proof byte changed and signed again).
    function test_check8_BadProof() public {
        Row memory r = _row(0);
        r.depositProof[r.depositProof.length - 1] ^= 0x01;
        _sign(r);
        vm.expectRevert();
        _send(r);
        r = _row(0);
        r.sigma.cCp = r.sigma.a1;
        _sign(r);
        _expect(r, _sel(IZetherPoolVerifier.BadProof.selector));
    }

    /// (9) the Σ link (a response changed and signed again).
    function test_check9_BadSigma() public {
        Row memory r = _row(0);
        r.sigma.zS = (r.sigma.zS + 1) % ZetherPoolTypes.R;
        _sign(r);
        _expect(r, _sel(IZetherPool.BadSigma.selector));
    }

    /// (10) the opening PoK of `cCp` (a response changed and signed again); then the honest row lands (the PoK is checked on
    /// `cCp` itself, in the same call).
    function test_check10_BadOpeningPok() public {
        Row memory r = _row(0);
        r.sigma.pok.zV = (r.sigma.pok.zV + 1) % ZetherPoolTypes.R;
        _sign(r);
        _expect(r, _sel(IZetherPool.BadOpeningPok.selector));
        _send(_row(0));
    }

    function _contains(bytes memory h, bytes memory n) internal pure returns (bool) {
        if (n.length > h.length) return false;
        for (uint256 i; i + n.length <= h.length; ++i) {
            bool eq = true;
            for (uint256 j; j < n.length && eq; ++j) {
                eq = h[i + j] == n[j];
            }
            if (eq) return true;
        }
        return false;
    }
}

// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {console2} from "forge-std/console2.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {PqzPoolDigest} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {PqzPoolOffchainEoaTest} from "./PqzPoolOffchain.t.sol";

/// CTR-PQZ-0082 on the pool: `PqzPoolOffchainEoaTest`'s token created with `HASH`, so each of its cases runs with a carried
/// proof on such a token, and every entry here with the proof left out. The verifier's signature is real ECDSA; the depositor's
/// `poolAuth` is bound to its digest by a registry mock. UNAUDITED.
contract PqzPoolProofCarryTest is PqzPoolOffchainEoaTest {
    function _carryOfL() internal pure override returns (uint8) {
        return PqzCore.CARRY_HASH;
    }

    function setUp() public override {
        super.setUp();
        assertEq(NormalPqzToken(L).pqzProofCarry(), PqzCore.CARRY_HASH, "control");
    }

    /// Every entry lands with the proof or without it and keeps the same hash; one byte of a carried proof changed, or a verdict
    /// that names no hash, is `PqzVerdictMismatch(4)`.
    function test_proofHash_everyEntry() public override {
        for (uint8 e; e < 6; ++e) {
            bytes memory st = _st(e);
            IPqzToken.PqzSignedVerdict memory sv = _pool(L, st);
            vm.expectRevert(_mismatch(4)); // the holder of the ragequit signed `OTHER_PROOF`'s hash too
            this.sendExt(e, OTHER_PROOF, sv);
            sv = _zeroHash(st);
            vm.expectRevert(_mismatch(4));
            this.sendExt(e, "", sv);
            assertEq(_landsAs(e, "", P), keccak256(P), "without the proof");
            assertEq(_landsAs(e, P, P), keccak256(P), "with it");
        }
    }

    function _zeroHash(bytes memory st) internal view returns (IPqzToken.PqzSignedVerdict memory sv) {
        sv.pqzVerdict = IPqzToken.PqzVerdict(
            L,
            block.chainid,
            IPqzPool(L).poolPsid(),
            keccak256(st),
            0,
            IPqzToken(L).pqzVerifyConfig().pqzVerifierEpoch,
            uint64(block.timestamp + 600)
        );
        sv.sig.signature = _sigOf(L, _verdictDigest(sv.pqzVerdict));
    }

    /// The calldata of each entry without its proof, logged for the run's summary beside the 131,072 B a public node takes by
    /// default (a figure, no assertion on a chain's limit).
    function test_calldataWithoutProof_logged() public {
        string[6] memory n = ["step 2", "public withdraw", "step A", "step B", "link", "ragequit"];
        for (uint8 e; e < 6; ++e) {
            IPqzToken.PqzSignedVerdict memory sv = _pool(L, _st(e));
            uint256 snap = vm.snapshotState();
            vm.startStateDiffRecording();
            _send(e, "", sv);
            Vm.AccountAccess[] memory a = vm.stopAndReturnStateDiff();
            vm.revertToState(snap);
            uint256 most;
            for (uint256 i; i < a.length; ++i) {
                if (a[i].account == L && a[i].accessor == address(this) && a[i].data.length > most) {
                    most = a[i].data.length;
                }
            }
            assertTrue(most != 0, "control: recorded");
            console2.log(string.concat("CARRY ", PqzSet.NAME, " | ", n[e], ", calldata without the proof"), most);
        }
    }

    /// An entry that nobody signs keeps the hash of whichever live verdict landed it (stated in the rule).
    function test_unsignedEntry_anotherLiveVerdict_landsItsHash() public {
        assertEq(_landsAs(WITHDRAW, "", OTHER_PROOF), keccak256(OTHER_PROOF));
    }

    /// The ragequit's holder signs the hash: a live verdict over another one is refused.
    function test_ragequit_hashNotSigned_authRejected() public {
        IPqzToken.PqzSignedVerdict memory sv = _signed(L, IPqzPool(L).poolPsid(), _st(RAGEQUIT), hex"0bad");
        vm.expectRevert(IPqzToken.AuthRejected.selector);
        this.sendExt(RAGEQUIT, "", sv);
        assertEq(_landsAs(RAGEQUIT, "", P), keccak256(P), "the control");
    }

    /// A hidden deposit's step 1 is op 1's debit: with the proof or without it, one debit record with the hash.
    function test_step1_withAndWithout() public {
        IPqzToken.PqzTransferArgs memory a = _sinkArgs(L, 3500, true);
        PqzPoolDigest memory c = _c(3500);
        bytes memory st = _stmt(L, a, c, _dEmpty());
        IPqzToken.PqzSignedVerdict memory sv = _signed(L, NormalPqzToken(L).proofSystemId(), st, P);
        uint64 k = NormalPqzToken(L).pqzAccount(a.fromUA, a.keyVersion).sendCounter;
        bytes32[2] memory r;
        for (uint256 i; i < 2; ++i) {
            uint256 snap = vm.snapshotState();
            IPqzPool(L).mtxPoolDepositHidden(a, c, _dEmpty(), i == 0 ? bytes("") : P, _pqAuth(), "", sv);
            IPqzToken.DebitRecordView memory d = NormalPqzToken(L).pqzDebitRecord(a.fromUA, k);
            assertEq(d.proofHash, keccak256(P));
            r[i] = keccak256(abi.encode(d));
            vm.revertToState(snap);
        }
        assertEq(r[0], r[1], "one record");
    }
}

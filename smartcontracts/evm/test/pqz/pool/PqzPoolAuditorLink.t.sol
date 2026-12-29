// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzPoolTaxFixture} from "./PqzPoolTaxFixture.sol";
import {nid} from "../../helpers/Ids.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {IPqzTaxedPayment} from "../../../src/pqz/IPqzTaxedPayment.sol";
import {POOL_SINK, PqzPoolDelivery, PqzPoolOutput, PqzPoolWithdrawStepB} from "../../../src/pqz/pool/PqzPoolTypes.sol";

/// @notice ABS-0009 (ABS-0014 test 14): the pool operations of a token with an auditor list, where every party has an assigned
///         auditor: the hidden deposit, both steps of a withdraw and the taxed payout encrypt to the shared auditor, carry no
///         flag, are recorded as the shared auditor's, and read no word of the list or of an assignment. UNAUDITED.
contract PqzPoolAuditorLinkTest is PqzPoolTaxFixture {
    address internal constant HOLDER = address(0xA0D);
    uint32 internal constant GROUP = 7;
    uint256 internal constant NS = 0xda865ec17214f25b93cdb133d719c79392c290a4b9089fd0bba156256c521500;
    uint256 internal constant LISTED = 29; // the slots of `test/v2/layout/namespaces.json`
    uint256 internal constant UA_AUDITORS = 31;
    uint256 internal constant UA_GROUPS = 32;
    uint256 internal constant GROUP_AUDITORS = 33;
    uint256 internal constant ENTRY_UA = 34;
    bytes32 internal a1;
    bytes32[4] internal parties;

    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    function setUp() public override {
        super.setUp();
        (audBit, pLink) = (true, true);
        _fresh("pool-list");
        bytes32 uid = _uid();
        vm.prank(ownerA);
        tok.grantRole(GovernanceBits.AUDITOR, nid(HOLDER), uid);
        a1 = _pqzUA(_pk(41), 41);
        parties = [alice, bob, carol, feeUA];
        vm.startPrank(HOLDER);
        tok.enrolAuditorUA(a1, _pqAuth(), uid);
        tok.setGroupAuditor(GROUP, a1, uid);
        for (uint256 i; i < 4; ++i) {
            tok.setUaAuditor(parties[i], a1, uid);
            tok.setUaAuditorGroup(parties[i], GROUP, uid);
        }
        vm.stopPrank();
        (, bytes32 of_,) = tok.auditorOf(alice);
        assertEq(of_, a1, "assigned");
    }

    /// The operation since `vm.record` read no word of the list or of an assignment, and `ref` is the shared auditor's.
    function _sharedOnly(bytes32 ref) internal {
        (bytes32[] memory reads,) = vm.accesses(address(tok));
        assertTrue(reads.length != 0);
        for (uint256 i; i < reads.length; ++i) {
            assertTrue(reads[i] != _at(a1, LISTED), "a list word");
            assertTrue(reads[i] != _at(aud, LISTED), "the shared auditor's list word");
            assertTrue(reads[i] != _at(bytes32(uint256(GROUP)), GROUP_AUDITORS), "a group's auditor");
            for (uint256 j; j < 4; ++j) {
                assertTrue(reads[i] != _at(parties[j], UA_AUDITORS) && reads[i] != _at(parties[j], UA_GROUPS), "a UA's");
            }
        }
        if (ref == 0) return;
        (bool shared, uint8 check, uint32 epoch) = tok.entryAuditorMeta(ref);
        assertEq(abi.encode(shared, check, epoch), abi.encode(true, 0, 0), "the record");
        assertEq(vm.load(address(tok), _at(ref, ENTRY_UA)), 0, "no list auditor");
        assertEq(tok.auditorUAOf(ref), aud);
    }

    function _at(bytes32 key, uint256 field) internal pure returns (bytes32) {
        return keccak256(abi.encode(key, NS + field));
    }

    function test_hiddenDeposit() public {
        IPqzToken.PqzTransferArgs memory a =
            _ts(_payload(tok.pqzAccount(alice, 0).pendingCount, 0, alice, POOL_SINK, 0, _out(1, true), ""));
        PqzPoolDelivery memory d;
        vm.record();
        bytes32 ref = _pool().mtxPoolDepositHidden(a, _c(1), d, PROOF, _pqAuth(), "", noVerdict());
        _sharedOnly(ref);
    }

    function test_withdrawSteps() public {
        vm.record();
        _stepA(2, 0);
        _sharedOnly(0);
        vm.record();
        _landLink(2);
        _sharedOnly(0);
        (PqzPoolWithdrawStepB memory b, PqzPoolOutput memory o) = _untaxed(2, true);
        _mockOp(11, 1);
        vm.record();
        _pool().mtxPoolWithdrawStepB(b, o, PROOF, noVerdict());
        _sharedOnly(_entry(b.nullifier));
    }

    function test_taxedPayout() public {
        _stepA(2, 0);
        _landLink(2);
        Pay memory p = _pp(false, true, true, 2);
        vm.record();
        bytes32 ref = _landP(p);
        _sharedOnly(ref);
        (, IPqzTaxedPayment.TaxedBlobView memory v,) = _tax().taxedEntry(ref);
        assertEq(abi.encode(v.auditorUA, v.shared, v.auditorCheck, v.pool), abi.encode(aud, true, 0, true));
    }

    /// The control of the reads: a payment outside the pool under flag 1 reads the assignment.
    function test_control_paymentReadsAssignment() public {
        vm.record();
        _tax().mtxConfidentialPayWithTax(_pay(false, true, true, 1), a1, 0, 1, PROOF, _pqAuth(), "", noVerdict());
        (bytes32[] memory reads,) = vm.accesses(address(tok));
        bool found;
        for (uint256 i; i < reads.length; ++i) {
            if (reads[i] == _at(alice, UA_AUDITORS)) found = true;
        }
        assertTrue(found);
    }
}

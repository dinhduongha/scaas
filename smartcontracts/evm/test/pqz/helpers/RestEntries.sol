// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {console2, Test, Vm} from "forge-std/Test.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IPqzSecondAuditor, IPqzSecondAuditorTax} from "../../../src/pqz/IPqzSecondAuditor.sol";
import {IPqzTaxedPayment} from "../../../src/pqz/IPqzTaxedPayment.sol";
import {IPqzToken, IPqzWrappedToken} from "../../../src/pqz/IPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {IPqzPoolTax} from "../../../src/pqz/pool/IPqzPoolTax.sol";
import {ComplianceRegistry} from "../../../src/regulated/ComplianceRegistry.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {IRegulatedToken} from "../../../src/regulated/IRegulatedToken.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {nid} from "../../helpers/Ids.sol";
import {pinWrite} from "../../gas/SdkGasOps.sol";
import {GasMeter} from "../PqzStateGas.t.sol";

/// @notice Every entry of a PQZ face that takes a verdict, each with the test that measures it for `REST` and `REST_FLOOR`
///         (CTR-PQZ-0028) or the reason it has no row there. `PqzRestEntries.t.sol` holds the list equal to the built ABI, both ways;
///         each measuring test ends with `_sawAll`, so a row of the list nobody measures is red too. Forms of an entry the figures do not
///         hold are named in the test that measures it: the hidden ragequit in `PqzPoolRest.t.sol`, the taxed
///         ones in `PqzTaxedRest.t.sol` (`_over`). UNAUDITED.
abstract contract RestEntries is Test {
    uint8 internal constant BY_TOKEN = 1; // PqzVerifierRest.t.sol
    uint8 internal constant BY_POOL = 2; // pool/PqzPoolRest.t.sol
    uint8 internal constant BY_TAXED = 3; // PqzTaxedRest.t.sol, ops 16 and 19
    uint8 internal constant BY_TAXED_POOL = 4; // PqzTaxedRest.t.sol, ops 17 and 22

    struct Entry {
        bytes4 sel;
        uint8 by; // 0: no row, for the reason `why`
        string why;
    }

    Entry[] private list;
    mapping(bytes4 => bool) private seen;

    function _entries() internal returns (Entry[] memory) {
        if (list.length != 0) return list;
        _row(BY_TOKEN, IPqzToken.mtxConfidentialTransfer.selector);
        _row(BY_TOKEN, IPqzToken.mtxConfidentialTransferCompact.selector);
        _row(BY_TOKEN, IPqzToken.mtxConfidentialTransferSingle.selector);
        _row(BY_TOKEN, IPqzToken.mtxConfidentialTransferSingleCompact.selector);
        _row(BY_TOKEN, IPqzToken.mtxUnshield.selector);
        _row(BY_TOKEN, IPqzWrappedToken.mtxUnshieldUnwrap.selector);
        _row(BY_TOKEN, IPqzSecondAuditor.mtxConfidentialTransferSecondAuditor.selector);
        _row(BY_POOL, IPqzPool.mtxPoolDepositHidden.selector);
        _row(BY_POOL, IPqzPool.mtxPoolDepositComplete.selector);
        _row(BY_POOL, IPqzPool.mtxPoolWithdraw.selector);
        _row(BY_POOL, IPqzPool.mtxPoolWithdrawStepA.selector);
        _row(BY_POOL, IPqzPool.mtxPoolWithdrawStepB.selector);
        _row(BY_POOL, IPqzPool.mtxPoolLink.selector);
        _row(BY_POOL, IPqzPool.mtxPoolRagequit.selector);
        _row(BY_POOL, IPqzSecondAuditor.mtxPoolWithdrawStepASecondAuditor.selector);
        _row(BY_POOL, IPqzSecondAuditor.mtxPoolWithdrawStepBSecondAuditor.selector);
        _row(BY_TAXED, IPqzTaxedPayment.mtxConfidentialPayWithTax.selector);
        _row(BY_TAXED, IPqzSecondAuditorTax.mtxConfidentialPayWithTaxSecondAuditor.selector);
        _row(BY_TAXED_POOL, IPqzPoolTax.mtxPoolPayWithTax.selector);
        _row(BY_TAXED_POOL, IPqzSecondAuditorTax.mtxPoolPayWithTaxSecondAuditor.selector);
        string memory merged =
            "the merged payout exists on a PRECOMPILE token only (PqzPoolInitLib._build): its verdict is empty";
        list.push(Entry(IPqzPool.mtxPoolWithdrawHidden.selector, 0, merged));
        list.push(Entry(IPqzSecondAuditor.mtxPoolWithdrawHiddenSecondAuditor.selector, 0, merged));
        string memory read = "a view, no transaction carries it"; // verifyTransferAmount, verifyTransferAmountSecondAuditor
        list.push(Entry(bytes4(0xe9748a12), 0, read));
        list.push(Entry(bytes4(0xea8318fc), 0, read));
        return list;
    }

    function _row(uint8 by, bytes4 sel) private {
        list.push(Entry(sel, by, ""));
    }

    /// The entry `sel` was measured by this test.
    function _saw(bytes4 sel) internal {
        seen[sel] = true;
    }

    /// Every entry the list gives to the test `by` was measured by it.
    function _sawAll(uint8 by) internal {
        Entry[] memory e = _entries();
        for (uint256 i; i < e.length; ++i) {
            if (e[i].by == by) {
                assertTrue(seen[e[i].sel], string.concat("no row for ", vm.toString(abi.encodePacked(e[i].sel))));
            }
        }
    }

    /// `cd` on `t` as its own transaction, measured cold under `isolate`: its two terms, `std` = 15,000 + calldata 4 / 16 +
    /// execution (`GasMeter`, its state gas taken out; the callee cold, 2,600 over the chain's warm `to`) and `floor` =
    /// 15,000 + 64 a byte (EIP-7976), the larger held to forge's regular gas.
    function _terms(GasMeter meter, address t, bytes memory cd, string memory what)
        internal
        returns (uint256 std, uint256 floor)
    {
        uint256 s = vm.snapshotState();
        vm.prank(address(meter)); // the meter's own call is the relayer's
        (bool ok, bytes memory ret) = t.call(cd);
        if (!ok) {
            assembly ("memory-safe") { revert(add(ret, 32), mload(ret)) }
        }
        Vm.Gas memory g = vm.lastCallGas();
        vm.revertToState(s);
        s = vm.snapshotState();
        std = meter.measure(t, cd);
        uint256 zeros;
        for (uint256 i; i < cd.length; ++i) {
            if (cd[i] == 0) ++zeros;
        }
        std = std - uint256(int256(vm.lastCallGas().gasStateUsed)) + 15_000 + 16 * cd.length - 12 * zeros;
        vm.revertToState(s);
        floor = 15_000 + 64 * cd.length;
        assertApproxEqAbs(g.gasTotalUsed, std > floor ? std : floor, 5_000, "regular = max(standard, floor)");
        console2.log(string.concat("REST ", PqzSet.NAME, " | ", what));
        console2.log("  regular, standard, floor", g.gasTotalUsed, std, floor);
    }

    // ------------------------------------------------------------------ the taxed payments' figures, between the tests

    function _restFile() private view returns (string memory) {
        return string.concat(vm.projectRoot(), "/test/vectors/pqz-rest/", PqzSet.NAME, ".json");
    }

    function _pinRest(string memory key, uint256 v) internal {
        string memory f = _restFile();
        if (vm.envOr("REST_WRITE", false)) return pinWrite(f, key, v);
        assertEq(v, vm.parseJsonUint(vm.readFile(f), string.concat(".", key)), key);
    }

    /// `PqzTaxedRest.t.sol`'s largest standard and largest floor term at this set, the pool's where the set has one.
    function _taxedRest() internal view returns (uint256 std, uint256 floor) {
        string memory j = vm.readFile(_restFile());
        (std, floor) = (vm.parseJsonUint(j, ".taxed_standard"), vm.parseJsonUint(j, ".taxed_floor"));
        if (!PqzSet.HAS_POOL) return (std, floor);
        (uint256 a, uint256 b) = (vm.parseJsonUint(j, ".taxed_pool_standard"), vm.parseJsonUint(j, ".taxed_pool_floor"));
        (std, floor) = (a > std ? a : std, b > floor ? b : floor);
    }

    // ------------------------------------------------------------------ the dearest reads of a regulated token that still pass

    /// the regulated namespace (`RegulatedLib`) and the governance one (`GovernanceLib`)
    uint256 private constant R_REG = 0xb2c09f76d73c73fd19cb676c5bc2ea2b05d0674d12ed1b6dc6508457a3913d00;
    uint256 private constant R_GOV = 0x0a3a361961b35589cdb03530b6f9e23a4db6ca9a0dad5ddf5d7761c7fabc8700;

    /// Kind 12's dearest reads that still pass (R1-1): the deny list on beside `KYC`; every party of `who` attested by a KYC provider
    /// of its own (`hasFlags` reads the provider's enabled word too, R2-1); a freeze of each from the `frozen`-th on and a pause, both
    /// live, while bits 5 and 7 have no issuer root (their last holder revoked): `frozen` and `paused` read the count and pass.
    function _regulateAll(address t, ComplianceRegistry creg, address admin, bytes32[] memory who, uint256 frozen)
        internal
    {
        uint256 w = uint256(vm.load(t, bytes32(R_REG)));
        assertEq(uint8(w >> 160) & 0x40, 0x40, "KYC on");
        vm.store(t, bytes32(R_REG), bytes32(w | uint256(0x10) << 160 | uint256(type(uint64).max) << 168));
        for (uint256 i; i < who.length; ++i) {
            if (i >= frozen) vm.store(t, keccak256(abi.encode(who[i], R_REG + 3)), bytes32(uint256(type(uint64).max)));
            _attest(creg, admin, who[i], _provider(i));
        }
        vm.store(t, keccak256(abi.encode(uint256(GovernanceBits.FREEZE), R_GOV + 6)), 0);
        vm.store(t, keccak256(abi.encode(uint256(GovernanceBits.PAUSE), R_GOV + 6)), 0);
        IRegulatedToken.RegulatedConfig memory g = IRegulatedToken(t).regulatedConfig();
        assertEq(g.controls & 0x55, 0x55, "FREEZE, PAUSE, DENYLIST, KYC on");
        assertEq(g.pausedUntil, type(uint64).max, "the pause live in the record");
        assertFalse(IRegulatedToken(t).isFrozen(who[frozen]), "no issuer root: the freeze does not count");
    }

    /// The KYC provider of party `i` of `_regulateAll`.
    function _provider(uint256 i) internal pure returns (address) {
        return address(uint160(0xA7700 + i));
    }

    /// `x` attested by `provider`, enabled first.
    function _attest(ComplianceRegistry creg, address admin, bytes32 x, address provider) internal {
        bytes32 uid = EnvKit.regUidOf(address(creg));
        vm.prank(admin);
        creg.setKycProvider(nid(provider), true, uid);
        (bytes32[] memory who, uint64[] memory one, uint64[] memory until) =
            (new bytes32[](1), new uint64[](1), new uint64[](1));
        (who[0], one[0], until[0]) = (x, 1, type(uint64).max);
        vm.prank(provider);
        creg.setCompliance(who, one, until, uid);
    }
}

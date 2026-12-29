// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IFactoryToken} from "../../../../src/factory/IFactoryToken.sol";
import {PqzCore} from "../../../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../../../src/pqz/PqzSet.sol";
import {IPqzToken} from "../../../../src/pqz/IPqzToken.sol";
import {IPqzPoolTax} from "../../../../src/pqz/pool/IPqzPoolTax.sol";
import {PqzPoolDigest, PqzPoolPayWithTax, PqzPoolTaxOutput} from "../../../../src/pqz/pool/PqzPoolTypes.sol";
import {EnvKit} from "../../../helpers/EnvKit.sol";
import {PqzPoolLedgerTest} from "./PqzPoolLedger.t.sol";

/// @notice The pool's ledger (PQP-0009, `PqzPoolLedgerTest`'s five invariants) with the taxed step B among its entries, on a
///         kind 13 token with a tax class (spec 2026-12-22-pqz-pool-taxed-payment.md §7; the pqz-tax plan, Task PC6): a step A
///         without the public `feeB`, then either form of step B with and without a fee leg, in any order with every other
///         entry. The recorded value moves whole from the pool to the accounts whatever its hidden split; besides, no pending
///         slot of a party changes or empties and no party passes `K_MAX`. UNAUDITED.
/// forge-config: default.invariant.runs = 16
contract PqzPoolTaxInvariantsTest is PqzPoolLedgerTest {
    bytes32[3] internal parties; // the payee, the tax account, the fee payee
    mapping(bytes32 ua => mapping(uint256 => uint256)) internal slot;
    mapping(bytes32 ua => uint256) internal seen;
    uint256[2] internal taxedHits; // without and with a fee leg

    function setUp() public override {
        super.setUp();
        _taxTerms(toks[1]);
        parties = [bob, carol, alice];
        pendN[1][carol] = IPqzToken(toks[1]).pqzAccount(carol, 0).pendingCount;
        bytes4[] memory s = new bytes4[](2);
        (s[0], s[1]) = (this.handleStepAFree.selector, this.handleTaxed.selector);
        targetSelector(FuzzSelector(address(this), s));
    }

    function _wrap13(IFactoryToken.TokenConfig memory c) internal pure override {
        _taxOn(c);
    }

    // ------------------------------------------------------------------ the entries

    function doTaxed(PqzPoolDigest memory nf, uint64 fee, bool leg, uint256 s) external {
        address t = toks[1];
        PqzPoolPayWithTax memory b;
        PqzPoolTaxOutput memory o;
        (b.chainUid, b.token, b.nullifier, b.salt) = (EnvKit.codeUidOf(t), t, nf, bytes16(uint128(s)));
        (b.taxAccount, b.taxClass, b.payId) = (carol, 1, bytes32(s));
        (b.taxRateLo, b.taxRateHi, b.minAmt, b.validUntilBlock) = (80_000, 80_000, 10, uint64(_vub()));
        if (fee != 0) b.feeRecipient = _feeTo();
        o.uPay = PqzCt.packMem(_blob(s, PqzCt.PK));
        (o.vNet, o.vNetAuditor, o.vTax, o.vTaxAuditor) = (_v(s + 1), _v(s + 2), _v(s + 3), _v(s + 4));
        if (leg) {
            (b.feePayee, b.feeRateLo) = (alice, 10_000);
            (o.vFee, o.vFeeAuditor) = (_v(s + 5), _v(s + 6));
            if (!_feeInMain()) o.uFee = PqzCt.packMem(_blob(s + 7, PqzCt.PK));
        }
        IPqzPoolTax x = IPqzPoolTax(t);
        x.mtxPoolPayWithTax(b, o, P, _verdictUnder(t, x.poolPayWithTaxStatement(b, o), P, x.poolTaxPsid()));
    }

    function _v(uint256 s) internal pure returns (bytes memory) {
        return PqzCt.packMem(_blob(s, PqzCt.V));
    }

    /// The fee leg is in the main blob (the auditor on: PPX-0012).
    function _feeInMain() internal pure returns (bool) {
        return PqzSet.S_AUD >= 3;
    }

    // ------------------------------------------------------------------ the handler

    function handleStepAFree(uint256 seed) external {
        feeB = 0;
        this.handleStepA(seed);
        feeB = FEEB;
    }

    function handleTaxed(uint256 seed) external {
        uint256 n = waits.length;
        for (uint256 j; j < n; ++j) {
            Wait storage x = waits[(uint128(seed) % n + j) % n];
            if (x.tok != 1 || !x.stepB || x.link != 0) continue;
            bool leg = x.feeB == 0 && seed >> 255 == 0;
            uint256 s = _next();
            try this.doTaxed(x.nf, x.feeB, leg, s) {
                _paidB(x);
                _expectCredit(1, bob, x.nf);
                _expectCredit(1, carol, x.nf);
                if (leg && _feeInMain()) _expectCredit(1, alice, x.nf);
                else if (leg) ++pendN[1][alice]; // its slot is in the fee blob
                ++taxedHits[leg ? 1 : 0];
            } catch {}
            return;
        }
    }

    // ------------------------------------------------------------------ the invariants

    /// forge-config: default.invariant.runs = 16
    /// forge-config: default.invariant.depth = 32
    function invariant_slotsKept() public {
        IPqzToken t = IPqzToken(toks[1]);
        assertEq(t.pqzAccount(carol, 0).pendingCount, pendN[1][carol], "the tax account's credits");
        for (uint256 j; j < 3; ++j) {
            bytes32 ua = parties[j];
            IPqzToken.AccountState memory a = t.pqzAccount(ua, 0);
            assertLe(a.accUnits, PqzCore.K_MAX, "K_MAX");
            assertGe(a.pendingCount, seen[ua], "pendingCount never falls");
            for (uint64 k; k < a.pendingCount; ++k) {
                uint256 x = t.pqzPending(ua, 0, k);
                assertTrue(x != 0, "no slot empty");
                if (k < seen[ua]) assertEq(x, slot[ua][k], "no slot changed");
                slot[ua][k] = x;
            }
            seen[ua] = a.pendingCount;
        }
    }

    /// Both forms after a step A with and without `feeB`, every invariant after each receipt; the taxed form twice on one
    /// obligation moves nothing.
    function test_taxedFormsReached() public {
        if (fault) return;
        this.handlePublic(1);
        for (uint256 k; k < 4; ++k) {
            if (k == 1) this.handleStepA(_noteOf(1, 600)); // the taxed form under a public `feeB`
            else this.handleStepAFree(_noteOf(1, 600));
            this.handleLink(k);
        }
        assertEq(waits.length, 4);
        _allTaxed();
        this.handleTaxed(0); // with a fee leg
        _allTaxed();
        this.handleTaxed(1); // `feeB`: no fee leg
        _allTaxed();
        this.handleTaxed(2 | uint256(1) << 255);
        _allTaxed();
        assertEq(abi.encode(taxedHits), abi.encode([uint256(2), 1]));
        this.handleStepB(3); // the untaxed form
        _allTaxed();
        assertEq(hits[1][6], 1);
        for (uint256 k; k < 4; ++k) {
            assertFalse(waits[k].stepB);
            try this.doTaxed(waits[k].nf, waits[k].feeB, false, _next()) {
                fail("an obligation paid twice");
            } catch {}
        }
        _allTaxed();
    }

    function _allTaxed() internal {
        _all();
        invariant_slotsKept();
    }
}

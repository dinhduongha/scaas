// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Excerpts, not compiled: `proofStore` value 2 `NONE_FEE`, the storage and the view of a taxed payment's fee, and their tests, as
// they stood before task B4 of docs/superpowers/plans/2026-12-27-payment-from-state.md.

// ---- src/pqz/PqzCore.sol
        /// @dev PTX-0034: the public fee of a taxed payment's landing by `entryRef`, written under `proofStore` `NONE_FEE` only.
        mapping(bytes32 => TaxedFee) taxedFees;
    /// @dev PTX-0034, one word: the statement's fee word and the verifier fee in it.
    struct TaxedFee {
        uint64 fee;
        uint64 verifierFee;
        bool stored;
    }
    /// @notice `proofStore` (group 3h, spec §4, PP-4): calldata only, or also a `PqzDebitProof` event per debit. `NONE_FEE`
    ///         (PTX-0034): as `NONE` on every built debit; a taxed payment also keeps the fee of its landing in state.
    uint8 internal constant NONE = 0;
    uint8 internal constant LOG = 1;
    uint8 internal constant NONE_FEE = 2;

// ---- src/pqz/PqzStateLib.sol
        // group 3h (PP-4): `NONE`, `LOG` or `NONE_FEE` (PTX-0034), any other value refused
        if (c.proofStore > PqzCore.NONE_FEE) revert IPqzToken.ProofStoreInvalid(c.proofStore);
    function setProofStore(uint8 next) public {
        if (next > PqzCore.NONE_FEE) revert IPqzToken.ProofStoreInvalid(next);
        PqzCore.PqzStorage storage s = PqzCore.$();
        uint8 previous = s.proofStore;
        if (previous == next) return;
        s.proofStore = next;
        emit IPqzToken.ProofStoreSet(previous, next);
    }

// ---- src/pqz/PqzTaxLib.sol
        if (s.proofStore == PqzCore.NONE_FEE) {
            s.taxedFees[ref] = PqzCore.TaxedFee(uint64(o.fee), uint64(o.verifierFee), true);
        }

// ---- src/pqz/PqzTaxLayer.sol
    function _taxedFeeOfBody(bytes32 entryRef) internal view returns (bool, uint64, uint64) {
        PqzCore.TaxedFee storage f = PqzCore.$().taxedFees[entryRef];
        return (f.stored, f.fee, f.verifierFee);
    }

// ---- src/pqz/IPqzTaxedPayment.sol
    /// @notice The fee word and the verifier fee of the landing, stored only for a payment made under `proofStore` 2.
    function taxedFeeOf(bytes32 entryRef) external view returns (bool stored, uint64 fee, uint64 verifierFee);

// ---- test/pqz/PqzProofStore.t.sol
    /// PTX-0034: on every built debit value 2 behaves as `NONE`: no log; the record keeps its own mode.
    function test_proofStore_noneFee_op1() public {
        _op1(feeT, PqzCore.NONE_FEE);
    }

    function test_proofStore_noneFee_op7() public {
        _op7(feeT, PqzCore.NONE_FEE);
    }

// ---- test/as/confidential/PqzTax.t.sol
    /// PTX-0034, R28: `proofStore` 2 stores the fee of the landing, 0 and 1 store none; a later fee or mode changes no earlier
    /// payment. Under 1 the logged header is the statement's first 1,024 B, an op 1 debit's 640 B.
    function test_feeOfLanding_option_and_proofLog() public {
        (vFee, vFeeMax) = (2, 10);
        for (uint8 m; m < 3; ++m) {
            pStore = m;
            _useOffchain(false, bytes32(uint256(m) + 20));
            IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, true, true, 1);
            t.beneficiaryUA = more[6];
            bytes memory st = _tax().taxStatement(t, 0);
            IPqzToken.PqzSignedVerdict memory v = _verdictOf(t, 0);
            vm.recordLogs();
            bytes32 ref = _tax().mtxConfidentialPayWithTax(t, PROOF, _pqAuth(), "", v);
            assertEq(_header(), m == 1 ? _slice(st, 0, 1_024) : bytes(""), "the logged header");
            bytes32 c = _uid();
            vm.prank(ownerA);
            tok.setVerifierFee(1, c);
            (bool stored, uint64 fee, uint64 vf) = _tax().taxedFeeOf(ref);
            assertEq(abi.encode(stored, fee, vf), m == 2 ? abi.encode(true, 5, 2) : abi.encode(false, 0, 0));
        }

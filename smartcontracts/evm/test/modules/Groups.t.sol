// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {kindModuleNames, deployKindModules, kindImplArgs} from "../../script/KindModules.sol";
import {regArgs} from "../helpers/Catalogue.sol";

/// Owner 2026-11-10 (CTR-TOK-0030's Change, the body modules by function): W holds the wrap entries only, R the regulated
/// layer's entries only (8-13), S the PQZ state, setters and views (5, 12, 13; was Q2; 12 since owner 2026-11-13). Pins which module holds which entry, and
/// that every stub of every face forwards to the module that declares its entry (each module's code replaced, after the
/// face's constructor checked it, by one that answers its own index).
contract GroupsTest is Test {
    address internal constant F = address(0xFAC);
    uint8[12] internal kinds = [0, 1, 2, 3, 4, 5, 8, 9, 10, 11, 12, 13];
    string[14] internal faces = [
        "NormalToken",
        "WrappedToken",
        "NormalZetherToken",
        "WrappedZetherToken",
        "NormalPqzToken",
        "WrappedPqzToken",
        "",
        "",
        "NormalRegulatedToken",
        "WrappedRegulatedToken",
        "NormalZetherRegulatedToken",
        "WrappedZetherRegulatedToken",
        "NormalPqzRegulatedToken",
        "WrappedPqzRegulatedToken"
    ];
    /// R on 8-13: the regulated layer's entries (`RegulatedBase` and the kind's `disableFeature`), the same on every kind;
    /// round 3s (spec 2026-11-10-token-lists.md §6.1): 14 -> 18, + `enableFeature`, `listFlagsOf`, `setAllowed`, `setDenied`; PFS-0023: 19, + `operatorRefOf`.
    string[19] internal rNames = [
        "canReceive",
        "disableFeature",
        "enableFeature",
        "forceTransfer",
        "freeze",
        "freezeOf",
        "isFrozen",
        "listFlagsOf",
        "operatorRefOf",
        "operatorTransfer",
        "order",
        "pause",
        "recordOrder",
        "regulatedConfig",
        "revokeOrder",
        "setAllowed",
        "setDenied",
        "unfreeze",
        "unpause"
    ];
    /// The taxed confidential payment's configuration (`IConfidentialTax`, PTX-0005 to PTX-0008) and its versions (PFS-0010): R
    /// too, on kinds 10 to 13 only.
    string[16] internal confTaxNames = [
        "setConfTaxClass",
        "retireConfTaxClass",
        "confTaxClasses",
        "confTaxClass",
        "confTaxClassAt",
        "liveTaxClassCount",
        "setConfMinAmt",
        "setConfFeeFloors",
        "confMinAmt",
        "confMinAmtAt",
        "confFeeFloors",
        "confFeeFloorsAt",
        "setConfTaxAccount",
        "setTaxAccountOf",
        "confTaxAccount",
        "taxAccountOf"
    ];
    /// The second auditor's room (SAU-0037): the views of the tax configuration that kinds 12 and 13 forward from the face to
    /// `ConfTaxLib` and `PqzTaxLib`, in no module there; on 10 and 11 in R as the rest.
    string[8] internal confTaxFaceNames = [
        "confTaxClasses",
        "confTaxClass",
        "confTaxClassAt",
        "confMinAmt",
        "confMinAmtAt",
        "confFeeFloors",
        "confFeeFloorsAt",
        "confTaxAccount"
    ];
    /// The taxed PQZ payment (PTX-0030 to PTX-0035), both forms and its id: R too, on kinds 12 and 13 only. Its three other
    /// views are the face's forwards to `PqzTaxLib` (SAU-0037): 6 -> 3.
    /// SAU-0030: + both forms with a second auditor, its statement view the face's; 3 -> 5.
    string[5] internal pqzTaxNames = [
        "mtxConfidentialPayWithTax",
        "mtxConfidentialPayWithTax",
        "proofSystemIdTax",
        "mtxConfidentialPayWithTaxSecondAuditor",
        "mtxConfidentialPayWithTaxSecondAuditor"
    ];
    /// S on 5, 12 and 13: the PQZ state, the four setters and the views but `verifyTransferAmount`; on 13 without `underlyings`
    /// (kind 13 restates it from the wrapped layer: its W holds it); on 12 (owner 2026-11-13) without the two wrap-only
    /// entries at the end (`unwrapBinding`, `underlyings`).
    // round 3t: + setVerifierFee (gen_faces.py S_SETTERS)
    // the three-key model (CTR-PQZ-0041): + `pqzSkipped`
    // CTR-GOV-0037: `setAuditorUA`, `auditorUAOf`, `auditorState` (set-auditor A4) left S for the face's forward to `PqzAuditorLib`
    // CTR-PQZ-0082: + `pqzProofCarry`; 39 -> 40
    // SAU-0037: `burnStatement`, `disclosureStatement`, `transferSingleStatement`, `transferStatement`, `unshieldUnwrapStatement` left S for the face's forward to `PqzViewLib`; 40 -> 35
    string[35] internal sNames = [
        "auditorMode",
        "auditorUA",
        "confidentialFee",
        "disclosureMode",
        "envelopeBinding",
        "maxShielded",
        "minDecoyFee",
        "pqzAcc",
        "pqzAccount",
        "pqzCancelVerifier",
        "pqzDebitRecord",
        "pqzEntryBlob",
        "pqzPending",
        "pqzPendingCt",
        "pqzProofCarry",
        "pqzShieldPayers",
        "pqzSkipped",
        "pqzRevokeVerifier",
        "pqzSetVerifier",
        "pqzVerifyConfig",
        "precompile",
        "proofStore",
        "proofSystemId",
        "setProofStore",
        "setVerifierFee",
        "shieldScale",
        "totalShielded",
        "transferCiphertextHash",
        "transferEntry",
        "verifier",
        "verifierAt",
        "verifierFeeAt",
        "verifierFeeVersion",
        "unwrapBinding",
        "underlyings"
    ];

    /// O on 2, 3, 10, 11 (CTR-TOK-0030's Change of 2026-12-06, zether-pool L2 controller call 10): the Zether pool's entries
    /// and views, the same on the four kinds; each entry task appends its rows (`poolExclude` and `poolAssocRoots` in
    /// `oRegNames`, kinds 10 and 11 only). Task 14: the four views of the resolution. Task 17: the public deposit and its
    /// six views. Task 18: the hidden deposit. Task 19: the withdraw and `poolNullifier`. Task 20: the ragequit.
    /// Task 21: `poolAuditorLink`. Task 22: the hidden withdraw and `poolCredit`. Task 23: the ASP root and `poolAspRoots`. Task 24:
    /// `poolDeposits`. Task 26: `poolSpends`. The second auditor (SAU-0030): the hidden withdraw with it and its three views;
    /// 24 -> 28.
    string[28] internal oNames = [
        "poolOn",
        "poolConfig",
        "poolSink",
        "poolId",
        "poolDeliveries",
        "poolDeliveryCount",
        "mtxPoolDepositPublic",
        "mtxPoolDepositHidden",
        "poolDeposit",
        "poolNonce",
        "poolLeaves",
        "poolNextIndex",
        "poolRoots",
        "poolDepositCount",
        "mtxPoolWithdraw",
        "poolNullifier",
        "mtxPoolRagequit",
        "poolAuditorLink",
        "mtxPoolWithdrawHidden",
        "poolCredit",
        "mtxPoolSetAspRoot",
        "poolAspRoots",
        "poolDeposits",
        "poolSpends",
        "mtxPoolWithdrawHiddenSecondAuditor",
        "poolWithdrawHiddenSecondAuditorStatement",
        "poolCreditSecondAuditor",
        "poolCreditSecondAuditorSpends"
    ];
    /// Task 24: the exclusion and its window, kinds 10 and 11 only (ZAP-0025); ZPX-0013: the taxed payment and its two views;
    /// SAU-0030: the same with a second auditor and its three views.
    string[] internal oRegNames = [
        "poolExclude",
        "poolAssocRoots",
        "mtxPoolPayWithTax",
        "poolTaxedSpends",
        "poolTaxed",
        "mtxPoolPayWithTaxSecondAuditor",
        "poolPayWithTaxSecondAuditorStatement",
        "poolTaxedSecondAuditor",
        "poolTaxedSecondAuditorSpends"
    ];

    function create(bytes memory init) external returns (address a) {
        assembly ("memory-safe") {
            a := create(0, add(init, 32), mload(init))
            if iszero(a) {
                let m := mload(0x40)
                returndatacopy(m, 0, returndatasize())
                revert(m, returndatasize())
            }
        }
    }

    function _core(uint8 k) internal pure returns (bytes memory) {
        return k >= 8 ? regArgs() : bytes("");
    }

    function _json(string memory artifact) internal view returns (string memory) {
        string[] memory p = vm.split(artifact, ":");
        return vm.readFile(string.concat(vm.envOr("FOUNDRY_OUT", string("out")), "/", p[0], "/", p[1], ".json"));
    }

    function _eq(string memory a, string memory b) internal pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }

    /// The module's own entries (its group's), by signature: the ABI less the identity views and what every core inherits
    /// and the token keeps (`ModulesTest._exempt`'s list).
    function _entries(string memory artifact) internal view returns (string[] memory out) {
        string[] memory sigs = vm.parseJsonKeys(_json(artifact), ".methodIdentifiers");
        out = new string[](sigs.length);
        uint256 n;
        for (uint256 i; i < sigs.length; ++i) {
            if (!_kept(keccak256(bytes(sigs[i])))) out[n++] = sigs[i];
        }
        assembly ("memory-safe") {
            mstore(out, n)
        }
    }

    function _kept(bytes32 s) internal pure returns (bool) {
        return s == keccak256("kind()") || s == keccak256("moduleGroup()") || s == keccak256("factory()")
            || s == keccak256("FACTORY()") || s == keccak256("COMPLIANCE_REGISTRY_CODEHASH()")
            || s == keccak256("pqzSet()") || s == keccak256("name()") || s == keccak256("symbol()")
            || s == keccak256("decimals()") || s == keccak256("totalSupply()") || s == keccak256("balanceOf(address)")
            || s == keccak256("allowance(address,address)") || s == keccak256("transfer(address,uint256)")
            || s == keccak256("transferFrom(address,address,uint256)") || s == keccak256("approve(address,uint256)")
            || s == keccak256("balanceOfUA(bytes32)") || s == keccak256("transferToUA(bytes32,uint256)")
            || s == keccak256("implementation()") || s == keccak256("registry()") || s == keccak256("chainUid()")
            || s == keccak256("IS_HEDERA()") || s == keccak256("SMART_KEY_ACCOUNT_IMPL()")
            || s == keccak256("RATE_WINDOW()");
    }

    function _has(string[] memory sigs, string memory name) internal pure returns (bool) {
        for (uint256 i; i < sigs.length; ++i) {
            if (_eq(vm.split(sigs[i], "(")[0], name)) return true;
        }
        return false;
    }

    /// The index in `kind`'s module list of the module whose artifact name ends in `group` (one letter), or `type(uint256).max`.
    function _find(uint8 k, string memory group) internal view returns (uint256) {
        string[] memory n = kindModuleNames(k);
        for (uint256 i; i < n.length; ++i) {
            if (_eq(n[i], string.concat(faces[k], "Modules.sol:", faces[k], group))) return i;
        }
        return type(uint256).max;
    }

    /// R holds exactly the regulated layer's entries on 8-13; W is gone on 8, 10, 12 and holds none of them on 9, 11, 13;
    /// the other kinds have no R.
    function test_g_regulatedEntriesRunInR() public view {
        for (uint256 x; x < kinds.length; ++x) {
            uint8 k = kinds[x];
            uint256 r = _find(k, "R");
            uint256 w = _find(k, "W");
            if (k < 8) {
                assertEq(r, type(uint256).max, string.concat(faces[k], ": no R"));
                assertEq(w != type(uint256).max, k % 2 == 1, string.concat(faces[k], ": W on the wrapped kinds only"));
                continue;
            }
            assertTrue(r != type(uint256).max, string.concat(faces[k], ": R"));
            string[] memory rs = _entries(kindModuleNames(k)[r]);
            uint256 tax = k >= 12 ? confTaxNames.length - confTaxFaceNames.length : k >= 10 ? confTaxNames.length : 0;
            uint256 pay = k >= 12 ? pqzTaxNames.length : 0;
            assertEq(
                rs.length, rNames.length + tax + pay, string.concat(faces[k], "R: the regulated entries and no other")
            );
            for (uint256 i; k >= 10 && i < confTaxNames.length; ++i) {
                bool face;
                for (uint256 j; k >= 12 && j < confTaxFaceNames.length; ++j) {
                    face = face || _eq(confTaxNames[i], confTaxFaceNames[j]);
                }
                assertEq(_has(rs, confTaxNames[i]), !face, string.concat(faces[k], "R: ", confTaxNames[i]));
            }
            for (uint256 i; i < pay; ++i) {
                assertTrue(_has(rs, pqzTaxNames[i]), string.concat(faces[k], "R: ", pqzTaxNames[i]));
            }
            for (uint256 i; i < rNames.length; ++i) {
                assertTrue(_has(rs, rNames[i]), string.concat(faces[k], "R: ", rNames[i]));
            }
            if (k % 2 == 0) {
                assertEq(w, type(uint256).max, string.concat(faces[k], ": W renamed R"));
                continue;
            }
            string[] memory ws = _entries(kindModuleNames(k)[w]);
            for (uint256 i; i < rNames.length; ++i) {
                assertFalse(_has(ws, rNames[i]), string.concat(faces[k], "W: ", rNames[i]));
            }
            assertTrue(
                _has(ws, "wrap") && _has(ws, "rescue") && _has(ws, "underlyings"),
                string.concat(faces[k], "W: the wrap bodies")
            );
        }
    }

    /// S holds exactly the PQZ state, setters and views on 5, 12 and 13, and Q none of them; no other kind has S.
    function test_g_stateEntriesRunInS() public view {
        for (uint256 x; x < kinds.length; ++x) {
            uint8 k = kinds[x];
            uint256 s = _find(k, "S");
            if (k != 5 && k != 12 && k != 13) {
                assertEq(s, type(uint256).max, string.concat(faces[k], ": no S"));
                continue;
            }
            assertTrue(s != type(uint256).max, string.concat(faces[k], ": S"));
            string[] memory ss = _entries(kindModuleNames(k)[s]);
            string[] memory qs = _entries(kindModuleNames(k)[_find(k, "Q")]);
            uint256 want = k == 5 ? sNames.length : k == 13 ? sNames.length - 1 : sNames.length - 2;
            assertEq(ss.length, want, string.concat(faces[k], "S: the state, setters and views and no other"));
            for (uint256 i; i < want; ++i) {
                assertTrue(_has(ss, sNames[i]), string.concat(faces[k], "S: ", sNames[i]));
                assertFalse(_has(qs, sNames[i]), string.concat(faces[k], "Q: ", sNames[i]));
            }
            assertTrue(
                _has(qs, "mtxShield") && !_has(qs, "verifyTransferAmount"),
                string.concat(faces[k], "Q: the ops; the verdict view is the face's (SAU-0037)")
            );
        }
    }

    /// pqz-pool L2 Task 6 (controller call 9, property 1): the pool's rows of each PQZ kind (4, 5, 12, 13) are exactly its
    /// `<Kind>O` module's entries, O is the kind's last module, and no other module of the kind holds one (the face only
    /// forwards: `test_g_everyStubForwardsToItsModule`). Each entry task extends `pqzONames` with its rows. Task 10: the
    /// hidden deposit's two overloads (direct and `UAEnvelope` twin, one name each) and its statement view; 7 -> 10. Task 11:
    /// step 2 and its statement view; 10 -> 12. Task 12: the public deposit; 12 -> 13. Task 13: the public withdraw and its
    /// statement view; 13 -> 15. Task 14: the merged hidden withdraw and its statement view; 15 -> 17.
    /// Task 15: the two-step hidden withdraw's steps and their statement views; 17 -> 21. Task 16: the link and its view;
    /// 21 -> 23. Task 17: the ragequit and its view; 23 -> 25. Task 18: `poolExclude`, kinds 12 and 13 only
    /// (`pqzORegNames`, PQP-0037). Task 19: the ASP's post (PQP-0038); 25 -> 26. Task 21: PQP-0042's 18 views
    /// (`poolDepositCount`'s two overloads, one name each); 26 -> 44. The relocation pass before Task 26 (owner 2026-12-16,
    /// CTR-TOK-0030's Change): step 1's signed twin leaves O for Q (kinds 5, 12, 13) and P (kind 4), so O keeps one
    /// `mtxPoolDepositHidden`, the direct overload; 44 -> 43. The twin is checked by its selector (`_twinIn`).
    /// SAU-0037: six statement views left O for the face's forward to the pool's libraries; 43 -> 37.
    /// SAU-0033: the three payouts with a second auditor, their statement views the face's; 37 -> 40.
    string[40] internal pqzONames = [
        "poolOn",
        "poolConfig",
        "poolConstant",
        "poolSink",
        "poolPsid",
        "poolWithdrawForm",
        "poolAssocStep",
        "mtxPoolDepositHidden",
        "mtxPoolDepositComplete",
        "poolNoteInStatement",
        "mtxPoolDepositPublic",
        "mtxPoolWithdraw",
        "mtxPoolWithdrawHidden",
        "mtxPoolWithdrawStepA",
        "mtxPoolWithdrawStepB",
        "mtxPoolLink",
        "mtxPoolRagequit",
        "poolRagequitStatement",
        "mtxPoolPostAspRoot",
        "poolRoots",
        "poolLeaves",
        "poolNextIndex",
        "poolReservedLeaves",
        "poolNullifier",
        "poolStepA",
        "poolLink",
        "poolDeposit",
        "poolDepositCount",
        "poolDepositCount",
        "poolDepositAt",
        "poolDeliveries",
        "poolDeliveryCount",
        "poolAssocRoots",
        "poolAspRoots",
        "poolDeposits",
        "poolCompletions",
        "poolSpends",
        "mtxPoolWithdrawHiddenSecondAuditor",
        "mtxPoolWithdrawStepASecondAuditor",
        "mtxPoolWithdrawStepBSecondAuditor"
    ];
    /// `poolExclude`, then the pool's taxed payment (PPX-0040): 1 -> 4; its statement view the face's (SAU-0037): 4 -> 3.
    /// SAU-0039: + the taxed one with a second auditor; 3 -> 4.
    string[] internal pqzORegNames =
        ["poolExclude", "mtxPoolPayWithTax", "poolTaxPsid", "mtxPoolPayWithTaxSecondAuditor"];

    /// O holds exactly the pool's rows on 2, 3, 10, 11 (Zether) and on 4, 5, 12, 13 (PQZ), and no other module of those kinds
    /// holds one; no other kind has O. On the PQZ kinds step 1's signed twin (`POOL_STEP1_TWIN`) is no O row: it runs in Q on
    /// 5, 12 and 13 and in P on 4 (owner 2026-12-16), exactly one module of the kind holding it.
    function test_g_poolEntriesRunInO() public view {
        for (uint256 x; x < kinds.length; ++x) {
            uint8 k = kinds[x];
            uint256 o = _find(k, "O");
            bool zether = k == 2 || k == 3 || k == 10 || k == 11;
            bool pqz = k == 4 || k == 5 || k == 12 || k == 13;
            if (!zether && !pqz) {
                assertEq(o, type(uint256).max, string.concat(faces[k], ": no O"));
                continue;
            }
            string[] memory names = kindModuleNames(k);
            assertEq(o, names.length - 1, string.concat(faces[k], ": O, last in modules()"));
            this.poolRowsIn(names[o], k, true);
            for (uint256 m; m < o; ++m) {
                this.poolRowsIn(names[m], k, false);
            }
            if (!pqz) continue;
            uint256 t = _find(k, k == 4 ? "P" : "Q");
            for (uint256 m; m <= o; ++m) {
                assertEq(this.twinIn(names[m]), m == t, string.concat(names[m], ": step 1's signed twin"));
            }
        }
    }

    /// @dev `PqzLayer.POOL_STEP1_TWIN`: `mtxPoolDepositHidden(UAEnvelope, ...)`'s selector.
    bytes4 internal constant POOL_STEP1_TWIN = 0x5bec8e40;

    /// @dev Whether module `artifact` declares step 1's signed twin (its artifact read in a frame of its own).
    function twinIn(string memory artifact) external view returns (bool) {
        string[] memory es = _entries(artifact);
        for (uint256 i; i < es.length; ++i) {
            if (bytes4(keccak256(bytes(es[i]))) == POOL_STEP1_TWIN) return true;
        }
        return false;
    }

    /// @dev `test_g_poolEntriesRunInO`'s check of one module `artifact` of kind `k`, its artifact read once, in a frame of its
    ///      own (memory freed per module): with `isO`, exactly the kind's pool rows; else none.
    function poolRowsIn(string memory artifact, uint8 k, bool isO) external view {
        string[] memory es = _withoutTwin(_entries(artifact));
        string[] memory rows = _poolRows(k);
        if (isO) assertEq(es.length, rows.length, string.concat(artifact, ": the pool's rows and no other"));
        for (uint256 i; i < rows.length; ++i) {
            assertEq(_has(es, rows[i]), isO, string.concat(artifact, ": ", rows[i]));
        }
    }

    /// @dev `sigs` less step 1's signed twin (checked apart: `twinIn`), so a module holding it holds no pool row by name.
    function _withoutTwin(string[] memory sigs) internal pure returns (string[] memory out) {
        out = new string[](sigs.length);
        uint256 n;
        for (uint256 i; i < sigs.length; ++i) {
            if (bytes4(keccak256(bytes(sigs[i]))) != POOL_STEP1_TWIN) out[n++] = sigs[i];
        }
        assembly ("memory-safe") {
            mstore(out, n)
        }
    }

    /// @dev The pool rows of kind `k`: Zether's (`oRegNames` too on 10, 11), or the PQZ kinds' (`pqzORegNames` too on 12, 13).
    function _poolRows(uint8 k) internal view returns (string[] memory r) {
        if (k == 4 || k == 5 || k == 12 || k == 13) {
            uint256 preg = k >= 12 ? pqzORegNames.length : 0;
            r = new string[](pqzONames.length + preg);
            for (uint256 i; i < r.length; ++i) {
                r[i] = i < pqzONames.length ? pqzONames[i] : pqzORegNames[i - pqzONames.length];
            }
            return r;
        }
        uint256 reg = k >= 8 ? oRegNames.length : 0;
        r = new string[](oNames.length + reg);
        for (uint256 i; i < r.length; ++i) {
            r[i] = i < oNames.length ? oNames[i] : oRegNames[i - oNames.length];
        }
    }

    /// Every entry of every module of every kind, called on the kind's implementation with zero arguments, reaches that
    /// module: each module's code is swapped (after the constructor's checks) for one that answers `index + 1`.
    function test_g_everyStubForwardsToItsModule() public {
        uint256 routed;
        for (uint256 x; x < kinds.length; ++x) {
            routed += this.routeKind(kinds[x]); // one call frame per kind: its memory (the artifacts read) is freed after it
        }
        emit log_named_uint("T66B-3P | stubs routed to their module", routed);
    }

    /// Every entry of kind `k`'s modules, called on its face with the modules replaced by stubs answering their position.
    function routeKind(uint8 k) external returns (uint256 routed) {
        (address[] memory ms,) = deployKindModules(k, F, _core(k));
        string memory n = faces[k];
        address impl = this.create(
            bytes.concat(vm.getCode(string.concat(n, ".sol:", n)), abi.encode(F, kindImplArgs(k, ms, _core(k))))
        );
        string[] memory names = kindModuleNames(k);
        for (uint256 i; i < ms.length; ++i) {
            vm.etch(ms[i], abi.encodePacked(hex"60", uint8(i + 1), hex"60005260206000f3"));
        }
        for (uint256 i; i < ms.length; ++i) {
            string[] memory sigs = _entries(names[i]);
            for (uint256 j; j < sigs.length; ++j) {
                // 8,192 zero bytes: the longest static head, `mtxPoolPayWithTax`'s (ZPX-0010, over 128 words), fits
                (bool ok, bytes memory ret) =
                    impl.call(bytes.concat(bytes4(keccak256(bytes(sigs[j]))), new bytes(8192)));
                string memory what = string.concat(n, ".", sigs[j], " -> ", vm.split(names[i], ":")[1]);
                assertTrue(ok, what);
                assertEq(ret, abi.encode(i + 1), what);
                ++routed;
            }
        }
    }
}

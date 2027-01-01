// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {console2} from "forge-std/Test.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IPqzSecondAuditor, IPqzSecondAuditorTax} from "../../src/pqz/IPqzSecondAuditor.sol";
import {IPqzTaxedPayment} from "../../src/pqz/IPqzTaxedPayment.sol";
import {IPqzToken} from "../../src/pqz/IPqzToken.sol";
import {PqzCore} from "../../src/pqz/PqzCore.sol";
import {PqzSet} from "../../src/pqz/PqzSet.sol";
import {IPqzPoolTax} from "../../src/pqz/pool/IPqzPoolTax.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {IPqzSecondAuditorTaxSigned, PqzSecondAuditorTaxKit} from "../as/confidential/PqzSecondAuditorTax.t.sol";
import {nid} from "../helpers/Ids.sol";
import {MtxDigest} from "../helpers/MtxDigest.sol";
import {ecdsa} from "../metatx/NamedEntry.t.sol";
import {PqzNamed} from "./helpers/PqzNamed.sol";
import {RestEntries} from "./helpers/RestEntries.sol";
import {GasBurner, GasMeter} from "./PqzStateGas.t.sol";
import {PqzPoolSecondAuditorTaxKit} from "./pool/PqzPoolSecondAuditorTax.t.sol";

using PqzNamed for IPqzTaxedPayment;

/// @notice The taxed payments' part of the measurement of `REST` and `REST_FLOOR` (CTR-PQZ-0028's Change of 2027-01-01) at the set of
///         the build: ops 16 and 19 on the token, 17 and 22 on the pool, every form `(S, F, A)` of each (an opening token, a hidden
///         fee leg, the auditor's copy), at its dearest: the envelopes or the sealed reference, the longest proof of the form at this
///         set, a native EOA verifier, the holder's ML-DSA-65 at 151,718, kind 12 with the reads of `_regulateAll`. The largest of each
///         term over the forms the figures hold is pinned in `vectors/pqz-rest/<set>.json` (`REST_WRITE=true` writes), which the two
///         measuring tests of the figures read beside their own rows (`_taxedRest`). A form above the set's `REST_FLOOR` is outside the
///         figures, as the hidden ragequit is, and named with its floor in `_over`: the list is exact both ways. UNAUDITED.
abstract contract TaxedRest is RestEntries {
    uint256 private maxStd;
    uint256 private maxFloor;
    GasMeter internal meter = new GasMeter();

    /// A form measured as `cd` on `t`; `outside`: its floor where `_over` names it, else 0.
    function _form(uint256 outside, address t, bytes memory cd, string memory what) internal {
        (uint256 std, uint256 floor) = _terms(meter, t, cd, what);
        if (floor > PqzSet.PQZ_VERIFIER_REST_FLOOR_GAS) {
            assertEq(floor, outside, string.concat(what, ": above REST_FLOOR, and not the floor it is named with"));
            return;
        }
        assertEq(outside, 0, string.concat(what, ": named as outside the figures, and REST_FLOOR holds it"));
        if (std > maxStd) maxStd = std;
        if (floor > maxFloor) maxFloor = floor;
    }

    function _held(string memory name) internal {
        console2.log(
            string.concat("REST ", PqzSet.NAME, " | ", name, ": largest standard / floor held"), maxStd, maxFloor
        );
        _pinRest(string.concat(name, "_standard"), maxStd);
        _pinRest(string.concat(name, "_floor"), maxFloor);
        assertLe(maxStd, PqzSet.PQZ_VERIFIER_REST_MEASURED_GAS, "REST's measured part holds them");
    }

    function _name(string memory op, bool s, bool f, bool a) internal pure returns (string memory) {
        return string.concat(op, s ? " S1" : " S0", f ? "F1" : "F0", a ? "A1" : "A0");
    }

    function _at(string memory file, string memory arr, uint256 i) internal view returns (bool, string memory) {
        string memory k = string.concat(".", arr, "[", vm.toString(i), "]");
        return (vm.keyExistsJson(file, k), k);
    }

    /// `n` bytes without a zero one.
    function _full(uint256 n) internal pure returns (bytes memory p) {
        p = new bytes(n);
        for (uint256 i; i < n; i += 32) {
            uint256 w = uint256(keccak256(abi.encode("proof", i))) | (type(uint256).max / 255);
            assembly ("memory-safe") { mstore(add(add(p, 32), i), w) }
        }
    }
}

contract PqzTaxedRestTest is PqzSecondAuditorTaxKit, TaxedRest {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    function _denylist() internal pure override returns (bool) {
        return true;
    }

    /// The longest proof of each form at this set, the committed proofs' own lengths: op 16's (bits `S F A`), then from 8 op 19's.
    uint256[16] internal plen;

    function _readLens(uint256 op, string memory file) internal {
        uint256 free; // the file is megabytes: its memory given back at the end
        assembly { free := mload(0x40) }
        string memory p = string.concat(vm.projectRoot(), "/../vectors/pqz/");
        string memory q = string.concat(p, PqzSet.NAME, "/", file);
        string memory j = vm.readFile(vm.exists(q) ? q : string.concat(p, file)); // n2048-kmax1024's stand one level up
        for (uint256 i;; ++i) {
            (bool on, string memory k) = _at(j, "rows", i);
            if (!on) break;
            if (vm.parseJsonUint(j, string.concat(k, ".op")) != op) continue;
            uint256 f = vm.parseJsonUint(j, string.concat(k, ".split")) * 4
                + vm.parseJsonUint(j, string.concat(k, ".feeLeg")) * 2
                + vm.parseJsonUint(j, string.concat(k, ".auditorOn"));
            uint256 l = vm.parseJsonUint(j, string.concat(k, ".proof_bytes"));
            if (op == 19) f += 8;
            if (l > plen[f]) plen[f] = l;
        }
        assembly { mstore(0x40, free) }
    }

    function _len(uint256 op, bool s, bool f, bool a) internal view returns (uint256 n) {
        n = plen[(op == 19 ? 8 : 0) + (s ? 4 : 0) + (f ? 2 : 0) + (a ? 1 : 0)];
        assertGt(n, 0, "no proof of the form at this set");
    }

    /// The entry of the form relayed (fee 7): by `mtxExecute`, or by `executeMetaTransaction` where `eoa`.
    function _cd(uint256 op, bool s, bool f, bool a, bool eoa) internal returns (bytes memory) {
        Pay2 memory k = _args(op, s, f, a);
        bytes memory proof = _full(_len(op, s, f, a));
        MetaTxLib.UAEnvelope memory u = _envOf(true);
        u.fee = 7;
        if (!eoa) {
            MetaTxLib.UAMetaTransaction memory w;
            (w.from, w.batch, w.nonce, w.validUntil, w.mode, w.fee) =
            (u.from, u.batch, u.nonce, u.validUntil, u.mode, u.fee);
            w.data = _data(op, k, proof, _uaBindingOf(tok, u));
            return abi.encodeCall(tok.mtxExecute, (w, _uaSig(ecdsa(PK, tok.mtxDigest(w)))));
        }
        MetaTxLib.MetaTransaction memory m;
        (m.from, m.batch, m.nonce, m.validUntil, m.mode, m.fee) =
        (signer, u.batch, u.nonce, u.validUntil, u.mode, u.fee);
        m.data = _data(op, k, proof, _addrBinding(tok, m));
        return abi.encodeWithSignature(
            "executeMetaTransaction((address,bytes,uint256,uint256,uint256,uint32,address,uint256,address),bytes)",
            m,
            ecdsa(PK, MtxDigest.metaTx(address(tok), m))
        );
    }

    function _args(uint256 op, bool s, bool f, bool a) internal returns (Pay2 memory k) {
        k = _pay2(s, f, a, 1);
        if (op == 16) k.t = _pay(s, f, a, 1);
        if (s) k.t.sealedRef = _blob(77, 80);
        else _envelopes(k.t, true, true);
    }

    /// The direct call, its verdict under the relaying envelope's binding `b`.
    function _data(uint256 op, Pay2 memory k, bytes memory proof, bytes32 b) internal view returns (bytes memory) {
        bytes memory st = op == 16 ? _tax().taxStatement(k.t, b) : _x().taxSecondAuditorStatement(k.t, k.a, b);
        IPqzToken.PqzVerdict memory y = _verdict(tok, st, proof);
        y.proofSystemId = op == 16 ? _tax().proofSystemIdTax() : _sa().secondAuditorPsid();
        IPqzToken.PqzSignedVerdict memory v = _sign(tok, VKEY, y);
        if (op == 19) {
            return abi.encodeCall(
                IPqzSecondAuditorTax.mtxConfidentialPayWithTaxSecondAuditor, (k.t, k.a, proof, _holder(), "", v)
            );
        }
        return abi.encodeCall(
            IPqzTaxedPayment.mtxConfidentialPayWithTax,
            (k.t, PqzNamed.aud(address(tok), k.t), 0, 0, proof, _holder(), "", v)
        );
    }

    function _holder() internal pure returns (IUARegistry.UASig memory h) {
        h.signature = _full(3_309);
    }

    /// The length of op 19's signed overload in the form, its envelope's signature any 65 bytes: compared, never sent.
    function _signedLen(bool s, bool f, bool a) internal returns (uint256) {
        Pay2 memory k = _args(19, s, f, a);
        bytes memory proof = _full(_len(19, s, f, a));
        return abi.encodeCall(
            IPqzSecondAuditorTaxSigned.mtxConfidentialPayWithTaxSecondAuditor,
            (
                _envOf(true),
                k.t,
                k.a,
                proof,
                _holder(),
                "",
                _uaSig(new bytes(65)),
                _sign(tok, VKEY, _verdict(tok, "", proof))
            )
        )
        .length;
    }

    function test_offchainRest_taxedPayments() public {
        _readLens(16, "proof_pqzl_tax.json");
        _readLens(19, "proof_pqzl_aud2.json");
        vm.etch(ML65, address(new GasBurner(151_718 - 2_900)).code);
        pStore = PqzCore.LOG;
        dMode = 1;
        for (uint256 o; o < 2; ++o) {
            bool s = o == 1;
            _offchain(s, s ? bytes32("rest-open") : bytes32("rest-plain"));
            _pub(signer, 1_000);
            bytes32[] memory who = new bytes32[](8);
            (who[0], who[1], who[2], who[3], who[4]) = (alice, vA, bob, carol, feeUA);
            (who[5], who[6], who[7]) = (nid(signer), nid(address(meter)), cAud);
            _regulateAll(address(tok), creg, cadmin, who, 2);
            for (uint256 i; i < 8; ++i) {
                _forms(i < 4 ? 16 : 19, s, i & 2 != 0, i & 1 != 0);
            }
        }
        _saw(IPqzTaxedPayment.mtxConfidentialPayWithTax.selector);
        _saw(IPqzSecondAuditorTax.mtxConfidentialPayWithTaxSecondAuditor.selector);
        _sawAll(BY_TAXED);
        _held("taxed");
    }

    function _forms(uint256 op, bool s, bool f, bool a) internal {
        uint256 free; // the form's memory given back at its end
        assembly { free := mload(0x40) }
        string memory n = _name(op == 16 ? "op 16" : "op 19", s, f, a);
        bytes memory x = _cd(op, s, f, a, false);
        _form(0, address(tok), x, string.concat(n, ", mtxExecute"));
        _form(0, address(tok), _cd(op, s, f, a, true), string.concat(n, ", executeMetaTransaction"));
        if (op == 19) {
            assertLe(_signedLen(s, f, a), x.length, "the signed overload is no longer than the relayed call");
        }
        assembly { mstore(0x40, free) }
    }
}

contract PqzTaxedPoolRestTest is PqzPoolSecondAuditorTaxKit, TaxedRest {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    function _denylist() internal pure override returns (bool) {
        return true;
    }

    /// `rel`'s greatest proof at this set.
    function _len(string memory file, string memory rel) internal view returns (uint256 n) {
        string memory j = vm.readFile(string.concat(vm.projectRoot(), "/../vectors/pqz-pool/", PqzSet.NAME, "/", file));
        for (uint256 i;; ++i) {
            (bool on, string memory k) = _at(j, "rows", i);
            if (!on) break;
            if (keccak256(bytes(vm.parseJsonString(j, string.concat(k, ".relation")))) != keccak256(bytes(rel))) {
                continue;
            }
            uint256 l = vm.parseJsonUint(j, string.concat(k, ".maxProofLen"));
            if (l > n) n = l;
        }
        assertGt(n, 0, rel);
    }

    function _signV(bytes memory st, bytes32 id, bytes memory proof)
        internal
        view
        returns (IPqzToken.PqzSignedVerdict memory)
    {
        IPqzToken.PqzVerdict memory y = _verdict(tok, st, proof);
        y.proofSystemId = id;
        IPqzToken.PqzSignedVerdict memory v = _sign(tok, VKEY, y);
        if (mldsa65) v.sig.signature = _full(3_309);
        return v;
    }

    bool internal mldsa65; // the verdict's signature is an `mldsa65` one

    /// Op 17 over the obligation `seed`.
    function _cd17(bool s, bool f, bool a, uint256 seed) internal returns (bytes memory) {
        Pay memory p = _pp(s, f, a, seed);
        if (s) p.o.sealedRef = _full(80);
        else _envs(p, true, true);
        p.b.relayer = address(meter);
        bytes memory proof = _full(
            _len(
                "max-proof-len.json",
                !f ? "NOTE-OUT-TAX" : p.raw[1].length == 0 ? "NOTE-OUT-TAX-FEE" : "NOTE-OUT-TAX-FEE2"
            )
        );
        return abi.encodeCall(
            IPqzPoolTax.mtxPoolPayWithTax,
            (p.b, p.o, proof, _signV(_ptax().poolPayWithTaxStatement(p.b, p.o), _ptax().poolTaxPsid(), proof))
        );
    }

    /// Op 22, the auditor's copy by the token's mode.
    function _cd22(bool f, uint256 seed) internal returns (bytes memory) {
        PayC memory p = _payC(f, seed);
        if (_isOpen()) p.o.sealedRef = _full(80);
        else _envsC(p, true, true);
        p.b.relayer = address(meter);
        string memory rel = !f
            ? (p.split ? "NOTE-OUT-TAX-SPLIT-AUD2" : "NOTE-OUT-TAX-AUD2")
            : p.split ? "NOTE-OUT-TAX-FEE-SPLIT-AUD2" : p.shared ? "NOTE-OUT-TAX-FEE-AUD2" : "NOTE-OUT-TAX-FEE2-AUD2";
        bytes memory proof = _full(_len("stmts-aud2.json", rel));
        bytes memory st = _taxC().poolPayWithTaxSecondAuditorStatement(p.b, p.o);
        return abi.encodeCall(
            IPqzSecondAuditorTax.mtxPoolPayWithTaxSecondAuditor,
            (p.b, p.o, proof, _signV(st, _taxC().poolTaxSecondAuditorPsid(), proof))
        );
    }

    function test_offchainRest_taxedPoolPayments() public {
        vm.etch(ML65, address(new GasBurner(151_718 - 2_900)).code);
        pStore = PqzCore.LOG;
        uint256[16] memory over = _over();
        for (uint256 i; i < 4; ++i) {
            (bool s, bool a) = (i & 2 != 0, i & 1 != 0);
            aMode = a ? 1 : 0;
            _useOff(s, bytes32("rest-pool") | bytes32(i));
            // a hidden fee leg and a public `feeB` exclude each other
            _stepA(1, FEEB);
            _stepA(2, 0);
            _stepAC(3, FEEB, PAY_ID);
            _stepAC(4, 0, PAY_ID);
            bytes32[] memory who = new bytes32[](7);
            (who[0], who[1], who[2], who[3]) = (alice, vA, bob, carol);
            (who[4], who[5], who[6]) = (feeUA, feeTo, cAud);
            _regulateAll(address(tok), creg, cadmin, who, 2);
            for (uint256 f; f < 2; ++f) {
                uint256 free; // the forms' memory given back at their end
                assembly { free := mload(0x40) }
                _form(over[i * 4 + f], address(tok), _cd17(s, f == 1, a, 1 + f), _name("op 17", s, f == 1, a));
                _form(over[i * 4 + 2 + f], address(tok), _cd22(f == 1, 3 + f), _name("op 22", s, f == 1, a));
                assembly { mstore(0x40, free) }
            }
        }
        _saw(IPqzPoolTax.mtxPoolPayWithTax.selector);
        _saw(IPqzSecondAuditorTax.mtxPoolPayWithTaxSecondAuditor.selector);
        _sawAll(BY_TAXED_POOL);
        _held("taxed_pool");
    }

    /// The obligation of a step A with C on the opening token under an `mldsa65` verifier leaves through the untaxed step B with C at
    /// every set, at `n2560-kmax16384` too, where the taxed one with that verdict is over 2^24: a recorded step A is not stuck.
    function test_offchainRest_stepBWithC_mldsa65Verdict() public {
        _leaves(0);
    }

    function test_offchainRest_stepBWithC_mldsa65Verdict_both() public {
        _leaves(1);
    }

    function _leaves(uint256 a) internal {
        vA = _mldsaUA(211);
        aMode = uint8(a);
        _useOff(true, "rest-mldsa65");
        // the two obligations land under any verdict; then no mock is left and the signature is checked
        vm.mockCall(address(reg), abi.encodeWithSelector(IUARegistry.requireAuthorized.selector), "");
        _stepAC(1, FEEB, PAY_ID);
        _stepAC(2, FEEB, PAY_ID);
        vm.clearMockedCalls();
        vm.etch(ML65, address(new GasBurner(151_718 - 2_900)).code);
        mldsa65 = true;
        bytes memory cd = _cdB(1);
        (, uint256 floor) = _terms(meter, address(tok), cd, "step B with C, untaxed, an mldsa65 verdict");
        uint256 taxed = 15_000 + 64 * _cd22(false, 2).length;
        console2.log("  auditor's copy, the taxed step B with C and that verdict, its floor", a, taxed);
        assertLe(floor, 1 << 24, "the obligation can leave");
        bool wide = keccak256(bytes(PqzSet.NAME)) == keccak256("n2560-kmax16384");
        assertEq(taxed > 1 << 24, wide, "the taxed one: over 2^24 at n2560-kmax16384 alone");
        if (!wide) return;
        assertEq(floor, a == 0 ? 16_417_688 : 16_530_328, "untaxed");
        assertEq(taxed, a == 0 ? 16_802_712 : 16_923_544, "taxed");
    }

    /// Op 20 over the obligation `seed`.
    function _cdB(uint256 seed) internal view returns (bytes memory) {
        StepB memory s = _stepBC(seed);
        s.b.relayer = address(meter);
        bytes memory proof = _full(_len("stmts-aud2.json", "NOTE-OUT-AUD2"));
        bytes memory st = _second().poolStepBSecondAuditorStatement(s.b, s.x.o, s.a);
        return abi.encodeCall(
            IPqzSecondAuditor.mtxPoolWithdrawStepBSecondAuditor,
            (s.b, s.x.o, s.a, proof, _signV(st, _second().poolSecondAuditorPsid(), proof))
        );
    }

    /// The forms above the set's `REST_FLOOR`, each with its floor, 0 for one the figures hold, at `8 S + 4 A + 2 C + F`: ops 17
    /// and 22; no form of ops 16 and 19 is above it at any set. Over 2^24 by their own bytes, with any verdict: every form of two
    /// proof groups (the opening token's hidden fee leg; without the opening, C beside the auditor's copy and a fee leg, and at
    /// `n2048-kmax1024` the two with either). The others, at `n2560-kmax16384` alone, land with an EOA's verdict, and with one whose
    /// signature adds at most (2^24 − floor) / 64 bytes of calldata: an `mldsa65` one's 3,232 more put the opening token's payment
    /// with C alone over by 25,496. Held in `REST_FLOOR` they would turn `mldsa65` and `mldsa87` verifiers away at that set for every
    /// entry (ARCH-POS-0018: a kind is turned off by the owner's word alone); a payment that does not fit is refused by name before it
    /// is sent (SAU-0061), and its obligation leaves untaxed (`test_offchainRest_stepBWithC_mldsa65Verdict`).
    function _over() internal pure returns (uint256[16] memory o) {
        bytes32 set = keccak256(bytes(PqzSet.NAME));
        if (set == keccak256("n2048-kmax1024")) {
            (o[5], o[6], o[7]) = (17_009_560, 16_978_840, 17_036_184);
            (o[9], o[11], o[13], o[15]) = (17_093_528, 17_224_600, 17_320_856, 17_451_928);
        } else if (set == keccak256("n2304-kmax4096")) {
            o[7] = 18_158_488;
            (o[9], o[11], o[13], o[15]) = (18_215_832, 18_346_904, 18_443_160, 18_574_232);
        } else {
            (o[0], o[1], o[2], o[3]) = (16_411_544, 16_528_280, 16_493_464, 16_556_952);
            (o[4], o[5], o[6], o[7]) = (16_427_928, 16_552_856, 16_509_848, 16_581_528);
            (o[8], o[10], o[12], o[14]) = (16_409_496, 16_595_864, 16_530_328, 16_716_696);
            (o[9], o[11], o[13], o[15]) = (21_644_184, 21_777_304, 21_877_656, 22_010_776);
        }
    }
}

// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {PqzTaxFixture} from "./PqzTaxFixture.sol";
import {IPqzTaxedPayment} from "../../../src/pqz/IPqzTaxedPayment.sol";
import {ZetherTaxFixture} from "../../zether/helpers/ZetherTaxFixture.sol";
import {PoolTaxEntryBase} from "../../zether/pool/harness/PoolTaxEntryFixture.t.sol";

/// PFS-0011, PFS-0017 (spec 2026-12-27-payment-from-state.md): a taxed payment records its versions and its fee in words it wrote
/// before. The set of words each form writes is the one read on the commit before that change, each word named by its place,
/// and on the PQZ kinds one more since, the proof's hash in the debit's record (CTR-PQZ-0083, `0xda865ec1+19[]+0[]+2`):
/// `<root>+<field>`, a mapping's key as `[]`, a word of a `bytes` value as `.data`; `(<n>)` after n words of one name. UNAUDITED.
abstract contract SlotsWritten is Test {
    function _start() internal {
        vm.record();
        vm.startMappingRecording();
    }

    function _check(address t, uint256 slots, string memory words) internal {
        (uint256 n, string memory out) = _written(t);
        assertEq(out, words, "another word");
        assertEq(n, slots, "no new slot");
    }

    /// The words of `t` written since `_start()`: sorted, a space between.
    function _written(address t) internal returns (uint256 n, string memory out) {
        (, bytes32[] memory w) = vm.accesses(t);
        string[] memory names = new string[](w.length);
        for (uint256 i; i < w.length; ++i) {
            uint256 j;
            while (w[j] != w[i]) ++j;
            if (j != i) continue;
            string memory name = _name(t, w[i], w, 0);
            for (j = n++; j != 0 && _less(name, names[j - 1]); --j) {
                names[j] = names[j - 1];
            }
            names[j] = name;
        }
        for (uint256 i; i < n;) {
            uint256 j = i;
            while (j < n && keccak256(bytes(names[j])) == keccak256(bytes(names[i]))) ++j;
            out = string.concat(
                out, i == 0 ? "" : " ", names[i], j - i == 1 ? "" : string.concat("(", vm.toString(j - i), ")")
            );
            i = j;
        }
    }

    /// @dev A struct's words are looked for up to 64 above a mapping's value, a `bytes` value's data up to 256 above its hash.
    function _name(address t, bytes32 slot, bytes32[] memory w, uint256 depth) private returns (string memory) {
        require(depth < 6, "nesting");
        for (uint256 d; d < 64; ++d) {
            (bool found,, bytes32 parent) = vm.getMappingKeyAndParentOf(t, bytes32(_below(slot, d)));
            if (found) return string.concat(_name(t, parent, w, depth + 1), "[]+", vm.toString(d));
        }
        for (uint256 i; i < w.length; ++i) {
            uint256 data = uint256(keccak256(abi.encode(w[i])));
            if (uint256(slot) >= data && uint256(slot) - data < 256) {
                return string.concat(_name(t, w[i], w, depth + 1), ".data");
            }
        }
        bytes memory root = bytes(vm.toString(slot));
        bytes memory head = new bytes(10);
        for (uint256 i; i < 10; ++i) {
            head[i] = root[i];
        }
        return string.concat(string(head), "+", vm.toString(uint256(slot) & 0xff));
    }

    /// @dev Wraps under slot 0: no mapping's value is there.
    function _below(bytes32 slot, uint256 d) private pure returns (uint256) {
        unchecked {
            return uint256(slot) - d;
        }
    }

    function _less(string memory a, string memory b) private pure returns (bool) {
        (bytes memory x, bytes memory y) = (bytes(a), bytes(b));
        for (uint256 i; i < x.length && i < y.length; ++i) {
            if (x[i] != y[i]) return x[i] < y[i];
        }
        return x.length < y.length;
    }
}

contract ZetherTaxSlotsTest is ZetherTaxFixture, SlotsWritten {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    function test_slotsWritten() public {
        _floors(0, 5);
        Pay memory p = _payFee(100, 10, 5);
        p.ben = cId;
        _start();
        _land(p, BAL);
        _check(
            address(tok),
            61,
            "0x00000000+0[]+0(2) 0x9e2def94+0[]+0 0xd1eef6cb+10[]+0 0xd1eef6cb+11[]+0 "
            "0xd1eef6cb+11[]+0.data(5) 0xd1eef6cb+17[]+0 0xd1eef6cb+18[]+0 0xd1eef6cb+18[]+1 "
            "0xd1eef6cb+19[]+0[]+0(3) 0xd1eef6cb+4 0xd1eef6cb+8[]+0 0xd1eef6cb+8[]+0.data(4) "
            "0xd1eef6cb+8[]+1 0xd1eef6cb+8[]+1.data(4) 0xd1eef6cb+8[]+2(3) 0xd1eef6cb+8[]+2.data(12) "
            "0xd1eef6cb+8[]+3(3) 0xd1eef6cb+8[]+3.data(12) 0xd1eef6cb+8[]+4(4)"
        );
    }
}

contract PqzTaxSlotsTest is PqzTaxFixture, SlotsWritten {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    function test_slotsWritten() public {
        _one(
            19,
            "0x00000000+0[]+0(2) 0x9e2def94+0[]+0 0xda865ec1+12[]+0 0xda865ec1+19[]+0[]+0 "
            "0xda865ec1+19[]+0[]+2 0xda865ec1+27[]+0(2) 0xda865ec1+6 0xda865ec1+8[]+0[]+0(4) 0xda865ec1+8[]+0[]+1 "
            "0xda865ec1+8[]+0[]+2 0xda865ec1+8[]+0[]+4[]+0(3) 0xda865ec1+9[]+0"
        );
    }

    /// With a verifier fee (PFS-0015), `proofStore` 0.
    function test_slotsWritten_verifierFee() public {
        (vFee, vFeeMax) = (2, 10);
        _useOffchain(false, "slots");
        _one(
            20,
            "0x00000000+0[]+0(3) 0x9e2def94+0[]+0 0xda865ec1+12[]+0 0xda865ec1+19[]+0[]+0 "
            "0xda865ec1+19[]+0[]+2 0xda865ec1+27[]+0(2) 0xda865ec1+6 0xda865ec1+8[]+0[]+0(4) 0xda865ec1+8[]+0[]+1 "
            "0xda865ec1+8[]+0[]+2 0xda865ec1+8[]+0[]+4[]+0(3) 0xda865ec1+9[]+0"
        );
    }

    function _one(uint256 slots, string memory words) private {
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, true, true, 1);
        t.beneficiaryUA = more[6];
        _start();
        _land(t);
        _check(address(tok), slots, words);
    }
}

contract ZetherPoolTaxSlotsTest is PoolTaxEntryBase, SlotsWritten {
    function test_slotsWritten() public {
        _taxScenario();
        _kemRecords();
        TCall memory c = _ready("t1_c_both");
        _start();
        _pay(c);
        _check(
            c.t,
            80,
            "0x2359bea7+10 0x2359bea7+11 0x2359bea7+12 0x2359bea7+13 0x2359bea7+14 0x2359bea7+15 "
            "0x2359bea7+16 0x2359bea7+17 0x2359bea7+171[]+0 0x2359bea7+172[]+0 0x2359bea7+172[]+1 "
            "0x2359bea7+172[]+2 0x2359bea7+172[]+3 0x2359bea7+172[]+4 0x2359bea7+172[]+5 0x2359bea7+18 "
            "0x2359bea7+19 0x2359bea7+20 0x2359bea7+21 0x2359bea7+22 0x2359bea7+23 0x2359bea7+24 "
            "0x2359bea7+25 0x2359bea7+26 0x2359bea7+27 0x2359bea7+28 0x2359bea7+29 0x2359bea7+30 "
            "0x2359bea7+31 0x2359bea7+32 0x2359bea7+33 0x2359bea7+34 0x2359bea7+35 0x2359bea7+36 "
            "0x2359bea7+37 0x2359bea7+48 0x2359bea7+5 0x2359bea7+68[]+0 0x2359bea7+69[]+0 0x2359bea7+7 "
            "0x2359bea7+70[]+0 0x2359bea7+71[]+0 0x2359bea7+8 0xd1eef6cb+19[]+0[]+0(3) 0xd1eef6cb+4 "
            "0xd1eef6cb+8[]+2(3) 0xd1eef6cb+8[]+2.data(12) 0xd1eef6cb+8[]+3(3) 0xd1eef6cb+8[]+3.data(12) "
            "0xd1eef6cb+8[]+4(3)"
        );
    }
}

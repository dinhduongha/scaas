// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test, Vm} from "forge-std/Test.sol";
import {IPqzToken} from "../../src/pqz/IPqzToken.sol";
import {PqzCore} from "../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../src/pqz/PqzSet.sol";
import {PqzTaxLib} from "../../src/pqz/PqzTaxLib.sol";

/// @dev The transfers' own blob writers.
contract BlobWriters {
    function multi(uint256 a, IPqzToken.PqzMultiArgs calldata t) external pure returns (uint256 groups, uint256 len) {
        PqzCore.Op memory o;
        (o.legs, o.auditorOn, o.vers) = (t.legs.length, a, new uint64[](t.legs.length));
        o.groups = PqzCore._groups(o.legs, a);
        return (o.groups, PqzCore._bundleMulti(o, t).length);
    }

    function single(bool open, uint256 a, IPqzToken.PqzTransferArgs calldata t)
        external
        returns (uint256 len, uint256 vf)
    {
        PqzCore.$().pqzOpening = open;
        PqzCore.Op memory o;
        o.auditorOn = a;
        bytes memory b;
        (b,, vf) = PqzCore._transferBlob(o, t);
        len = b.length;
    }
}

/// @title The blobs of the built forms against the 16 bits a pending slot and an account's reference keep an offset in
/// @notice **UNAUDITED.** Set-sensitive. `PqzCore._credit` and `_debit` do not check an offset, so no built form may have one past
///         65,535. Held on the whole blob, at most the 65,534 B `SSTORE2.write` stores (SAU-0078), which bounds every offset in
///         it. The sizes come from the set's constants: a set that grows past the bound turns this red, and so does a new call of
///         either function, by the last test.
contract PqzBlobBoundsTest is Test {
    uint256 private constant BOUND = 65_534;
    uint256 private constant U = PqzCt.PKP;
    uint256 private constant V = PqzCt.VP;
    /// @dev Both envelopes of a taxed payment, each with its version; it is longer than the sealed reference of an opening token.
    uint256 private constant REFS = 2 * (PqzTaxLib.ENVELOPE_BYTES + 8);
    uint256 private constant POOL_ORIGIN = 65;

    BlobWriters private w = new BlobWriters();

    /// op 7: `16 + G·P(u) + M·((1 + a)·P(v) + 32) + P(v_f) + tail`, equal to what the writer writes.
    function test_transferToSeveral() public view {
        uint256 most;
        for (uint256 m = 1; m <= 8; m *= 2) {
            for (uint256 a; a < 2; ++a) {
                IPqzToken.PqzMultiArgs memory t;
                (t.u, t.legs) = (new bytes[](PqzCore._groups(m, a)), new IPqzToken.PqzLeg[](m));
                for (uint256 g; g < t.u.length; ++g) {
                    t.u[g] = new bytes(PqzCt.PK);
                }
                for (uint256 j; j < m; ++j) {
                    (t.legs[j].v, t.legs[j].vAuditor) = (new bytes(PqzCt.V), new bytes(a * PqzCt.V));
                }
                t.vFrom = new bytes(PqzCt.V);
                (uint256 g_, uint256 len) = w.multi(a, t);
                assertEq(len, _several(m, 1 + a, g_, m + a), "the writer's length");
                if (len > most) most = len;
            }
        }
        assertLe(most, BOUND, "op 7");
    }

    /// op 1, the opening token's form the longest: `R ‖ P(u_f) ‖ P(v_f) ‖ openings ‖ tail`.
    function test_transferToOne() public {
        for (uint256 i; i < 4; ++i) {
            (uint256 a, bool open) = (i & 1, i > 1);
            IPqzToken.PqzTransferArgs memory t;
            (t.u, t.vTo, t.vFrom) = (new bytes(PqzCt.PK), new bytes(PqzCt.V), new bytes(PqzCt.V));
            t.vAuditor = new bytes(a * PqzCt.V);
            if (open) {
                (t.uFrom, t.openingTo) = (new bytes(PqzCt.PK), _open());
                if (a == 1) t.openingAuditor = _open();
            }
            (uint256 len, uint256 vf) = w.single(open, a, t);
            uint256 s = open ? 1 : 0;
            assertEq(vf, 48 + U + (1 + a) * V + s * U, "v_f");
            assertEq(len, vf + V + s * PqzCore.OPEN * (1 + a) + PqzCore._tailLen(1 + a), "the writer's length");
            assertLe(len, BOUND, "op 1");
        }
    }

    /// The burn, the two taxed payments and the pool's payouts at their longest: the auditor's copies, every envelope and every
    /// opening counted together, which no one form has. The writers are private; the lengths are PTX-0034's, PPX-0043's
    /// and PQP-0035's.
    function test_burnTaxedAndPool() public pure {
        assertLe(U + V + PqzCore._tailLen(0), BOUND, "a burn");
        assertLe(112 + U + 4 * V + REFS + U + V + 3 * PqzCore.OPEN + PqzCore._tailLen(3), BOUND, "taxed, main");
        assertLe(U + 2 * V + 32 + 2 * PqzCore.OPEN + PqzCore._tailLen(2), BOUND, "taxed, the fee blob");
        uint256 pool = 32 + POOL_ORIGIN + 1;
        assertLe(48 + U + 2 * V + U + V + 2 * PqzCore.OPEN + pool + 16, BOUND, "a pool payout");
        assertLe(188 + U + 6 * V + 64 + REFS + 4 * PqzCore.OPEN + pool + 32, BOUND, "taxed pool payout, main");
        assertLe(U + 2 * V + 32 + 2 * PqzCore.OPEN + pool + 16, BOUND, "taxed pool payout, the fee blob");
    }

    /// The control: the same sum with C's copy passes the bound for eight payees and both auditors at three sets of four, so the
    /// bound can be missed.
    function test_theBoundCanBeMissed() public pure {
        uint256 len = _several(8, 3, (7 + PqzSet.S_AUD2) / PqzSet.S_AUD2, 10);
        assertEq(len <= BOUND, keccak256(bytes(PqzSet.NAME)) == keccak256("n2304-kmax4096"), "eight with both");
    }

    /// Every call of the two unchecked writes, by file, their definitions counted: a new one is a new form, which gets its line
    /// above.
    function test_everyWriterIsCounted() public view {
        assertEq(_calls("PqzCore.sol"), 7);
        assertEq(_calls("PqzTaxLib.sol"), 4);
        assertEq(_calls("pool/PqzPoolDepositLib.sol"), 1);
        assertEq(_calls("pool/PqzPoolWithdrawLib.sol"), 1);
        assertEq(_calls("pool/PqzPoolTaxLib.sol"), 4);
        uint256 all;
        Vm.DirEntry[] memory d = vm.readDir("src/pqz", 2);
        for (uint256 i; i < d.length; ++i) {
            if (!d[i].isDir) all += _count(vm.readFile(d[i].path));
        }
        assertEq(all, 17, "a call in another file");
    }

    function _several(uint256 m, uint256 copies, uint256 groups, uint256 versions) private pure returns (uint256) {
        return 16 + groups * U + m * (copies * V + 32) + V + PqzCore._tailLen(versions);
    }

    function _open() private pure returns (IPqzToken.PqzOpening memory) {
        return IPqzToken.PqzOpening(new bytes(PqzCore.MLKEM_CT), 0, new bytes(PqzCore.SEALED_SEED));
    }

    function _calls(string memory f) private view returns (uint256) {
        return _count(vm.readFile(string.concat("src/pqz/", f)));
    }

    function _count(string memory src) private pure returns (uint256) {
        return vm.split(src, "_credit(").length + vm.split(src, "_debit(").length - 2;
    }
}

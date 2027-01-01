// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {EnvKit} from "../helpers/EnvKit.sol";
import {PqzSecondAuditorStateKit, PqzSecondAuditorToken} from "./PqzSecondAuditorState.t.sol";
import {SSTORE2} from "../../src/common/SSTORE2.sol";
import {IPqzSecondAuditor} from "../../src/pqz/IPqzSecondAuditor.sol";
import {IPqzToken} from "../../src/pqz/IPqzToken.sol";
import {PqzCore} from "../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../src/pqz/PqzCt.sol";
import {PqzSecondAuditorViewLib} from "../../src/pqz/PqzSecondAuditorViewLib.sol";
import {PqzSet} from "../../src/pqz/PqzSet.sol";

/// The state kit's token with the disclosure entries of a face.
contract DisclosingToken is PqzSecondAuditorToken {
    function precompile(address p) external {
        PqzCore.$().pqz = p;
    }

    function verifyMode(uint8 m) external {
        PqzCore.$().pqzVerifyMode = m;
    }

    function disclosureSecondAuditorStatement(bytes32 ref, uint256 j, uint256 amount, uint8 kind, uint64 v)
        external
        view
        returns (bytes memory)
    {
        return PqzSecondAuditorViewLib.disclosureSecondAuditorStatement(ref, j, amount, kind, v);
    }

    function verifyTransferAmountSecondAuditor(
        bytes32 ref,
        uint256 j,
        uint256 amount,
        uint8 kind,
        uint64 v,
        bytes calldata proof
    ) external view returns (bool) {
        return PqzSecondAuditorViewLib.verifyTransferAmountSecondAuditor(ref, j, amount, kind, v, proof);
    }
}

/// The registry's key records, each version its own bytes.
contract KeyRecords {
    mapping(bytes32 => mapping(uint64 => address)) internal at;

    function put(bytes32 ua, uint64 v, bytes calldata key) external {
        at[ua][v] = SSTORE2.write(key);
    }

    function pqzKeyAt(bytes32 ua, uint64 v) external view returns (address p, bytes32, bool proven) {
        p = at[ua][v];
        return (p, 0, p != address(0));
    }

    function pqzScopedKeyAt(bytes32 ua, address, uint64 v) external view returns (address p, bytes32, bool proven) {
        p = at[ua][v];
        return (p, 0, p != address(0));
    }
}

/// @notice SAU-0050 on PQZ, rows 11 and 29: the statement of every kind for every leg of every stored form with C, built here from
///         the objects the kit stored, by a naive reading of the spec: the group and the window by the leg's place, never from a
///         stored length. The verdicts are the mocked precompile's, exact to the input. UNAUDITED.
contract PqzSecondAuditorDisclosureTest is PqzSecondAuditorStateKit {
    KeyRecords internal keys;
    address internal constant PQZ = address(0x5051);
    uint256 internal constant AMOUNT = 123_456;
    bytes internal constant PROOF = hex"d15c0032";
    bytes4 internal constant BAD = IPqzToken.BadPayload.selector;

    function setUp() public override {
        keys = new KeyRecords();
        t = PqzSecondAuditorToken(
            EnvKit.clone(address(new DisclosingToken()), EnvKit.env(UID, address(keys), address(0), false))
        );
        _d().precompile(PQZ);
        for (uint64 j; j < 8; ++j) {
            _put(_ua(j), 0x1000 + j);
        }
        _put(_ua(0), 7);
        _put(AUD, 0x1000 + 50);
        _put(C, 0x1000 + 99);
        _put(C, 0x1000 + 100); // C's key of today, after the payment
    }

    function _d() internal view returns (DisclosingToken) {
        return DisclosingToken(address(t));
    }

    function _put(bytes32 ua, uint64 v) internal {
        keys.put(ua, v, _keyBytes(ua, v));
    }

    function _keyBytes(bytes32 ua, uint64 v) internal pure returns (bytes memory b) {
        b = new bytes(PqzCt.PK);
        bytes32 w = keccak256(abi.encode("key", ua, v));
        assembly ("memory-safe") {
            for { let i := 32 } iszero(gt(i, mload(b))) { i := add(i, 32) } { mstore(add(b, i), add(w, i)) }
        }
    }

    function _part(bytes memory b, uint256 at, uint256 len) internal pure returns (bytes memory r) {
        r = new bytes(len);
        assembly ("memory-safe") { mcopy(add(r, 32), add(add(b, 32), at), len) }
    }

    // ------------------------------------------------------------------ what the spec says of a leg

    /// The group of leg `j` and its place there.
    function _place(Case memory c, uint256 j) internal pure returns (uint256 g, uint256 w) {
        if (!_taxed(c)) {
            uint256 s = c.a ? PqzSet.S_AUD2 : PqzSet.S_AUD;
            return (j / s, j % s);
        }
        if (c.split) return j == 0 ? (0, 0) : (1, j - 1);
        return j == 2 && !c.shared ? (1, 0) : (0, j);
    }

    function _head(bytes32 ref, uint8 kind, uint256 w) internal view returns (bytes memory) {
        bytes32 tag =
            [PqzCore.OP_DS, PqzCore.OP_DR, PqzCore.OP_DA, keccak256("SCAAS-PQZ-OP-DISCLOSE-AUDITOR2-V1")][kind];
        return abi.encode(
            tag,
            kind == 3 ? PqzSet.PQZL_AUD2_ID : PqzSet.PQZL_ID,
            block.chainid,
            UID,
            address(t),
            address(keys),
            ref,
            AMOUNT,
            kind < 2 ? kind : kind + 256 * w
        );
    }

    function _owner(uint256 j, uint8 kind) internal pure returns (bytes32, uint64) {
        if (kind == 2) return (AUD, 0x1000 + 50);
        if (kind == 3) return (C, 0x1000 + 99);
        return (_ua(j), uint64(0x1000 + j));
    }

    function _statement(bytes32 ref, uint256 j, uint8 kind) internal view returns (bytes memory) {
        (, uint64 v) = _owner(j, kind);
        return _d().disclosureSecondAuditorStatement(ref, j, AMOUNT, kind, v);
    }

    function _refused(bytes32 ref, uint256 j, uint8 kind, bytes memory err) internal {
        (, uint64 v) = _owner(j, kind);
        vm.expectRevert(err);
        _d().disclosureSecondAuditorStatement(ref, j, AMOUNT, kind, v);
    }

    /// Every kind for every leg of `c`.
    function _disclose(Case memory c) internal returns (bytes32 ref) {
        (ref,,,) = _store(c);
        uint256 legs = _taxed(c) ? (c.fee ? 3 : 2) : c.m;
        for (uint256 j; j < legs; ++j) {
            for (uint8 k; k < 4; ++k) {
                if (k != 0 && c.s) _refused(ref, j, k, abi.encodePacked(IPqzToken.OpUnsupported.selector));
                else if (k == 2 && !c.a) _refused(ref, j, k, abi.encodeWithSelector(BAD, j));
                else if (k == 3 && _taxed(c) && j != 0) _refused(ref, j, k, _noCopy(j));
                else _holds(c, ref, j, k);
            }
        }
        _refused(ref, legs, 0, abi.encodeWithSelector(BAD, legs));
    }

    function _noCopy(uint256 j) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IPqzSecondAuditor.NoSecondAuditorCopy.selector, j);
    }

    function _holds(Case memory c, bytes32 ref, uint256 j, uint8 kind) internal view {
        string memory what = string.concat("form ", vm.toString(c.form), " leg ", vm.toString(j), " kind ");
        what = string.concat(what, vm.toString(kind));
        (uint256 g, uint256 w) = _place(c, j);
        bytes memory st = _statement(ref, j, kind);
        (bytes32 owner, uint64 v) = _owner(j, kind);
        assertEq(st.length, PqzSet.STMT_DISCLOSE, what);
        // an opening token's own id is another one; the kit's token keeps `PQZL_ID` with the flag alone
        assertEq(_part(st, 0, 288), _head(ref, kind, w), string.concat(what, ": the words"));
        assertEq(keccak256(_part(st, 288, PqzCt.PK)), keccak256(_keyBytes(owner, v)), string.concat(what, ": the key"));
        assertEq(PqzCt.packMem(_part(st, 288 + PqzCt.PK, PqzCt.PK)), _x("u", g, U), string.concat(what, ": u"));
        string memory name = kind < 2 ? "v" : kind == 2 ? "va" : "vc";
        assertEq(
            PqzCt.packMem(_part(st, 288 + 2 * PqzCt.PK, PqzCt.V)), _x(name, j, V), string.concat(what, ": the copy")
        );
    }

    // ------------------------------------------------------------------ every form

    /// One, two, four and eight payees, with both auditors and with C alone, in one blob where the form fits one, and in two.
    function test_transfer() public {
        for (uint256 m = 1; m <= 8; m *= 2) {
            for (uint256 a; a < 4; ++a) {
                Case memory c;
                (c.form, c.m, c.a, c.split) = (1, m, a & 1 != 0, a & 2 != 0);
                if (c.split ? _groupOf(c, m - 1) == 0 : _twoBlobs(c)) continue;
                _disclose(c);
            }
        }
        assertGe(n, 8, "the cases ran");
    }

    /// The window where the built rule gives another: both auditors, four payees, the first leg the two rules place apart.
    function test_theWindowIsOfTheFormsOwnGroup() public {
        Case memory c;
        (c.form, c.m, c.a) = (1, 4, true);
        uint256 j;
        while (j < c.m && j % PqzSet.S_AUD == j % PqzSet.S_AUD2) ++j;
        vm.skip(j == c.m, "the set's two windows are equal on every leg of the form");
        (bytes32 ref,,,) = _store(c);
        uint256 word = uint256(bytes32(_part(_statement(ref, j, 3), 256, 32)));
        assertEq(word, 3 + 256 * (j % PqzSet.S_AUD2));
        assertEq(uint256(bytes32(_part(_statement(ref, j, 2), 256, 32))), 2 + 256 * (j % PqzSet.S_AUD2));
        assertTrue(word != 3 + 256 * (j % PqzSet.S_AUD), "the built window");
    }

    function test_openingTokenAndPoolPayout() public {
        for (uint256 i; i < 6; ++i) {
            Case memory c;
            (c.form, c.m, c.a, c.s) = (i < 2 ? 2 : 4, 1, i % 2 == 1, i < 2 || i > 3);
            _disclose(c);
        }
    }

    function test_taxed() public {
        for (uint256 i; i < 32; ++i) {
            Case memory c;
            (c.form, c.a, c.s, c.fee, c.shared) = (3, i & 1 != 0, i & 2 != 0, i & 4 != 0, i & 8 != 0);
            if (i & 16 != 0) c.form = 5;
            if (c.shared && (c.form == 3 || c.s || !c.fee)) continue; // no such shape (PPX-0043)
            _disclose(c);
        }
    }

    function test_taxedInTwoGroups() public {
        for (uint256 i; i < 4; ++i) {
            Case memory c;
            (c.form, c.a, c.split, c.fee) = (i < 2 ? 3 : 5, true, true, i % 2 == 1);
            _disclose(c);
        }
    }

    // ------------------------------------------------------------------ the refusals and the verdict

    function _one(bool a) internal returns (bytes32 ref) {
        Case memory c;
        (c.form, c.m, c.a) = (1, 2, a);
        (ref,,,) = _store(c);
    }

    /// C's key at the recorded version alone, whatever C registered since; another reader's key at any stored version, as built.
    function test_keyVersions() public {
        bytes32 ref = _one(true);
        _statement(ref, 0, 3); // the control
        for (uint64 v = 0x1000 + 98; v < 0x1000 + 102; ++v) {
            if (v == 0x1000 + 99) continue;
            vm.expectRevert(abi.encodeWithSelector(IPqzToken.KeyVersionUnknown.selector, C, v));
            _d().disclosureSecondAuditorStatement(ref, 0, AMOUNT, 3, v);
            vm.expectRevert(abi.encodeWithSelector(IPqzToken.KeyVersionUnknown.selector, C, v));
            _d().verifyTransferAmountSecondAuditor(ref, 0, AMOUNT, 3, v, PROOF);
        }
        bytes memory st = _d().disclosureSecondAuditorStatement(ref, 0, AMOUNT, 1, 7);
        assertEq(keccak256(_part(st, 288, PqzCt.PK)), keccak256(_keyBytes(_ua(0), 7)), "the version asked for");
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.KeyVersionUnknown.selector, _ua(0), uint64(8)));
        _d().disclosureSecondAuditorStatement(ref, 0, AMOUNT, 1, 8);
    }

    function test_fieldsRefused() public {
        bytes32 ref = _one(true);
        vm.expectRevert(abi.encodeWithSelector(BAD, uint256(4)));
        _d().disclosureSecondAuditorStatement(ref, 0, AMOUNT, 4, 0x1000);
        vm.expectRevert(abi.encodeWithSelector(BAD, uint256(1)));
        _d().disclosureSecondAuditorStatement(ref, 0, uint256(1) << 64, 1, 0x1000);
        bytes32 none = keccak256("no entry");
        for (uint8 k; k < 4; ++k) {
            _refused(none, 0, k, abi.encodeWithSelector(IPqzToken.UnknownEntry.selector, none));
        }
    }

    function _verifies(bytes32 ref, uint256 j, uint256 amount, uint8 kind, bytes memory proof)
        internal
        view
        returns (bool)
    {
        (, uint64 v) = _owner(j, kind);
        return _d().verifyTransferAmountSecondAuditor(ref, j, amount, kind, v, proof);
    }

    /// A proof opens its entry, its leg, its amount, under its kind and no other.
    function test_thePrecompilesAnswer() public {
        (bytes32 other, bytes32 ref) = (_one(true), _one(true));
        for (uint8 k; k < 4; ++k) {
            vm.clearMockedCalls();
            vm.mockCall(PQZ, bytes(""), abi.encode(uint256(0)));
            bytes memory st = _statement(ref, 1, k);
            bytes memory input = abi.encodePacked(uint8(k == 0 ? 4 : 5), uint32(st.length), st, PROOF);
            vm.mockCall(PQZ, input, abi.encode(uint256(1)));
            assertTrue(_verifies(ref, 1, AMOUNT, k, PROOF), "its own");
            assertFalse(_verifies(ref, 1, AMOUNT + 1, k, PROOF), "another amount");
            assertFalse(_verifies(ref, 0, AMOUNT, k, PROOF), "another leg");
            assertFalse(_verifies(other, 1, AMOUNT, k, PROOF), "another entry");
            for (uint8 x; x < 4; ++x) {
                if (x != k) assertFalse(_verifies(ref, 1, AMOUNT, x, PROOF), "another kind");
            }
            assertFalse(_verifies(ref, 1, AMOUNT, k, hex"d15c0033"), "another proof");
        }
    }

    /// False for a malformed question, reverting for what the token cannot answer; a precompile that fails is no answer (C2-6).
    function test_falseAndReverts() public {
        vm.mockCall(PQZ, bytes(""), abi.encode(uint256(1)));
        bytes32 ref = _one(false);
        assertTrue(_verifies(ref, 1, AMOUNT, 3, PROOF), "the control");
        assertFalse(_verifies(ref, 1, AMOUNT, 3, ""), "no proof");
        assertFalse(_verifies(ref, 2, AMOUNT, 3, PROOF), "no such leg");
        assertFalse(_verifies(ref, 1, uint256(1) << 64, 3, PROOF), "the amount");
        assertFalse(_verifies(ref, 1, AMOUNT, 2, PROOF), "no copy of the token's auditor");
        assertFalse(_verifies(ref, 1, AMOUNT, 4, PROOF), "no such kind");
        assertFalse(_verifies(keccak256("no entry"), 0, AMOUNT, 3, PROOF), "no entry");
        _d().verifyMode(PqzCore.OFFCHAIN);
        vm.expectRevert(IPqzToken.PqzVerdictRequired.selector);
        _verifies(ref, 1, AMOUNT, 3, PROOF);
        _d().verifyMode(PqzCore.PRECOMPILE);
        Case memory c;
        c.form = 3;
        (ref,,,) = _store(c);
        assertTrue(_verifies(ref, 0, AMOUNT, 3, PROOF), "the payee's leg");
        vm.expectRevert(_noCopy(1));
        _verifies(ref, 1, AMOUNT, 3, PROOF);
        c.s = true;
        (ref,,,) = _store(c);
        assertTrue(_verifies(ref, 0, AMOUNT, 0, PROOF), "an opening token's one kind");
        vm.expectRevert(IPqzToken.OpUnsupported.selector);
        _verifies(ref, 0, AMOUNT, 3, PROOF);
        vm.mockCallRevert(PQZ, bytes(""), "");
        vm.expectRevert();
        _verifies(ref, 0, AMOUNT, 0, PROOF);
    }
}

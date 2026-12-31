// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzSecondAuditorStateKit, PqzSecondAuditorToken} from "./PqzSecondAuditorState.t.sol";
import {PqzCore} from "../../src/pqz/PqzCore.sol";
import {PqzSecondAuditorStore} from "../../src/pqz/PqzSecondAuditorStore.sol";
import {PqzSet} from "../../src/pqz/PqzSet.sol";

/// The raw words of an entry with a second auditor and the places its layout gives, beside the readers of the harness.
contract PqzSecondAuditorVectorToken is PqzSecondAuditorToken {
    function words(bytes32 ref) external view returns (bytes32[4] memory w) {
        PqzCore.PqzStorage storage s = PqzCore.$();
        w[0] = s.entrySecondAuditor[ref];
        w[1] = bytes32(s.entrySecondAuditorMeta[ref]);
        w[2] = s.secondAuditorEntries[w[0]][uint64(uint256(w[1]))];
        w[3] = s.entrySecondAuditorPayId[ref];
    }

    function place(bytes32 ref, uint256 j)
        external
        view
        returns (PqzSecondAuditorStore.Leg memory l, PqzSecondAuditorStore.Main memory m)
    {
        return (PqzSecondAuditorStore.legOf(ref, j), PqzSecondAuditorStore.mainOf(ref));
    }
}

/// @notice The stored forms of a payment with a second auditor for the readers outside the contract (`ua-rs`, plan P13): per form its
///         raw words, its record, each blob's length with the bytes from its key versions on, and where every object of every leg stands. The
///         objects' own bytes are in no row: a reader fills them and looks for them at these places. The test holds the
///         set's file `test/vectors/pqz-second-auditor-state/<set>.json` to what is built here; `STATE_VECTORS=1` writes it. UNAUDITED.
contract PqzSecondAuditorStateVectorsTest is PqzSecondAuditorStateKit {
    string internal rows;
    uint256 internal count;

    function setUp() public override {
        t = new PqzSecondAuditorVectorToken();
        t.config(false, PqzSet.PQZL_ID, AUD, 7);
    }

    function _file() internal pure returns (string memory) {
        return string.concat("test/vectors/pqz-second-auditor-state/", PqzSet.NAME, ".json");
    }

    function _n(string memory k, uint256 v) internal pure returns (string memory) {
        return string.concat("\"", k, "\": ", vm.toString(v), ", ");
    }

    function _b(string memory k, bool v) internal pure returns (string memory) {
        return string.concat("\"", k, "\": ", v ? "true" : "false", ", ");
    }

    function _h(string memory k, bytes memory v) internal pure returns (string memory) {
        return string.concat("\"", k, "\": \"", vm.toString(v), "\", ");
    }

    function _w(string memory k, bytes32 v) internal pure returns (string memory) {
        return _h(k, abi.encodePacked(v));
    }

    function _from(bytes memory b, uint256 at) internal pure returns (bytes memory r) {
        r = new bytes(b.length - at);
        for (uint256 i; i < r.length; ++i) {
            r[i] = b[at + i];
        }
    }

    function _legRow(bytes32 ref, uint256 j) internal view returns (string memory r) {
        (PqzSecondAuditorStore.Leg memory l, PqzSecondAuditorStore.Main memory m) =
            PqzSecondAuditorVectorToken(address(t)).place(ref, j);
        r = string.concat("{", _b("other", l.blob != m.blob), _n("window", l.window), _n("u", l.u), _n("v", l.v));
        r = string.concat(r, _n("vAuditor", l.vAuditor), _n("vSecondAuditor", l.vSecondAuditor), _n("ua", l.ua));
        r = string.concat(r, _n("opening", l.o), _n("openingAuditor", l.oAuditor));
        r = string.concat(r, _n("openingSecondAuditor", l.oSecondAuditor), _n("kv", l.kv));
        r = string.concat(r, _n("kvAuditor", l.kvAuditor), "\"kvSecondAuditor\": ", vm.toString(l.kvSecondAuditor), "}");
    }

    function _row(Case memory c) internal {
        (bytes32 ref,, bytes memory b, bytes memory other) = _store(c);
        bytes32[4] memory w = PqzSecondAuditorVectorToken(address(t)).words(ref);
        uint256 legs = _taxed(c) ? (c.fee ? 3 : 2) : c.m;
        (, PqzSecondAuditorStore.Main memory m) = PqzSecondAuditorVectorToken(address(t)).place(ref, 0);
        string memory r = string.concat("{", _n("form", c.form), _n("legs", legs), _b("stateCopy", c.a));
        r = string.concat(r, _b("opening", c.s), _b("split", c.split), _w("entryRef", ref));
        r = string.concat(r, _w("entrySecondAuditor", w[0]), _w("entrySecondAuditorMeta", w[1]), _w("listWord", w[2]));
        r = string.concat(r, _w("entrySecondAuditorPayId", w[3]), _w("payId", PAY), _n("payIdAt", m.payId));
        PqzCore.TaxedBlob memory x = _record(c);
        if (_taxed(c)) {
            r = string.concat(r, _b("pool", _pool(c)), _b("feeShared", c.shared), _b("feeLeg", c.fee));
            r = string.concat(r, _b("envelope0", x.envelope0), _b("envelope1", x.envelope1));
            r = string.concat(r, _b("sealedRef", x.sealedRef));
        }
        r = string.concat(r, _n("mainLen", b.length), _n("kvAt", m.kv), _h("mainEnd", _from(b, m.kv)));
        if (other.length != 0) {
            uint256 k = _taxed(c) ? legs - m.here + (c.a ? 1 : 0) : m.legs - m.here + (c.a ? 2 : 1);
            uint256 at = other.length - (_pool(c) ? 66 : 42) - 8 * k;
            r = string.concat(r, _n("otherLen", other.length), _h("otherEnd", _from(other, at)));
        }
        r = string.concat(r, "\"leg\": [");
        for (uint256 j; j < legs; ++j) {
            r = string.concat(r, j == 0 ? "" : ", ", _legRow(ref, j));
        }
        rows = string.concat(rows, count++ == 0 ? "\n    " : ",\n    ", r, "]}");
    }

    function _build() internal {
        Case memory c;
        for (uint256 i; i < 8; ++i) {
            (c.form, c.m, c.a) = (1, 1 << (i / 2), i % 2 == 1);
            uint256 g = _groupOf(c, c.m - 1) + 1;
            uint256 len = 16 + U * g + c.m * (V * (c.a ? 3 : 2) + 32) + V + 32 + 8 * (c.m + (c.a ? 2 : 1)) + 42;
            c.split = len > PqzCore.PQZ_BLOB_MAX;
            _row(c);
        }
        for (uint256 i; i < 6; ++i) {
            delete c;
            (c.form, c.m, c.a, c.s) = (i < 2 ? 2 : 4, 1, i % 2 == 1, i < 2 || i > 3);
            _row(c);
        }
        for (uint256 i; i < 24; ++i) {
            delete c;
            (c.form, c.a, c.s, c.fee) = (i < 12 ? 3 : 5, i & 1 != 0, i & 2 != 0, i % 3 != 0);
            c.shared = i >= 12 && c.fee && !c.s && i % 3 == 2;
            c.env = c.s ? (i / 4) % 2 * 3 : (i / 4) % 3;
            _row(c);
        }
        for (uint256 i; i < 6; ++i) {
            delete c;
            (c.form, c.a, c.split, c.fee, c.env) = (i < 3 ? 3 : 5, true, true, i % 2 == 1, i % 3);
            _row(c);
        }
    }

    /// The set's file is what the contracts store; with `STATE_VECTORS=1` it is written instead.
    function test_theFileIsWhatTheContractsStore() public {
        _build();
        assertEq(count, 44, "the forms");
        string memory s = string.concat(
            "{\n  \"_comment\": \"smartcontracts/evm/test/pqz/PqzSecondAuditorStateVectors.t.sol (STATE_VECTORS=1); UNAUDITED\",\n  "
        );
        s = string.concat(s, _n("n", PqzSet.N), _n("chainId", block.chainid), _w("chainUid", UID));
        s = string.concat(s, _h("token", abi.encodePacked(address(t))), "\n  \"rows\": [", rows, "\n  ]\n}\n");
        if (vm.envOr("STATE_VECTORS", false)) vm.writeFile(_file(), s);
        assertEq(keccak256(bytes(vm.readFile(_file()))), keccak256(bytes(s)), "run it with STATE_VECTORS=1");
    }
}

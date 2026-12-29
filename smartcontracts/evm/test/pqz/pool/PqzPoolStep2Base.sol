// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {PqzPoolDigest, PqzPoolDelivery, PqzPoolNoteIn} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {PqzPoolPrecompile} from "./PqzPoolPrecompile.sol";
import {PqzPoolStep1Base} from "./PqzPoolStep1Base.sol";

/// @notice pqz-pool L2 Task 11's step-2 helpers, shared from Task 12 on (moved from `PqzPoolDepositComplete.t.sol`
///         unchanged): the stand-in (`pq`, ops 8 and 13), the step-2 rows of `entries.json`, a fixture token with its step 1
///         landed, op 8 accepted on its exact input or the `OFFCHAIN` verdict over exactly its statement. UNAUDITED.
abstract contract PqzPoolStep2Base is PqzPoolStep1Base {
    uint256 internal constant S_COMPLETED = 131; // completedDeposit (8 uint32 to a slot)
    uint256 internal constant S_RING = 65; // notes.roots[j] at 65 + 2j
    uint256 internal constant S_LEAVES = 125; // notes.leaves[n]

    PqzPoolPrecompile internal pq;

    /// a step-2 row of `entries.json` (k = 1)
    struct Row {
        PqzPoolNoteIn n;
        bytes st;
        bytes proof;
        bytes appendIn;
        bytes appendOut;
        PqzPoolDigest root;
    }

    function setUp() public virtual override {
        super.setUp();
        pq = _standIn(); // op 8 and op 13 (the fixture's mocks of ops 1, 3, 6, 7 and 15 answer before it)
    }

    // ------------------------------------------------------------------ rows and helpers

    /// The step-2 row (k = 1) of fixture token `variant`.
    function _row2(string memory variant) internal view returns (Row memory w) {
        string memory j = vm.readFile(string.concat(_dir(), "entries.json"));
        uint256 i;
        while (
            keccak256(bytes(vm.parseJsonString(j, string.concat(".tokens[", vm.toString(i), "].variant"))))
                != keccak256(bytes(variant))
        ) {
            ++i;
        }
        string memory r = string.concat(".tokens[", vm.toString(i), "].rows[1]");
        assertEq(vm.parseJsonString(j, string.concat(r, ".entry")), "mtxPoolDepositComplete");
        w.n.chainUid = vm.parseJsonBytes32(j, string.concat(r, ".args.chainUid"));
        w.n.token = vm.parseJsonAddress(j, string.concat(r, ".args.token"));
        w.n.depositNo = uint64(vm.parseJsonUint(j, string.concat(r, ".args.depositNo")));
        w.n.leaf.w0 = vm.parseJsonUint(j, string.concat(r, ".args.leaf.w0"));
        w.n.leaf.w1 = vm.parseJsonUint(j, string.concat(r, ".args.leaf.w1"));
        w.n.validUntilBlock = uint64(vm.parseJsonUint(j, string.concat(r, ".args.validUntilBlock")));
        w.root.w0 = vm.parseJsonUint(j, string.concat(r, ".root.w0"));
        w.root.w1 = vm.parseJsonUint(j, string.concat(r, ".root.w1"));
        if (vm.keyExistsJson(j, string.concat(r, ".merkle[0]"))) {
            w.appendIn = vm.parseJsonBytes(j, string.concat(r, ".merkle[0].input"));
            w.appendOut = vm.parseJsonBytes(j, string.concat(r, ".merkle[0].output"));
        }
        string memory f = vm.readFile(string.concat(_dir(), vm.parseJsonString(j, string.concat(r, ".rowFile"))));
        w.st = vm.parseJsonBytes(f, ".stmt");
        w.proof = vm.parseJsonBytes(f, ".proof");
        assertEq(keccak256(w.st), vm.parseJsonBytes32(j, string.concat(r, ".stmtKeccak")), "the row file's statement");
        assertEq(keccak256(w.proof), vm.parseJsonBytes32(j, string.concat(r, ".proofKeccak")), "the row file's proof");
    }

    /// Fixture token `v` with its step 1 (row k = 0) landed: deposit 0 pending. Every op 13 call its script records is
    ///      loaded first (Task 18: the association tree's `APPEND` at step 1, its `PATH` at step 2 and the public deposit).
    function _rowToken(V memory v) internal returns (address t) {
        t = _make(v);
        _loadScript(_name(v));
        (IPqzToken.PqzTransferArgs memory a, PqzPoolDigest memory c, PqzPoolDelivery memory d, bytes memory st,) =
            _row(_name(v));
        _accept(st, P);
        IPqzPool(t).mtxPoolDepositHidden(a, c, d, P, _pqAuth(), "", _verdictFor(t, st, P));
        assertEq(_depositCount(t), 1);
    }

    /// Every `merkle` call of every row of fixture token `variant`'s script into the stand-in (in a frame of its own: the
    ///      file read there is not kept in the caller's memory).
    function _loadScript(string memory variant) internal {
        this.loadScriptOf(variant);
    }

    function loadScriptOf(string calldata variant) external {
        string memory j = vm.readFile(string.concat(_dir(), "entries.json"));
        uint256 i;
        while (
            keccak256(bytes(vm.parseJsonString(j, string.concat(".tokens[", vm.toString(i), "].variant"))))
                != keccak256(bytes(variant))
        ) {
            ++i;
        }
        string memory t = string.concat(".tokens[", vm.toString(i), "].rows[");
        for (uint256 k; vm.keyExistsJson(j, string.concat(t, vm.toString(k), "]")); ++k) {
            string memory r = string.concat(t, vm.toString(k), "].merkle[");
            for (uint256 c; vm.keyExistsJson(j, string.concat(r, vm.toString(c), "]")); ++c) {
                string memory x = string.concat(r, vm.toString(c), "]");
                pq.loadRow(
                    vm.parseJsonBytes(j, string.concat(x, ".input")), vm.parseJsonBytes(j, string.concat(x, ".output"))
                );
            }
        }
    }

    /// The row's op 8 input accepted by the stand-in, and its `APPEND` loaded.
    function _arm(Row memory w) internal {
        pq.accept(_op8(w.st, w.proof));
        pq.loadRow(w.appendIn, w.appendOut);
    }

    function _op8(bytes memory st, bytes memory proof) internal pure returns (bytes memory) {
        return abi.encodePacked(uint8(8), uint32(st.length), st, proof);
    }

    /// A step 1 of `alice` on `t` (Task 10's `_land`, its own arguments); returns its deposit number.
    function _step1(address t, uint256 seed) internal returns (uint64 n) {
        n = _depositCount(t);
        bool aud = NormalPqzToken(t).auditorMode() != ZetherTypes.AuditorMode.NONE;
        _land(t, _sinkArgs(t, seed, aud), _c(seed), _dEmpty());
    }

    function _n(address t, uint64 no, PqzPoolDigest memory leaf) internal view returns (PqzPoolNoteIn memory) {
        return PqzPoolNoteIn(EnvKit.codeUidOf(t), t, no, leaf, uint64(_vub()));
    }

    /// The op 8 answer for `n` on `t`: the stand-in accepts exactly its input (`PRECOMPILE`), or the verdict over exactly its
    /// statement and proof (`OFFCHAIN`); returns the verdict argument.
    function _proved(address t, PqzPoolNoteIn memory n) internal returns (IPqzToken.PqzSignedVerdict memory) {
        bytes memory st = IPqzPool(t).poolNoteInStatement(n);
        if (IPqzToken(t).pqzVerifyConfig().pqzVerifyMode == PqzCore.OFFCHAIN) return _poolVerdict(t, st, P);
        pq.accept(_op8(st, P));
        return noVerdict();
    }

    function _complete(address t, PqzPoolNoteIn memory n) internal {
        IPqzToken.PqzSignedVerdict memory v = _proved(t, n);
        IPqzPool(t).mtxPoolDepositComplete(n, P, v);
    }

    /// `_verdictFor` with field 2 the pool's id (PQP-0061).
    function _poolVerdict(address t, bytes memory st, bytes memory proof)
        internal
        returns (IPqzToken.PqzSignedVerdict memory)
    {
        return _verdictUnder(t, st, proof, IPqzPool(t).poolPsid());
    }

    /// `_poolVerdict` naming `psid`.
    function _verdictUnder(address t, bytes memory st, bytes memory proof, bytes32 psid)
        internal
        returns (IPqzToken.PqzSignedVerdict memory sv)
    {
        IPqzToken.PqzVerifyConfig memory vc = IPqzToken(t).pqzVerifyConfig();
        sv.pqzVerdict = IPqzToken.PqzVerdict(
            t, block.chainid, psid, keccak256(st), keccak256(proof), vc.pqzVerifierEpoch, uint64(block.timestamp + 600)
        );
        sv.sig.signature = hex"5157";
        bytes32 d =
            MessageHashUtils.toTypedDataHash(_sep(t), keccak256(abi.encode(PqzCore.VERDICT_TYPEHASH, sv.pqzVerdict)));
        vm.mockCall(
            address(reg),
            abi.encodeCall(IUARegistry.requireAuthorized, (vc.verifier, UAKinds.PURPOSE_PQZ_VERDICT, d, sv.sig)),
            ""
        );
    }

    function _status(address t, uint256 no) internal view returns (uint8) {
        return uint8(_depositWord(t, no, 5) >> 104);
    }
}

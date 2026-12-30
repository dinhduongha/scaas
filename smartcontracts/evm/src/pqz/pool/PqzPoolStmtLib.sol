// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {ChainEnvCode} from "../../factory/ChainEnvCode.sol";
import {ZetherTypes} from "../../zether/ZetherTypes.sol";
import {PqzCore} from "../PqzCore.sol";
import {PqzCt} from "../PqzCt.sol";
import {IPqzToken} from "../IPqzToken.sol";
import {IPqzPool} from "./IPqzPool.sol";
import {PqzPoolStore} from "./PqzPoolStore.sol";
import {
    PqzPoolDigest,
    PqzPoolDigestLib,
    PqzPoolDelivery,
    PqzPoolLink,
    PqzPoolLinkOpen,
    PqzPoolNoteIn,
    PqzPoolOutput,
    PqzPoolRagequit,
    PqzPoolTyped,
    PqzPoolWithdraw,
    PqzPoolWithdrawHidden,
    PqzPoolWithdrawStepA,
    PqzPoolWithdrawStepB,
    PoolNotCanonical,
    IPqzPoolHash
} from "./PqzPoolTypes.sol";
import {PqzSet} from "../PqzSet.sol";

/// @title The pool statements' common part (PQP-0040, PQP-0041): the 192-byte header and the `opTag` of each relation,
///        selected from the token's options. A linked external library (PQP-0004), reached by `DELEGATECALL`:
///        `address(this)` is the token. The statement builders and views of Tasks 10 … 17 join it. **UNAUDITED.**
library PqzPoolStmtLib {
    /// @notice PQP-0060's `OFFCHAIN` acceptance of a pool proof, `PqzCore.requireVerdict` run here for module O and for the token's
    ///         other libraries (its code out of their size, T26r-1): `sh`, `ph` the statement's and the proof's hashes, `psid` `poolPsid`,
    ///         `registry` and `domainSeparator` the token's env (`_envOf(0)`), all read by the caller.
    function requireVerdict(
        bytes32 sh,
        bytes32 ph,
        IPqzToken.PqzSignedVerdict calldata v,
        bytes32 psid,
        address registry,
        bytes32 domainSeparator
    ) external {
        PqzCore.requireVerdict(sh, ph, v, psid, registry, domainSeparator);
    }

    /// @notice `PqzCore.verdictStatus` for a view of another library: 0 accepted.
    function verdictStatus(
        bytes32 sh,
        bytes32 ph,
        IPqzToken.PqzSignedVerdict calldata v,
        bytes32 psid,
        address registry,
        bytes32 domainSeparator
    ) external view returns (uint256) {
        return PqzCore.verdictStatus(sh, ph, v, psid, registry, domainSeparator);
    }

    /// PQP-0020: the tag of step 1's folded `memoHash` word
    bytes32 internal constant POOL_DEPOSIT_TAG = keccak256("SCAAS-PQZ-POOL-DEPOSIT-V1");

    /// @notice PQP-0020: step 1's header word 19, `keccak256(abi.encode(m₁, POOL_DEPOSIT_TAG, commitment,
    ///         keccak256(abi.encode(delivery))))`, `m₁` the word op 1 would carry.
    function foldMemoHash(bytes32 m1, PqzPoolDigest memory commitment, PqzPoolDelivery memory delivery)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(m1, POOL_DEPOSIT_TAG, commitment, keccak256(abi.encode(delivery))));
    }

    // the relations of PQP-0041, in its table's order (`<NAME>`; ops 8, 9, 9, 10, 11, 12, 12, 14)
    uint8 internal constant NOTE_IN = 0;
    uint8 internal constant WITHDRAW = 1;
    uint8 internal constant WITHDRAW_COMMIT = 2;
    uint8 internal constant WITHDRAW_HIDDEN = 3;
    uint8 internal constant NOTE_OUT = 4;
    uint8 internal constant RAGEQUIT_PUB = 5;
    uint8 internal constant RAGEQUIT_HID = 6;
    uint8 internal constant LINK = 7;

    // PQP-0041's 31 tags, `keccak256("SCAAS-PQZ-OP-POOL-<NAME>-A<a>C<c>L<l>U<u>-V1")`, a letter the relation does not vary
    // on written 0; the suffix names the letters that vary. `test_opTags_rows` recomputes each from its preimage.
    bytes32 internal constant NOTE_IN_C0 = 0x7768c2a0073e1d7fac29a96b6e7aaf0efcb7354b39e9fad66f6a7d1928fa6bbc;
    bytes32 internal constant NOTE_IN_C1 = 0xbe148c8c0182e5ba65803f6a869a1e5127f538459e8c973174af9fe0849f78ae;
    bytes32 internal constant WITHDRAW_A0C0L0 = 0x9f8613ee79ab5e1de17576030bf878ca538a9140aa1ecec195088c1d94d7a193;
    bytes32 internal constant WITHDRAW_A0C0L1 = 0xff21ec242062854cfa556696d6a2a64ff87b7e2baf2be9f8d8e20759af96cca5;
    bytes32 internal constant WITHDRAW_A0C1L0 = 0xbb42233c45fe003438f2ec0945bc1c69a7f11cce6ead89ef88d55497a3278de0;
    bytes32 internal constant WITHDRAW_A0C1L1 = 0x422aaba1936c9d584c688c51259ee0b5ed86a93146907e9a1552b37af52b45cd;
    bytes32 internal constant WITHDRAW_A1C0L0 = 0x67634ebb87269bc5affa2773575d2294ccc6cfde27978b971f8543bb73242c35;
    bytes32 internal constant WITHDRAW_A1C0L1 = 0x95f67bec71d7b14e22460dee3704b6f6460ff7f8d092d6e035f479dc03e62d05;
    bytes32 internal constant WITHDRAW_A1C1L0 = 0x22f685daa387618941d6ee378dacc06d63ca7bc7dc9da98c91e2b56767df5da7;
    bytes32 internal constant WITHDRAW_A1C1L1 = 0x76e0f24f8b2182195a16ef655a878f1d2a9fe7702a3c67c777b8151a32d8654d;
    bytes32 internal constant WITHDRAW_COMMIT_A0C0L0 =
        0xe4f0dd78f3bf86302946e3e5ac6eebffcf828ad5182017ae4e8d3d9ffd363b18;
    bytes32 internal constant WITHDRAW_COMMIT_A0C0L1 =
        0xd6febec6525d57f21657bb81fa868c669c4452668dab4a8ac8e967624a8a06fd;
    bytes32 internal constant WITHDRAW_COMMIT_A0C1L0 =
        0xb7a0cc9a32853c62395aa847dff732145a57addd8aac77eeaaecab026300875f;
    bytes32 internal constant WITHDRAW_COMMIT_A0C1L1 =
        0xa347842725b9d33fd8e985a51a65b44f0d67af5b594618aa4e5d3a921d0aea79;
    bytes32 internal constant WITHDRAW_COMMIT_A1C0L0 =
        0x073cc2dc8b43d2dfa22b28f3359fc0acc350764993eec0a01ea0466afcda58c9;
    bytes32 internal constant WITHDRAW_COMMIT_A1C0L1 =
        0x0149d0d60fb7a103039a0a5314639eebe44381243795487d208a36d3e4db92e9;
    bytes32 internal constant WITHDRAW_COMMIT_A1C1L0 =
        0x0ae5adaedb7ae451204818fe877a8e0cc8a78e9f2785b274574e867be24f6566;
    bytes32 internal constant WITHDRAW_COMMIT_A1C1L1 =
        0x28ce9b47311a544ec2b7faaa72ce7ebcd0e2f3c7655eb9e3c46d58a0f8413f4e;
    bytes32 internal constant WITHDRAW_HIDDEN_C0U0 = 0x830ecdcd103b9da5a0e16a6a14fad44b15f594c3fe8c891db84f55830e510d5e;
    bytes32 internal constant WITHDRAW_HIDDEN_C0U1 = 0x87a99d3e5d89cecc667f932c4334d1de715d22cbaea5f15db5f299f4fdac72ed;
    bytes32 internal constant WITHDRAW_HIDDEN_C1U0 = 0x8e69b58a21b3902b8f57c7eb930b8a65f290a2c350e5b84a6c32d01ef74ab573;
    bytes32 internal constant WITHDRAW_HIDDEN_C1U1 = 0xf1952805af59f3852965d3728a4a1d2b35942272a74ecbc576ed75b25c09305b;
    bytes32 internal constant NOTE_OUT_U0 = 0xd5b4500e88c916bb557b812282c51937e073d1fa715f719005dfa9c1190be24b;
    bytes32 internal constant NOTE_OUT_U1 = 0xb336cb67beafe20ec1d590a77462de1bfdf5f64f3cfc23b94e8f913ca81ab0d4;
    bytes32 internal constant RAGEQUIT_PUB_C0 = 0x4b7e567e432670118d69c633280c2e892191393a5e318df1eb97d2f5ae77ffe1;
    bytes32 internal constant RAGEQUIT_PUB_C1 = 0x70e7324b80f1305df117870d16ef688c22c6c8eaa7dbd1b54d0015da184a116c;
    bytes32 internal constant RAGEQUIT_HID_C0U0 = 0xdf42b3d274f099f3227c3d68abb56146138c483d36cc0cad2c2882feb9806c67;
    bytes32 internal constant RAGEQUIT_HID_C0U1 = 0x72be378240b53e46732985c4c521a0b0395f7b9e9c2b7ee92ccf80326d1d8b0b;
    bytes32 internal constant RAGEQUIT_HID_C1U0 = 0x7beeeb82f6fafd37459c3d06c34996e22842a14fdda0483c048a9b61b9db904e;
    bytes32 internal constant RAGEQUIT_HID_C1U1 = 0x6af5a6fe04942ef43f8f1b143cccde886f845dce42e035d717599a21fbc39588;
    bytes32 internal constant LINK_TAG = 0x58e929597118500e0d3f9610733443b180dadf0f7cd28d3847698543438945a9;

    /// PQP-0011's tag of the label `H_6(π; depositNo)`; op 8 (`R_NOTE_IN`, core §7.2)
    uint8 internal constant TAG_LABEL = 6;
    uint8 internal constant OP_NOTE_IN = 8;
    uint8 internal constant OP_WITHDRAW = 9;
    uint8 internal constant OP_WITHDRAW_HIDDEN = 10;
    uint8 internal constant OP_NOTE_OUT = 11;
    uint8 internal constant OP_RAGEQUIT = 12;
    uint8 internal constant OP_LINK = 14;

    /// @notice PQP-0021, core §7.2: `R_NOTE_IN`'s statement (`560 + 16N` bytes): the header (`ctx` the `hashStruct` of `n`),
    ///         `π`, the label `H_6(π; depositNo)` (by the hash at `hash`), the record's commitment `c`, `cm = n.leaf` (the only
    ///         calldata word of the body), `pk_pool` (the sink key's `PK` bytes), the sink credit's `u ‖ v_t` (the op blob's,
    ///         in 64-bit lanes). No state check: the entry's (`PqzPoolDepositLib.noteInStatement`).
    function noteIn(PqzPoolNoteIn calldata n, address hash) public view returns (bytes memory) {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        PqzPoolStore.SinkCredit memory s = l.sinkCredit[n.depositNo];
        bytes memory ct = new bytes(PqzCt.CT);
        PqzCt.loadBlob(s.blob, s.uOff, s.vOff, ct);
        return bytes.concat(
            header(opTag(NOTE_IN), PqzPoolTyped.ctxOfNoteIn(n)),
            _pi(l),
            abi.encode(_label(l, n.depositNo, hash), l.deposits[n.depositNo].commitment, n.leaf),
            _sinkKey(l.sinkPointer),
            ct
        );
    }

    /// @notice PQP-0030, core §7.6: the ragequit's statement (op 12; `480` bytes public, `600 + 16N` hidden, `728 + 24N` with
    ///         the auditor copy): the header (`RAGEQUIT-PUB` for payout 1, else `RAGEQUIT-HID`; `ctx` the `hashStruct` of `r`), the
    ///         deposit record's `depositor`, `π`, `be8(leafIndex)`, the **stored** leaf `leaves[leafIndex]` (no path), the label
    ///         `H_6(π; depositNo)` (by the hash at `hash`), `nf`, then `be8(amount)` (payout 1), or `pk_D` (the record's depositor's
    ///         key at `r.keyVersion`, the token's class), `pk_a` (`U1`, the current auditor's key), `u`, `v_D`, `v_a` (`U1`) from
    ///         `out` by `unpack` (`BadPayload`, `PoolNotCanonical`). No state check: the entry's (`PqzPoolExitLib.check`); an
    ///         unknown record or leaf reads zero.
    function ragequit(PqzPoolRagequit calldata r, PqzPoolOutput calldata out, address hash)
        public
        view
        returns (bytes memory b)
    {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        bool pub = r.payout == 1;
        bytes32 d = l.deposits[r.depositNo].depositor;
        b = bytes.concat(
            header(opTag(pub ? RAGEQUIT_PUB : RAGEQUIT_HID), PqzPoolTyped.ctxOfRagequit(r)),
            abi.encode(d),
            _pi(l),
            abi.encodePacked(uint64(r.leafIndex)),
            abi.encode(l.notes.leaves[r.leafIndex], _label(l, r.depositNo, hash), r.nullifier)
        );
        if (pub) return bytes.concat(b, abi.encodePacked(r.amount));
        PqzCore.PqzStorage storage s = PqzCore.$();
        bool a = s.auditorMode != ZetherTypes.AuditorMode.NONE;
        address reg = ChainEnvCode.registry();
        (address kd,) = PqzCore._keyAtOf(reg, d, r.keyVersion);
        b = bytes.concat(b, _sinkKey(kd));
        if (a) {
            (, address ka,) = PqzCore._keyOf(reg, s.auditorUA);
            b = bytes.concat(b, _sinkKey(ka));
        }
        uint256 vk = PqzCt.V / 32;
        b = bytes.concat(b, unpack(out.u, PqzCt.PK / 32), unpack(out.vRecipient, vk), unpack(out.vAuditor, a ? vk : 0));
    }

    /// PQP-0011's label of deposit `depositNo`, `H_6(π; depositNo)`, by the pool hash at `hash`
    function _label(PqzPoolStore.Layout storage l, uint64 depositNo, address hash)
        private
        view
        returns (PqzPoolDigest memory)
    {
        uint256[6] memory pi;
        for (uint256 i; i < 6; ++i) {
            pi[i] = l.pi[i];
        }
        uint256[] memory m = new uint256[](1);
        m[0] = depositNo;
        return PqzPoolDigestLib.pack(IPqzPoolHash(hash).sponge(TAG_LABEL, pi, m));
    }

    /// @notice PQP-0026, core §7.3: the public withdraw's statement (`448 + 64a + 32c + 72l` bytes): the header (`ctx` the
    ///         `hashStruct` of `w`), `π`, `root`, `aspRoot` (`A1`), `nf`, `changeLeaf`, `vMemo`'s lanes 0 and 1 and the salt's two
    ///         words `be64(salt[0:8]) mod q`, `be64(salt[8:16]) mod q` (`C1`, PQP-0008), `be8(amount)`, `be8(fee)`, `linkCommit`
    ///         and `be8(feeL)` (`L1`). Every word from `w` but `π` (state). No state check: the entry's.
    function withdraw(PqzPoolWithdraw calldata w) public view returns (bytes memory b) {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        b = bytes.concat(header(opTag(WITHDRAW), PqzPoolTyped.ctxOfWithdraw(w)), _pi(l), abi.encode(w.root));
        if (l.config.associationMode != 0) b = bytes.concat(b, abi.encode(w.aspRoot));
        b = bytes.concat(b, abi.encode(w.nullifier, w.changeLeaf));
        if (l.config.ragequitMode == 1) b = bytes.concat(b, _memoSalt(w.vMemo.w0, w.salt));
        b = bytes.concat(b, abi.encodePacked(w.amount, w.fee));
        if (l.config.auditorLink) b = bytes.concat(b, abi.encode(w.linkCommit), abi.encodePacked(w.feeL));
    }

    /// @notice PQP-0027, core §7.4: the merged hidden withdraw's statement (`568 + 16N` bytes, `696 + 24N` with the auditor
    ///         copy, `+32` under `C1`): the header (`ctx` the `hashStruct` of `w`), `π`, `root`, `nf`, `changeLeaf`, `vMemo`'s
    ///         lanes 0 and 1 and the salt's two words (`C1`), `be8(fee)`, `pk_R` (the recipient's key at `recipientKeyVersion`,
    ///         the token's class), `pk_a` (`U1`, the auditor's current key), then `u`, `v_R`, `v_a` (`U1`) from `out` by
    ///         `unpack` (`BadPayload`, `PoolNotCanonical`). No other check: the entry's (`PqzPoolWithdrawLib.checkHidden`).
    function withdrawHidden(PqzPoolWithdrawHidden calldata w, PqzPoolOutput calldata out)
        public
        view
        returns (bytes memory b)
    {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        PqzCore.PqzStorage storage s = PqzCore.$();
        bool a = s.auditorMode != ZetherTypes.AuditorMode.NONE;
        address reg = ChainEnvCode.registry();
        b = bytes.concat(
            header(opTag(WITHDRAW_HIDDEN), PqzPoolTyped.ctxOfWithdrawHidden(w)),
            _pi(l),
            abi.encode(w.root, w.nullifier, w.changeLeaf)
        );
        if (l.config.ragequitMode == 1) b = bytes.concat(b, _memoSalt(w.vMemo.w0, w.salt));
        (address kr,) = PqzCore._keyAtOf(reg, w.recipient, w.recipientKeyVersion);
        b = bytes.concat(b, abi.encodePacked(w.fee), _sinkKey(kr));
        if (a) {
            (, address ka,) = PqzCore._keyOf(reg, s.auditorUA);
            b = bytes.concat(b, _sinkKey(ka));
        }
        uint256 vk = PqzCt.V / 32;
        b = bytes.concat(b, unpack(out.u, PqzCt.PK / 32), unpack(out.vRecipient, vk), unpack(out.vAuditor, a ? vk : 0));
    }

    /// @notice PQP-0028, core §7.3: step A's statement (op 9, `WITHDRAW-COMMIT`): §7.3's body with `cw` (from `w`) in place
    ///         of `amount` and `be8(feeB)` right after `be8(fee)`: the header (`ctx` the `hashStruct` of `w`), `π`, `root`,
    ///         `aspRoot` (`A1`), `nf`, `changeLeaf`, `C1`'s words, `cw`, `be8(fee)`, `be8(feeB)`, `linkCommit` and `be8(feeL)`
    ///         (`L1`). Every word from `w` but `π` (state). No state check: the entry's (`PqzPoolWithdrawLib.checkStepA`).
    function stepA(PqzPoolWithdrawStepA calldata w) public view returns (bytes memory b) {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        b = bytes.concat(header(opTag(WITHDRAW_COMMIT), PqzPoolTyped.ctxOfWithdrawStepA(w)), _pi(l), abi.encode(w.root));
        if (l.config.associationMode != 0) b = bytes.concat(b, abi.encode(w.aspRoot));
        b = bytes.concat(b, abi.encode(w.nullifier, w.changeLeaf));
        if (l.config.ragequitMode == 1) b = bytes.concat(b, _memoSalt(w.vMemo.w0, w.salt));
        b = bytes.concat(b, abi.encode(w.cw), abi.encodePacked(w.fee, w.feeB));
        if (l.config.auditorLink) b = bytes.concat(b, abi.encode(w.linkCommit), abi.encodePacked(w.feeL));
    }

    /// @notice PQP-0028, core §7.5: step B's statement (op 11, `NOTE-OUT`, `192 + 48 + 64 + 2N·8 + 128` bytes, `+ 8N + 128`
    ///         with the auditor copy): the header (`ctx` the `hashStruct` of `b`), `π`, the step-A record's `cw`, `pk_R` (the
    ///         record's recipient's key at `b.recipientKeyVersion`), `pk_a` (`U1`: the current key of the record's epoch
    ///         auditor, `PqzCore.auditorAt`), then `u`, `v_R`, `v_a` (`U1`) from `out` by `unpack` (`BadPayload`,
    ///         `PoolNotCanonical`). No other check: the entry's (`PqzPoolWithdrawLib.checkStepB`); an unknown record reads zero.
    function stepB(PqzPoolWithdrawStepB calldata b, PqzPoolOutput calldata out) public view returns (bytes memory s) {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        PqzPoolStore.StepA storage r = l.stepA[PqzPoolDigestLib.nfKey(b.nullifier)];
        bool a = PqzCore.$().auditorMode != ZetherTypes.AuditorMode.NONE;
        address reg = ChainEnvCode.registry();
        (address kr,) = PqzCore._keyAtOf(reg, r.recipient, b.recipientKeyVersion);
        s = bytes.concat(
            header(opTag(NOTE_OUT), PqzPoolTyped.ctxOfWithdrawStepB(b)), _pi(l), abi.encode(r.cw), _sinkKey(kr)
        );
        if (a) {
            (, address ka,) = PqzCore._keyOf(reg, PqzCore.auditorAt(r.auditorEpoch));
            s = bytes.concat(s, _sinkKey(ka));
        }
        uint256 vk = PqzCt.V / 32;
        s = bytes.concat(s, unpack(out.u, PqzCt.PK / 32), unpack(out.vRecipient, vk), unpack(out.vAuditor, a ? vk : 0));
    }

    /// @notice PQP-0029, core §7.8: the link's statement (op 14, `LINK`, `432 + 16N` bytes): the header (`ctx` the `hashStruct`
    ///         of `o`, `linkHash` among its fields), `π`, the link record's `linkCommit`, `pk_a` (the current key of the
    ///         record's epoch auditor, `PqzCore.auditorAt`), then `u_l`, `v_l` from `link` by `unpack` (`BadPayload`,
    ///         `PoolNotCanonical`). No other check: the entry's (`PqzPoolWithdrawLib.checkLink`, `linkHash`); an unknown record
    ///         reads zero.
    function link(PqzPoolLinkOpen calldata o, PqzPoolLink calldata k) public view returns (bytes memory s) {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        PqzPoolStore.Link storage r = l.links[PqzPoolDigestLib.nfKey(o.nullifier)];
        (, address ka,) = PqzCore._keyOf(ChainEnvCode.registry(), PqzCore.auditorAt(r.auditorEpoch));
        s = bytes.concat(
            header(LINK_TAG, PqzPoolTyped.ctxOfLinkOpen(o)),
            _pi(l),
            abi.encode(r.linkCommit),
            _sinkKey(ka),
            unpack(k.u, PqzCt.PK / 32),
            unpack(k.v, PqzCt.V / 32)
        );
    }

    /// @notice PQP-0027's decoder of one packed field (the wire form is the token's stored form): exactly `k` stored groups
    ///         (`k · GROUP` bytes, else `BadPayload(length)`), expanded by the token's own reader (`PqzCt.expandAt`) into
    ///         `32k` bytes of `be8` coefficients, each `< q` (else `PoolNotCanonical`). `k = 0`: the field must be empty.
    ///         Every entry and view that takes an output ciphertext reads its fields through it.
    ///         The widths come from `PqzSet` (`PACK_BITS` even, `N` a multiple of 4, so no field has a bit that belongs to no
    ///         coefficient; PQP-0027).
    function unpack(bytes calldata f, uint256 k) internal pure returns (bytes memory c) {
        if (f.length != k * PqzCt.GROUP) revert IPqzToken.BadPayload(f.length);
        c = new bytes(32 * k);
        uint256 p;
        assembly ("memory-safe") {
            p := add(c, 32)
            calldatacopy(p, f.offset, f.length)
        }
        PqzCt.expandAt(p, k);
        uint256 q = PqzSet.Q;
        bool ok = true;
        assembly ("memory-safe") {
            let m := 0xffffffffffffffff
            for { let e := add(p, shl(5, k)) } lt(p, e) { p := add(p, 32) } {
                let w := mload(p)
                ok := and(
                    ok,
                    and(
                        and(lt(shr(192, w), q), lt(and(shr(128, w), m), q)),
                        and(lt(and(shr(64, w), m), q), lt(and(w, m), q))
                    )
                )
            }
        }
        if (!ok) revert PoolNotCanonical();
    }

    // ------------------------------------------------------------------ PQP-0061's statement views (the face's declared forwarders)

    /// @notice The public withdraw's statement (no state check: a view does not repeat the entry's).
    function poolWithdrawStatement(PqzPoolWithdraw calldata w) external view returns (bytes memory) {
        _on();
        return withdraw(w);
    }

    /// @notice The merged hidden withdraw's statement, `out` through the entry's decoder; no other check.
    function poolWithdrawHiddenStatement(PqzPoolWithdrawHidden calldata w, PqzPoolOutput calldata out)
        external
        view
        returns (bytes memory)
    {
        _on();
        return withdrawHidden(w, out);
    }

    /// @notice Step A's statement (no state check).
    function poolStepAStatement(PqzPoolWithdrawStepA calldata w) external view returns (bytes memory) {
        _on();
        return stepA(w);
    }

    /// @notice Step B's statement, `out` through the entry's decoder; no other check.
    function poolStepBStatement(PqzPoolWithdrawStepB calldata b, PqzPoolOutput calldata out)
        external
        view
        returns (bytes memory)
    {
        _on();
        return stepB(b, out);
    }

    /// @notice The link's statement, `k` through the entry's decoder; no other check.
    function poolLinkStatement(PqzPoolLinkOpen calldata o, PqzPoolLink calldata k)
        external
        view
        returns (bytes memory)
    {
        _on();
        return link(o, k);
    }

    function _on() internal view {
        if (!PqzPoolStore.layout().on) revert IPqzPool.PoolDisabled();
    }

    /// `C1`'s words (PQP-0008, PQP-0033): `vMemo`'s lanes 0 and 1, then `be64(salt[0:8]) mod q`, `be64(salt[8:16]) mod q`
    function _memoSalt(uint256 vMemo0, bytes16 salt) private pure returns (bytes memory) {
        uint64 s0 = uint64(bytes8(salt));
        uint64 s1 = uint64(bytes8(salt << 64));
        return bytes.concat(bytes16(bytes32(vMemo0)), abi.encodePacked(s0 % uint64(PqzSet.Q), s1 % uint64(PqzSet.Q)));
    }

    /// `π`'s six `be8` words (state, PQP-0006)
    function _pi(PqzPoolStore.Layout storage l) internal view returns (bytes memory) {
        uint64[6] storage p = l.pi;
        return abi.encodePacked(p[0], p[1], p[2], p[3], p[4], p[5]);
    }

    /// a key's `PK` bytes (`pk_pool`, `pk_R`, `pk_a`): the data of its SSTORE2 pointer past the leading byte
    function _sinkKey(address ptr) internal view returns (bytes memory k) {
        k = new bytes(PqzCt.PK);
        assembly ("memory-safe") {
            extcodecopy(ptr, add(k, 32), 1, mload(k))
        }
    }

    /// @notice PQP-0040's header: `opTag`, `poolPsid`, `chainId`, `token` (12 zero bytes ‖ address), `chainUid`, `ctx`.
    function header(bytes32 opTag, bytes32 ctx) public view returns (bytes memory) {
        return abi.encode(opTag, PqzPoolStore.layout().psid, block.chainid, address(this), ChainEnvCode.chainUid(), ctx);
    }

    /// @notice The `opTag` of relation `rel` on this token: its letters from the options fixed at creation (`A` an
    ///         association mode other than `ALL`, `C` `CREATOR`, `L` the auditor link, `U` `auditorMode ≠ NONE`).
    function opTag(uint8 rel) public view returns (bytes32) {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        return tagOf(
            rel,
            l.config.associationMode != 0,
            l.config.ragequitMode == 1,
            l.config.auditorLink,
            PqzCore.$().auditorMode != ZetherTypes.AuditorMode.NONE
        );
    }

    /// @notice PQP-0041's table: the tag of `rel` under the letters `a`, `c`, `l`, `u`, those it does not vary on ignored.
    function tagOf(uint8 rel, bool a, bool c, bool l, bool u) internal pure returns (bytes32) {
        if (rel == NOTE_IN) return c ? NOTE_IN_C1 : NOTE_IN_C0;
        if (rel == WITHDRAW) {
            return _acl(
                a,
                c,
                l,
                [
                    WITHDRAW_A0C0L0,
                    WITHDRAW_A0C0L1,
                    WITHDRAW_A0C1L0,
                    WITHDRAW_A0C1L1,
                    WITHDRAW_A1C0L0,
                    WITHDRAW_A1C0L1,
                    WITHDRAW_A1C1L0,
                    WITHDRAW_A1C1L1
                ]
            );
        }
        if (rel == WITHDRAW_COMMIT) {
            return _acl(
                a,
                c,
                l,
                [
                    WITHDRAW_COMMIT_A0C0L0,
                    WITHDRAW_COMMIT_A0C0L1,
                    WITHDRAW_COMMIT_A0C1L0,
                    WITHDRAW_COMMIT_A0C1L1,
                    WITHDRAW_COMMIT_A1C0L0,
                    WITHDRAW_COMMIT_A1C0L1,
                    WITHDRAW_COMMIT_A1C1L0,
                    WITHDRAW_COMMIT_A1C1L1
                ]
            );
        }
        if (rel == WITHDRAW_HIDDEN) {
            return
                c
                    ? (u ? WITHDRAW_HIDDEN_C1U1 : WITHDRAW_HIDDEN_C1U0)
                    : (u ? WITHDRAW_HIDDEN_C0U1 : WITHDRAW_HIDDEN_C0U0);
        }
        if (rel == NOTE_OUT) return u ? NOTE_OUT_U1 : NOTE_OUT_U0;
        if (rel == RAGEQUIT_PUB) return c ? RAGEQUIT_PUB_C1 : RAGEQUIT_PUB_C0;
        if (rel == RAGEQUIT_HID) {
            return c ? (u ? RAGEQUIT_HID_C1U1 : RAGEQUIT_HID_C1U0) : (u ? RAGEQUIT_HID_C0U1 : RAGEQUIT_HID_C0U0);
        }
        if (rel == LINK) return LINK_TAG;
        revert UnknownRelation(rel);
    }

    error UnknownRelation(uint8 rel);

    function _acl(bool a, bool c, bool l, bytes32[8] memory t) private pure returns (bytes32) {
        return t[(a ? 4 : 0) | (c ? 2 : 0) | (l ? 1 : 0)];
    }
}

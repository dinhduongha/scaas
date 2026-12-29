// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {stdJson} from "forge-std/StdJson.sol";
import {IERC5267} from "@openzeppelin/contracts/interfaces/IERC5267.sol";
import {DeployBook} from "./DeployBook.sol";
import {IZetherToken} from "../src/zether/IZetherToken.sol";
import {ZetherTypes} from "../src/zether/ZetherTypes.sol";
import {ZetherPoolLib} from "../src/zether/pool/ZetherPoolLib.sol";
import {IZetherPool} from "../src/zether/pool/IZetherPool.sol";
import {PoseidonBls} from "../src/zether/pool/PoseidonBls.sol";
import {ZetherPoolTypes} from "../src/zether/pool/ZetherPoolTypes.sol";
import {TypedHarness} from "../test/zether/pool/PoolTyped.t.sol";

/// @title The path that proves pool entries under the release keys on a live chain (zether-pool L2 plan Task 31, controller
///        call 31): each entry's fixture form written from the token's state into a directory made at run time
///        (`mktemp -d`, never `smartcontracts/vectors/`), the hidden deposit's transfer by `zether-cli pool-entries
///        prepare|prove`, the entry proofs by `zether-pool-vectors release <entry> write <transcript> <dir>` (the release
///        string only: the transcript's sha256 and `keys-release.json` checked before any proof). The statement digests
///        come from the library's own typed builders (`TypedHarness`, created in the simulation only, never broadcast).
///        Used by `ZetherE2E.s.sol` (Task 31 Steps 2-4) and the on-chain run's `zetherpool` group (Task 36). Test note
///        keys (the pool crate's `kat::withdraw_wit`), release verifying keys. **UNAUDITED** contracts.
abstract contract ZetherPoolProofs is DeployBook {
    using stdJson for string;

    bytes32 internal constant DOMAIN_TH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)");
    bytes32 internal constant TAG_ENTRY = keccak256("SCAAS-ZETHER-ENTRY-V1");
    uint256 internal constant HEADER = 512;
    uint256 internal constant PT = 128;
    // the notes' owner: the pool crate's test keys (`kat::withdraw_wit`), the only owner its generators prove for
    uint256 internal constant ASK = 0xa5c;
    uint256 internal constant NK = 0x5eed;
    uint256 internal constant DIV = 0xd1;

    TypedHarness internal th;
    string internal poolDir; // made at run time
    string internal poolCli; // zether-pool-vectors
    string internal zCli; // zether-cli
    string internal transcript;
    string internal madeDirs; // the run's directories, quoted

    /// The provers and a fresh directory holding a copy of `keys-release.json` (the release form compares it). Call outside
    /// a broadcast: the typed builder is created in the simulation only.
    function _poolProofsInit(string memory zetherCli) internal {
        th = new TypedHarness();
        zCli = zetherCli;
        string memory root = string.concat(vm.projectRoot(), "/../..");
        poolCli = vm.envOr(
            "ZETHER_POOL_VECTORS", string.concat(root, "/clients/zether-prover/pool/target/release/zether-pool-vectors")
        );
        transcript = vm.envOr(
            "ZETHER_POOL_TRANSCRIPT", string.concat(root, "/smartcontracts/vectors/zether-pool/srs/eip4844-2p15.json")
        );
        poolDir = _tempDir();
        _sh(
            string.concat(
                "cp '", root, "/smartcontracts/vectors/zether-pool/keys-release.json' '", poolDir, "/' && printf ok"
            )
        );
    }

    /// A fresh directory under the git-ignored `cache/test-fixtures/` (the script's read-write path), made at run time.
    function _tempDir() internal returns (string memory) {
        string memory base = string.concat(vm.projectRoot(), "/cache/test-fixtures");
        string memory d = _sh(
            string.concat(
                "mkdir -p '", base, "' && d=$(mktemp -d '", base, "/zether-pool.XXXXXX') && printf '%s' \"$d\""
            )
        );
        madeDirs = string.concat(madeDirs, " '", d, "'");
        return d;
    }

    /// Removes the run's directories (kept when a step reverts, for its files).
    function _poolProofsDone() internal {
        _sh(string.concat("rm -rf", madeDirs, " && printf ok"));
    }

    function _sh(string memory cmd) internal returns (string memory out) {
        string[] memory a = new string[](3);
        (a[0], a[1], a[2]) = ("bash", "-c", cmd);
        out = string(vm.ffi(a));
    }

    /// Runs `cmd` (an argv) and requires its last line to start with `ok` (the caller appends `&& printf ok`).
    function _run(string memory cmd, string memory what) internal {
        string memory o = _sh(string.concat(cmd, " >&2 && printf ok"));
        require(keccak256(bytes(o)) == keccak256("ok"), string.concat(what, " failed"));
    }

    function _release(string memory entry) internal {
        _run(
            string.concat("'", poolCli, "' release ", entry, " write '", transcript, "' '", poolDir, "'"),
            string.concat("zether-pool-vectors release ", entry)
        );
    }

    function _testForm(string memory entry, string memory dir) internal {
        _run(
            string.concat("'", poolCli, "' ", entry, " write '", dir, "'"),
            string.concat("zether-pool-vectors ", entry, " (test form)")
        );
    }

    function _write(string memory name, string memory body) internal {
        vm.writeFile(string.concat(poolDir, "/", name), body);
    }

    function _read(string memory name) internal view returns (string memory) {
        return vm.readFile(string.concat(poolDir, "/", name));
    }

    // ------------------------------------------------------------------ words

    function _kv(string memory k, string memory v) internal pure returns (string memory) {
        return string.concat('"', k, '": ', v);
    }

    /// `"k": v, ` (a field and its separator)
    function _f(string memory k, string memory v) internal pure returns (string memory) {
        return string.concat('"', k, '": ', v, ", ");
    }

    function _qs(string memory v) internal pure returns (string memory) {
        return string.concat('"', v, '"');
    }

    function _fixture(string memory writer, string memory row) internal pure returns (string memory) {
        return string.concat(
            "{\n  ",
            _kv(
                "comment",
                _qs(
                    string.concat(
                        "Written by ",
                        writer,
                        " from chain state, at run time: one row the release form proves. UNAUDITED."
                    )
                )
            ),
            ",\n  ",
            _kv("rows", string.concat("[\n    ", row, "\n  ]")),
            "\n}\n"
        );
    }

    function _separator(address t) internal view returns (bytes32 sep, bytes32 uid) {
        (, string memory name, string memory ver_, uint256 cid, address vc, bytes32 u,) = IERC5267(t).eip712Domain();
        uid = u;
        sep = keccak256(abi.encode(DOMAIN_TH, keccak256(bytes(name)), keccak256(bytes(ver_)), cid, vc, u));
    }

    function _typed(address t) internal view returns (ZetherPoolLib.Typed memory d) {
        (d.separator, d.chainUid) = _separator(t);
    }

    /// The test owner's address `a = hash2(OWNER, hash2(IVK, hash2(AK, ask, 0), nk), d)` (ZAP-0028).
    function _noteOwner() internal pure returns (uint256) {
        uint256 ak = PoseidonBls._hash2(PoseidonBls.AK, ASK, 0);
        return PoseidonBls._hash2(PoseidonBls.OWNER, PoseidonBls._hash2(PoseidonBls.IVK, ak, NK), DIV);
    }

    /// The right pair of the test owner's note with secret `rho`.
    function _right(uint256 rho) internal pure returns (bytes32) {
        return bytes32(PoseidonBls._hash2(PoseidonBls.PAIR, _noteOwner(), rho));
    }

    function _leafOf(uint64 v, bytes32 label, bytes32 right) internal pure returns (bytes32) {
        return bytes32(
            PoseidonBls._hash2(
                PoseidonBls.LEAF, PoseidonBls._hash2(PoseidonBls.PAIR, v, uint256(label)), uint256(right)
            )
        );
    }

    /// ZAP-0024: a label from `source` (1 hidden: the depositor's `sendCounter`; 2 public: its pool nonce).
    function _labelOf(address t, bytes32 depositor, uint8 source, uint64 counter) internal view returns (bytes32) {
        (, bytes32 uid) = _separator(t);
        return bytes32(
            uint256(keccak256(abi.encode(ZetherPoolTypes.LABEL_TAG, uid, t, depositor, source, counter)))
                % ZetherPoolTypes.R
        );
    }

    function _leaves(address t) internal view returns (string memory out) {
        bytes32[] memory l = IZetherPool(t).poolLeaves(0, uint32(IZetherPool(t).poolNextIndex()));
        for (uint256 i; i < l.length; ++i) {
            out = string.concat(out, i == 0 ? "" : ", ", _qs(vm.toString(l[i])));
        }
        out = string.concat("[", out, "]");
    }

    function _w(bytes memory b, uint256 o) internal pure returns (bytes32 w) {
        assembly ("memory-safe") {
            w := mload(add(add(b, 32), o))
        }
    }

    function _pt(bytes memory b, uint256 o) internal pure returns (IZetherToken.G1 memory) {
        return IZetherToken.G1(_w(b, o), _w(b, o + 32), _w(b, o + 64), _w(b, o + 96));
    }

    function _g1(string memory j, string memory k) internal pure returns (IZetherToken.G1 memory) {
        bytes memory b = j.readBytes(k);
        require(b.length == 128, string.concat(k, ": not a G1 point"));
        return _pt(b, 0);
    }

    function _cut(bytes memory b, uint256 from, uint256 n) internal pure returns (bytes memory o) {
        o = new bytes(n);
        for (uint256 i; i < n; ++i) {
            o[i] = b[from + i];
        }
    }

    /// The transfer `ZetherMulti` of a pool-deposit statement (zether.md §7 header, then `Y_f ‖ Y_a ‖ C_acc ‖ D_acc ‖ D_out ‖
    /// C_deb ‖ M ‖ legs`) and its memo (commit-reveal: `salt ‖ sealedMemo`), as the entry tests read L0's rows.
    function _transferOf(bytes memory s, bytes memory memo, bool compact)
        internal
        pure
        returns (IZetherToken.ZetherMulti memory t)
    {
        require(uint256(_w(s, HEADER + 6 * PT)) == 1, "one leg");
        t.sendCounter = uint64(uint256(_w(s, 7 * 32)));
        t.accSeq = uint64(uint256(_w(s, 8 * 32)));
        t.beneficiaryUA = _w(s, 10 * 32);
        t.salt = bytes16(uint128(uint256(_w(s, 13 * 32))));
        t.validUntilBlock = uint256(_w(s, 15 * 32));
        t.yFrom = _pt(s, HEADER);
        t.dOut = _pt(s, HEADER + 4 * PT);
        t.cDeb = _pt(s, HEADER + 5 * PT);
        t.legs = new IZetherToken.ZetherLeg[](1);
        uint256 l = HEADER + 6 * PT + 32;
        t.legs[0] = IZetherToken.ZetherLeg(_pt(s, l), _pt(s, l + PT), _pt(s, l + 2 * PT), _pt(s, l + 3 * PT));
        t.sealedMemo = compact ? _cut(memo, 16, memo.length - 16) : bytes("");
    }

    // ------------------------------------------------------------------ the hidden deposit (circuit 18)

    /// What the hidden deposit's fixture row names, the rest read from the token.
    struct HiddenIn {
        address t;
        uint256 x; // the depositor's Zether secret (test key)
        bytes32 depositor;
        uint256 balance; // its decrypted acc
        uint64 v;
        bytes32 right; // the note's right pair
        uint64 vub;
        bool compact;
    }

    struct HiddenCall {
        IZetherToken.ZetherMulti m;
        bytes transferProof;
        bytes32 leaf;
        ZetherPoolTypes.ZetherPoolSigma sigma;
        bytes depositProof;
        ZetherPoolTypes.ZetherPoolDelivery delivery; // none
        bytes32 label;
        bytes32 entryRef;
        bytes32 statementHash;
    }

    function _hiddenRow(HiddenIn memory h, bytes32 d) internal view returns (string memory r) {
        IZetherToken.AccountState memory st = IZetherToken(h.t).accountState(_zua(h.depositor));
        (, bytes32 uid) = _separator(h.t);
        bytes32 label = _labelOf(h.t, h.depositor, 1, st.sendCounter);
        r = string.concat(
            "{",
            _f("name", _qs("e2e_hidden")),
            _f("seed", "0"),
            _f("token", _qs(vm.toString(h.t))),
            _f("chainUid", _qs(vm.toString(uid))),
            _f("chainId", vm.toString(block.chainid)),
            _f("mode", _qs(h.compact ? "compact" : "bundle"))
        );
        r = string.concat(
            r,
            _f("x", _qs(vm.toString(bytes32(h.x)))),
            _f("depositor", _qs(vm.toString(h.depositor))),
            _f("accC", _qs(vm.toString(st.accC))),
            _f("accD", _qs(vm.toString(st.accD)))
        );
        r = string.concat(r, _f("accSeq", vm.toString(st.accSeq)), _f("sendCounter", vm.toString(st.sendCounter)));
        r = string.concat(
            r,
            _f("balance", vm.toString(h.balance)),
            _f("v", vm.toString(h.v)),
            _f("wv", vm.toString(h.v)),
            _f("p", _qs(vm.toString(h.right)))
        );
        r = string.concat(
            r,
            _f("beneficiary", _qs(vm.toString(bytes32(0)))),
            _f("fee", "0"),
            _f("validUntilBlock", vm.toString(h.vub))
        );
        r = string.concat(r, _f("hPool", _qs(vm.toString(abi.encode(IZetherPool(h.t).poolSink())))));
        r = string.concat(r, _f("label", _qs(vm.toString(label))));
        r = string.concat(r, _f("leaf", _qs(vm.toString(_leafOf(h.v, label, h.right)))));
        r = string.concat(r, _kv("entryRef", _qs(vm.toString(_entryRefOf(h.t, h.depositor, st.sendCounter)))));
        if (d != 0) r = string.concat(r, ", ", _kv("D", _qs(vm.toString(d))));
        r = string.concat(r, "}");
    }

    function _zua(bytes32 ua) internal pure returns (ZetherTypes.UA) {
        return ZetherTypes.UA.wrap(ua);
    }

    function _entryRefOf(address t, bytes32 from, uint64 counter) internal view returns (bytes32) {
        (, bytes32 uid) = _separator(t);
        return keccak256(abi.encode(TAG_ENTRY, block.chainid, uid, t, from, uint256(counter)));
    }

    /// The hidden deposit proved under the release keys: the fixture, zether-cli's transfer (prepare, the digest `D` from
    /// the library's builder, prove), the deposit proof, Σ link and opening PoK (`release entries`). The caller signs.
    function _proveHidden(HiddenIn memory h) internal returns (HiddenCall memory c) {
        string memory w = "script/ZetherPoolProofs.sol (hidden deposit)";
        _write("entries-fixture.json", _fixture(w, _hiddenRow(h, 0)));
        _run(string.concat("'", zCli, "' pool-entries prepare '", poolDir, "'"), "zether-cli pool-entries prepare");
        string memory x = _read("entries-transfer.json");
        c.m = _transferOf(x.readBytes(".rows[0].statement"), x.readBytes(".rows[0].memo"), h.compact);
        IZetherToken.AccountState memory st = IZetherToken(h.t).accountState(_zua(h.depositor));
        c.label = _labelOf(h.t, h.depositor, 1, st.sendCounter);
        c.leaf = _leafOf(h.v, c.label, h.right);
        c.entryRef = _entryRefOf(h.t, h.depositor, st.sendCounter);
        (bytes32 sh, bytes32 d) =
            th.depositHiddenStatement(_typed(h.t), h.depositor, c.m, c.leaf, c.label, c.delivery, h.vub);
        _write("entries-fixture.json", _fixture(w, _hiddenRow(h, d)));
        _run(string.concat("'", zCli, "' pool-entries prove '", poolDir, "'"), "zether-cli pool-entries prove");
        _release("entries");
        string memory e = _read("entries.json");
        require(keccak256(bytes(e.readString(".srs"))) == keccak256("release"), "entries.json: not the release form");
        require(e.readBytes32(".rows[0].D") == d, "entries.json: another statement digest");
        require(e.readBytes32(".rows[0].leaf") == c.leaf, "entries.json: another leaf");
        require(e.readBytes32(".rows[0].label") == c.label, "entries.json: another label");
        c.m = _transferOf(e.readBytes(".rows[0].statement"), e.readBytes(".rows[0].memo"), h.compact);
        c.transferProof = e.readBytes(".rows[0].transferProof");
        c.sigma.cCp = _g1(e, ".rows[0].cCp");
        c.sigma.a1 = _g1(e, ".rows[0].sigma.a1");
        c.sigma.a2 = _g1(e, ".rows[0].sigma.a2");
        c.sigma.zV = uint256(e.readBytes32(".rows[0].sigma.zV"));
        c.sigma.zS = uint256(e.readBytes32(".rows[0].sigma.zS"));
        c.sigma.zR0 = uint256(e.readBytes32(".rows[0].sigma.zR0"));
        c.sigma.zR1 = uint256(e.readBytes32(".rows[0].sigma.zR1"));
        c.sigma.pok = ZetherPoolTypes.ZetherPoolOpeningPok(
            _g1(e, ".rows[0].sigma.pok.a"),
            uint256(e.readBytes32(".rows[0].sigma.pok.zV")),
            uint256(e.readBytes32(".rows[0].sigma.pok.zR0")),
            uint256(e.readBytes32(".rows[0].sigma.pok.zR1"))
        );
        c.depositProof = e.readBytes(".rows[0].depositProof");
        (sh,) = th.depositHiddenStatement(_typed(h.t), h.depositor, c.m, c.leaf, c.label, c.delivery, h.vub);
        c.statementHash = sh;
    }

    /// What the depositor signs for the hidden deposit `c` (purpose `zether-pool`, before `uaMessage`).
    function _hiddenSigned(address t, HiddenCall memory c) internal view returns (bytes32) {
        (bytes32 sep,) = _separator(t);
        return th.depositHiddenSigned(sep, c.statementHash, c.transferProof, c.sigma, c.depositProof);
    }

    // ------------------------------------------------------------------ the public deposit (no proof)

    /// The typed digest a public deposit's depositor signs (before `uaAuthDigest` / `uaMessage`).
    function _publicDigest(address t, bytes32 depositor, uint64 v, bytes32 right, uint64 nonce, uint64 vub)
        internal
        view
        returns (bytes32)
    {
        ZetherPoolTypes.ZetherPoolDelivery memory none;
        return th.depositPublic(_typed(t), depositor, v, right, bytes16(0), nonce, none, vub);
    }

    // ------------------------------------------------------------------ the public-amount withdraw (circuits 0, 4)

    struct WithdrawIn {
        address t;
        uint8 circuitId; // 0 LINEAGE, 4 CREATOR
        uint32 index;
        bytes32 label;
        uint64 v;
        uint256 rho;
        uint8 leg;
        bytes32 recipient;
        uint64 amount;
        bytes32 relayer;
        uint64 fee;
        uint64 vub;
        // zether-pool L2 Task 36: the association tree (`aspLabels` a JSON array, `null` an excluded position; the note's
        // label at `aspIndex`), the hidden credit's recipient key `yRcpt` (registered) and its auditor copy
        string aspLabels;
        uint32 aspIndex;
        bytes yRcpt;
        bool creditCopy;
    }

    function _withdrawRow(WithdrawIn memory w) internal view returns (string memory r) {
        (, bytes32 uid) = _separator(w.t);
        r = string.concat("{", _f("name", _qs("e2e_withdraw")), _f("seed", "120"));
        r = string.concat(r, _f("circuitId", vm.toString(w.circuitId)), _f("token", _qs(vm.toString(w.t))));
        r = string.concat(r, _f("chainUid", _qs(vm.toString(uid))), _f("chainId", vm.toString(block.chainid)));
        r = string.concat(r, _f("poolId", _qs(vm.toString(bytes32(IZetherPool(w.t).poolId())))));
        r = string.concat(r, _f("index", vm.toString(w.index)), _f("label", _qs(vm.toString(w.label))));
        r = string.concat(r, _f("v", vm.toString(w.v)), _f("rho", vm.toString(w.rho)), _f("leg", vm.toString(w.leg)));
        r = string.concat(r, _f("recipient", _qs(vm.toString(w.recipient))), _f("amount", vm.toString(w.amount)));
        r = string.concat(r, _f("relayer", _qs(vm.toString(w.relayer))), _f("fee", vm.toString(w.fee)));
        r = string.concat(
            r, _f("validUntilBlock", vm.toString(w.vub)), _f("deliveryHash", _qs(vm.toString(bytes32(0))))
        );
        bytes memory ya = IZetherToken(w.t).auditorKey(); // the link's and the credit copy's key, its epoch
        if (ya.length != 0) {
            (uint32 epoch,,,,) = IZetherToken(w.t).auditorState();
            r = string.concat(r, _f("yA", _qs(vm.toString(ya))), _f("keyEpoch", vm.toString(epoch)));
        }
        if (w.yRcpt.length != 0) {
            r = string.concat(r, _f("yRcpt", _qs(vm.toString(w.yRcpt))));
            r = string.concat(r, _f("creditCopy", w.creditCopy ? "true" : "false"));
        }
        if (bytes(w.aspLabels).length != 0) {
            r = string.concat(r, _f("aspLabels", w.aspLabels), _f("aspIndex", vm.toString(w.aspIndex)));
        }
        r = string.concat(r, _kv("leaves", _leaves(w.t)), "}");
    }

    /// The withdraw's fields and proof from a `withdraw-entries.json` text `j` (row 0), `ctx` checked against the
    /// library's builder.
    function _withdrawOf(address t, string memory j)
        internal
        view
        returns (ZetherPoolTypes.ZetherPoolWithdraw memory w, bytes memory proof)
    {
        w = _wOf(j);
        proof = j.readBytes(".rows[0].proof");
        require(
            _withdrawCtx(t, w) == uint256(j.readBytes32(".rows[0].ctx")),
            "withdraw-entries.json: ctx is not the library's"
        );
    }

    /// The public-amount withdraw's fields of row 0 of an entry table's text `j`.
    function _wOf(string memory j) internal pure returns (ZetherPoolTypes.ZetherPoolWithdraw memory w) {
        (w.chainUid, w.root, w.aspRoot, w.nullifier, w.changeLeaf) =
        (
            j.readBytes32(".rows[0].w.chainUid"),
            j.readBytes32(".rows[0].w.root"),
            j.readBytes32(".rows[0].w.aspRoot"),
            j.readBytes32(".rows[0].w.nullifier"),
            j.readBytes32(".rows[0].w.changeLeaf")
        );
        (w.leg, w.recipient, w.amount) =
        (
            uint8(j.readUint(".rows[0].w.leg")),
            j.readBytes32(".rows[0].w.recipient"),
            uint64(j.readUint(".rows[0].w.amount"))
        );
        (w.relayer, w.fee, w.validUntilBlock) =
        (
            j.readBytes32(".rows[0].w.relayer"),
            uint64(j.readUint(".rows[0].w.fee")),
            uint64(j.readUint(".rows[0].w.validUntilBlock"))
        );
    }

    function _hashW(ZetherPoolTypes.ZetherPoolWithdraw memory w) internal pure returns (bytes32) {
        return keccak256(abi.encode(w));
    }

    /// `ctx` of the withdraw `w` on `t` (no delivery, the link off), by the library's builder.
    function _withdrawCtx(address t, ZetherPoolTypes.ZetherPoolWithdraw memory w) internal view returns (uint256) {
        ZetherPoolTypes.ZetherPoolDelivery memory none;
        ZetherPoolTypes.ZetherPoolAuditorLink memory off;
        (bytes32 sep,) = _separator(t);
        return uint256(th.withdrawCtx(sep, w, none, off, false)) % ZetherPoolTypes.R;
    }

    /// The calldata of `mtxPoolWithdraw(w, no delivery, the link off, proof)`.
    function _withdrawCall(ZetherPoolTypes.ZetherPoolWithdraw memory w, bytes memory proof)
        internal
        pure
        returns (bytes memory)
    {
        ZetherPoolTypes.ZetherPoolDelivery memory none;
        ZetherPoolTypes.ZetherPoolAuditorLink memory off;
        return abi.encodeCall(IZetherPool.mtxPoolWithdraw, (w, none, off, proof));
    }

    /// The withdraw proved under the release keys (`release withdraws`); `testDir` non-empty: the same fixture proved
    /// under the test keys there too (the refusal beside the accepted row).
    function _proveWithdraw(WithdrawIn memory w, string memory testDir)
        internal
        returns (ZetherPoolTypes.ZetherPoolWithdraw memory f, bytes memory proof, bytes memory testProof)
    {
        string memory fix = _fixture("script/ZetherPoolProofs.sol (withdraw)", _withdrawRow(w));
        _write("withdraw-fixture.json", fix);
        _release("withdraws");
        string memory j = _read("withdraw-entries.json");
        require(
            keccak256(bytes(j.readString(".rows[0].srs"))) == keccak256("release"), "withdraw: not the release form"
        );
        (f, proof) = _withdrawOf(w.t, j);
        if (bytes(testDir).length != 0) {
            vm.writeFile(string.concat(testDir, "/withdraw-fixture.json"), fix);
            _testForm("withdraws", testDir);
            string memory tj = vm.readFile(string.concat(testDir, "/withdraw-entries.json"));
            require(
                keccak256(bytes(tj.readString(".rows[0].srs"))) == keccak256("test-insecure"),
                "withdraw: not the test form"
            );
            ZetherPoolTypes.ZetherPoolWithdraw memory tf;
            (tf, testProof) = _withdrawOf(w.t, tj);
            require(_hashW(tf) == _hashW(f), "the test-form withdraw differs in its fields");
        }
    }

    // ------------------------------------------------------------------ every withdraw variant (zether-pool L2 Task 36)

    /// A withdraw of any circuit an entry table proves, its calls' arguments: the public-amount form or the hidden one with
    /// its credit and Σ; the auditor link where the circuit has it. No delivery.
    struct WithdrawCall {
        bool hidden;
        bool linked;
        ZetherPoolTypes.ZetherPoolWithdraw w;
        ZetherPoolTypes.ZetherPoolWithdrawHidden h;
        ZetherPoolTypes.ZetherPoolCredit credit;
        ZetherPoolTypes.ZetherPoolCreditSigma sigma;
        ZetherPoolTypes.ZetherPoolAuditorLink link;
        bytes proof;
    }

    /// The entry table of circuit `id` (`zether-pool-vectors release <cmd>`) and its files' stem.
    function _table(uint8 id) internal pure returns (string memory cmd, string memory stem) {
        if (id == 0 || id == 4) return ("withdraws", "withdraw");
        if (id == 1) return ("links", "link");
        if (id == 2) return ("asps", "asp");
        if (id == 6) return ("excludes", "exclude");
        require(id == 8 || id == 9, "no entry table proves this circuit");
        return ("hiddens", "hidden");
    }

    function _pok(string memory j, string memory p)
        internal
        pure
        returns (ZetherPoolTypes.ZetherPoolOpeningPok memory k)
    {
        k.a = _g1(j, string.concat(p, ".pok.a"));
        (k.zV, k.zR0, k.zR1) =
        (
            j.readUint(string.concat(p, ".pok.zV")),
            j.readUint(string.concat(p, ".pok.zR0")),
            j.readUint(string.concat(p, ".pok.zR1"))
        );
    }

    function _linkOf(string memory j) internal pure returns (ZetherPoolTypes.ZetherPoolAuditorLink memory l) {
        string memory p = ".rows[0].link";
        (l.cA, l.dA, l.cCp) =
        (_g1(j, string.concat(p, ".cA")), _g1(j, string.concat(p, ".dA")), _g1(j, string.concat(p, ".cCp")));
        (l.a1, l.a2, l.a3) =
        (_g1(j, string.concat(p, ".a1")), _g1(j, string.concat(p, ".a2")), _g1(j, string.concat(p, ".a3")));
        (l.zL, l.zT, l.zR0, l.zR1) =
        (
            j.readUint(string.concat(p, ".zL")),
            j.readUint(string.concat(p, ".zT")),
            j.readUint(string.concat(p, ".zR0")),
            j.readUint(string.concat(p, ".zR1"))
        );
        l.pok = _pok(j, p);
    }

    function _hiddenOf(string memory j, WithdrawCall memory c) internal pure {
        ZetherPoolTypes.ZetherPoolWithdrawHidden memory h;
        (h.chainUid, h.root, h.aspRoot, h.nullifier, h.changeLeaf) =
        (
            j.readBytes32(".rows[0].w.chainUid"),
            j.readBytes32(".rows[0].w.root"),
            j.readBytes32(".rows[0].w.aspRoot"),
            j.readBytes32(".rows[0].w.nullifier"),
            j.readBytes32(".rows[0].w.changeLeaf")
        );
        (h.recipient, h.wMemo, h.relayer) =
        (j.readBytes32(".rows[0].w.recipient"), j.readBytes32(".rows[0].w.wMemo"), j.readBytes32(".rows[0].w.relayer"));
        (h.fee, h.validUntilBlock) =
        (uint64(j.readUint(".rows[0].w.fee")), uint64(j.readUint(".rows[0].w.validUntilBlock")));
        c.h = h;
        string memory p = ".rows[0].credit";
        c.credit = ZetherPoolTypes.ZetherPoolCredit(
            _g1(j, string.concat(p, ".cW")),
            _g1(j, string.concat(p, ".dW")),
            _g1(j, string.concat(p, ".cWa")),
            _g1(j, string.concat(p, ".dWa")),
            _g1(j, string.concat(p, ".cCpW"))
        );
        p = ".rows[0].sigma";
        ZetherPoolTypes.ZetherPoolCreditSigma memory s;
        (s.a1, s.a2, s.a3, s.a4, s.a5) =
        (
            _g1(j, string.concat(p, ".a1")),
            _g1(j, string.concat(p, ".a2")),
            _g1(j, string.concat(p, ".a3")),
            _g1(j, string.concat(p, ".a4")),
            _g1(j, string.concat(p, ".a5"))
        );
        (s.zW, s.zS, s.zT, s.zR0, s.zR1) =
        (
            j.readUint(string.concat(p, ".zW")),
            j.readUint(string.concat(p, ".zS")),
            j.readUint(string.concat(p, ".zT")),
            j.readUint(string.concat(p, ".zR0")),
            j.readUint(string.concat(p, ".zR1"))
        );
        s.pok = _pok(j, p);
        c.sigma = s;
    }

    /// The withdraw `w` proved under the release keys by its circuit's table (`release <cmd>`), its `ctx` checked
    /// against the library's builder with the row's credit and link.
    function _proveAny(WithdrawIn memory w) internal returns (WithdrawCall memory c) {
        (string memory cmd, string memory stem) = _table(w.circuitId);
        _write(
            string.concat(stem, "-fixture.json"),
            _fixture(string.concat("script/ZetherPoolProofs.sol (", cmd, ")"), _withdrawRow(w))
        );
        _release(cmd);
        string memory j = _read(string.concat(stem, "-entries.json"));
        require(
            keccak256(bytes(j.readString(".rows[0].srs"))) == keccak256("release"), "withdraw: not the release form"
        );
        (c.hidden, c.linked) = (w.circuitId & 8 != 0, w.circuitId & 1 != 0);
        if (c.linked) c.link = _linkOf(j);
        ZetherPoolTypes.ZetherPoolDelivery memory none;
        (bytes32 sep,) = _separator(w.t);
        bytes32 digest;
        if (c.hidden) {
            _hiddenOf(j, c);
            digest = th.withdrawHiddenCtx(sep, c.h, c.credit, none, c.link, c.linked);
        } else {
            c.w = _wOf(j);
            digest = th.withdrawCtx(sep, c.w, none, c.link, c.linked);
        }
        require(
            uint256(digest) % ZetherPoolTypes.R == uint256(j.readBytes32(".rows[0].ctx")),
            "withdraw: ctx is not the library's"
        );
        c.proof = j.readBytes(".rows[0].proof");
    }

    /// The calldata of `c`: `mtxPoolWithdrawHidden` or `mtxPoolWithdraw`, no delivery.
    function _withdrawData(WithdrawCall memory c) internal pure returns (bytes memory) {
        ZetherPoolTypes.ZetherPoolDelivery memory none;
        return c.hidden
            ? abi.encodeCall(IZetherPool.mtxPoolWithdrawHidden, (c.h, c.credit, c.sigma, none, c.link, c.proof))
            : abi.encodeCall(IZetherPool.mtxPoolWithdraw, (c.w, none, c.link, c.proof));
    }

    // ------------------------------------------------------------------ the ragequit (circuits 16, 17)

    struct RagequitIn {
        address t;
        uint8 circuitId; // 16 LINEAGE, 17 CREATOR
        uint32 leafIndex;
        bytes32 label;
        uint64 amount;
        uint256 rho;
        uint64 vub;
    }

    struct RagequitCall {
        bytes32 label;
        uint32 leafIndex;
        uint64 amount;
        bytes32 nullifier;
        uint64 vub;
        bytes proof;
        bytes32 signed; // what the depositor signs (before `uaAuthDigest` / `uaMessage`)
    }

    function _ragequitRow(RagequitIn memory q) internal view returns (string memory r) {
        (, bytes32 uid) = _separator(q.t);
        r = string.concat("{", _f("name", _qs("e2e_ragequit")), _f("seed", "140"));
        r = string.concat(r, _f("circuitId", vm.toString(q.circuitId)), _f("token", _qs(vm.toString(q.t))));
        r = string.concat(r, _f("chainUid", _qs(vm.toString(uid))), _f("chainId", vm.toString(block.chainid)));
        r = string.concat(r, _f("poolId", _qs(vm.toString(bytes32(IZetherPool(q.t).poolId())))));
        r = string.concat(r, _f("leafIndex", vm.toString(q.leafIndex)), _f("label", _qs(vm.toString(q.label))));
        r = string.concat(r, _f("amount", vm.toString(q.amount)), _f("rho", vm.toString(q.rho)));
        r = string.concat(r, _kv("validUntilBlock", vm.toString(q.vub)), "}");
    }

    /// The ragequit proved under the release keys (`release ragequits`), its `ctx` checked against the library's.
    function _proveRagequit(RagequitIn memory q) internal returns (RagequitCall memory c) {
        _write("ragequit-fixture.json", _fixture("script/ZetherPoolProofs.sol (ragequit)", _ragequitRow(q)));
        _release("ragequits");
        string memory j = _read("ragequit-entries.json");
        require(
            keccak256(bytes(j.readString(".rows[0].srs"))) == keccak256("release"), "ragequit: not the release form"
        );
        (c.label, c.leafIndex, c.amount, c.nullifier, c.vub, c.proof) =
        (
            j.readBytes32(".rows[0].label"),
            uint32(j.readUint(".rows[0].leafIndex")),
            uint64(j.readUint(".rows[0].amount")),
            j.readBytes32(".rows[0].nullifier"),
            uint64(j.readUint(".rows[0].validUntilBlock")),
            j.readBytes(".rows[0].proof")
        );
        require(c.label == q.label && c.leafIndex == q.leafIndex && c.amount == q.amount, "ragequit row: other fields");
        (bytes32 sep,) = _separator(q.t);
        (bytes32 sh, bytes32 d) = th.ragequitStatement(_typed(q.t), c.label, c.leafIndex, c.amount, c.nullifier, c.vub);
        require(
            uint256(d) % ZetherPoolTypes.R == uint256(j.readBytes32(".rows[0].ctx")),
            "ragequit: ctx is not the library's"
        );
        c.signed = th.ragequitSigned(sep, sh, c.proof);
    }
}

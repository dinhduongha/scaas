// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {stdJson} from "forge-std/StdJson.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {IPqChat} from "../../src/pqchat/IPqChat.sol";
import {IPqGroupTree} from "../../src/pqgroup/IPqGroupTree.sol";
import {PqChat} from "../../src/pqchat/PqChat.sol";
import {PqChatTypes} from "../../src/pqchat/PqChatTypes.sol";
import {PqChatBase} from "./PqChatBase.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {UACall} from "../ua/UACall.sol";

/// The tree records' typed hashes, as the contract signs them.
contract TreeHasher {
    function sessionHash(IPqChat.PqChatSession calldata s) external pure returns (bytes32) {
        return PqChatTypes.hashSession(s);
    }

    function commit(IPqChat.PqChatCommit calldata c) external pure returns (bytes32) {
        return PqChatTypes.typed(PqChatTypes.hashCommit(c));
    }

    function treeLeave(IPqChat.PqChatTreeLeave calldata l) external pure returns (bytes32) {
        return PqChatTypes.typed(PqChatTypes.hashTreeLeave(l));
    }

    function treeRemove(IPqChat.PqChatTreeRemove calldata r) external pure returns (bytes32) {
        return PqChatTypes.typed(PqChatTypes.hashTreeRemove(r));
    }

    /// A whole list's `ctListHash` (ARCH-POS-0033: `keccak256` of its page hashes).
    function pathList(uint32[] calldata t, bytes32[] calldata h) external pure returns (bytes32) {
        return PqChatTypes.hashPathPages(t, h);
    }

    function pathPages(uint32[] calldata t, bytes32[] calldata h) external pure returns (bytes32[] memory) {
        return PqChatTypes.pathPages(t, h);
    }

    /// One page's `hashStruct(PathList)`.
    function pathPage(uint32[] calldata t, bytes32[] calldata h) external pure returns (bytes32) {
        return PqChatTypes.hashPathList(t, h);
    }

    function pathCt(IPqChat.PathCt calldata c) external pure returns (bytes32) {
        return PqChatTypes.hashPathCt(c);
    }
}

/// What the tree tests share: the world of `tree-secrets/` (its people registered under their ML-DSA-65 keys, their
/// devices' KEM versions, a `PqChat` instance at the vectors' home, as its chain uid), the reading of a step's pieces, and
/// the tree's state read from the clone's storage (namespace `scaas.pqchat.tree`; the views are T3c's). Signatures are the
/// mock verifier's over the same digests. **UNAUDITED.**
abstract contract PqChatTreeWorld is PqChatBase {
    using stdJson for string;

    uint256 internal constant TREE_ROOT = 0x6dbf1a211620db3f6ac9abbc89a5beccc42b16cce14417bf002a104ad4e19c00;
    uint256 internal constant CHAT_SLOT = 0xc7b36804b17476e9a19a6ebc690cd7b9326d322c515fd7dc91373f9bc6dc3000;

    /// A commit step with every piece.
    struct Step {
        IPqChat.PqChatCommit c;
        uint32[] ctTargets;
        bytes32[] ctHashes;
        bytes[] nodeKeys;
        IPqChat.PathCt[] cts;
        IPqChat.Wrap[] wraps;
        bytes32 treeHash;
        bytes32 epochId;
    }

    TreeHasher internal th2;
    PqChat internal vchat; // the vectors' home
    /// The vectors' JSON in this call's memory (1.5 MB: in storage it would not fit a block), opened by `_open`.
    uint256 internal sjAt;
    mapping(string => bytes32) internal person;
    /// The kind of a keyless admin registered by `_keyless` (0: an ML-DSA-65 person or member).
    mapping(bytes32 => uint16) internal kindOf;
    /// An `msig` admin's row in `.signers` (its `versions`, CTR-UA-0074), set by `_keyless`.
    mapping(bytes32 => string) internal signerKey;

    function setUp() public virtual override {
        super.setUp();
        th2 = new TreeHasher();
        _open();
        string[8] memory names = ["A", "B", "C", "D", "E", "F", "G", "H"];
        for (uint256 i; i < names.length; ++i) {
            string memory k = string.concat(".people.", names[i]);
            bytes memory pk = _j().readBytes(string.concat(k, ".publicKey"));
            IUARegistry.UAAttrs memory a;
            bytes32 ua = _register(p, ML, pk, a, _pop(p, ML, pk, a), "");
            assertEq(ua, _j().readBytes32(string.concat(k, ".ua")), names[i]);
            keyOf_[ua] = pk;
            person[names[i]] = ua;
        }
        string[] memory devs = vm.parseJsonKeys(_j(), ".devices");
        for (uint256 i; i < devs.length; ++i) {
            string memory k = string.concat(".devices.", devs[i]);
            bytes32 ua = _j().readBytes32(string.concat(k, ".ua"));
            _setKem(
                ua,
                uint64(_j().readUint(string.concat(k, ".keyId"))),
                _kemOf(_j().readBytes(string.concat(k, ".kemPk")))
            );
        }
        // the vectors' home: an instance's code at their contract address, under their chain uid
        PqChat base = _instance("vectors", bytes32(0));
        address home = _j().readAddress(".scenarios[0].genesis.record.homeChatContract");
        bytes memory code = address(base).code;
        bytes32 uid = _j().readBytes32(".scenarios[0].genesis.record.homeChain");
        assembly ("memory-safe") {
            mstore(add(code, 77), uid) // ChainEnvCode.OFF_CHAIN_UID = 45
        }
        vm.etch(home, code);
        for (uint256 i; i < 2; ++i) {
            vm.store(home, bytes32(CHAT_SLOT + i), vm.load(address(base), bytes32(CHAT_SLOT + i)));
        }
        vchat = PqChat(home);
    }

    /// The table's directory (ARCH-POS-0041): fixtures.json and one file per scenario, scenarios/NN-<slug>.json (the lies,
    /// lies/NNN-<slug>.json, are not read here).
    string internal constant TREE_SECRETS = "../vectors/pqchat/tree-secrets";

    function _open() internal {
        string memory j = _treeSecrets(TREE_SECRETS);
        uint256 at;
        assembly ("memory-safe") {
            at := j
        }
        sjAt = at;
    }

    /// fixtures.json with its `scenarios`, the files in number order: a file whose name is not its number and its row's
    /// slug (a gap, a duplicate number, a renamed row) is refused, as by every reader of the directory
    /// (clients/clientkeys/scripts/tree-secrets-files.mjs, the writer's).
    function _treeSecrets(string memory dir) internal returns (string memory) {
        VmSafe.DirEntry[] memory e = vm.readDir(string.concat(dir, "/scenarios"));
        bytes[] memory rows = new bytes[](e.length);
        uint256 total;
        for (uint256 k; k < e.length; ++k) {
            bytes memory f = _baseName(e[k].path);
            require(f.length > 2, "tree-secrets/scenarios: a file name");
            uint256 i = (uint8(f[0]) - 48) * 10 + uint8(f[1]) - 48;
            require(i < e.length && rows[i].length == 0, "tree-secrets/scenarios: a gap or a duplicate number");
            rows[i] = bytes(vm.readFile(e[k].path));
            string memory want = string.concat(
                i < 10 ? "0" : "", vm.toString(i), "-", _slug(vm.parseJsonString(string(rows[i]), ".name")), ".json"
            );
            require(keccak256(f) == keccak256(bytes(want)), "tree-secrets/scenarios: a file not its row's");
            total += rows[i].length + 1;
        }
        // fixtures.json ends in "}\n": the scenarios go in before its closing brace
        bytes memory fx = bytes(vm.readFile(string.concat(dir, "/fixtures.json")));
        bytes memory head = bytes(',"scenarios":[');
        bytes memory out = new bytes(fx.length - 2 + head.length + total + 1);
        uint256 at = _put(out, 0, fx, fx.length - 2);
        at = _put(out, at, head, head.length);
        for (uint256 i; i < rows.length; ++i) {
            at = _put(out, at, rows[i], rows[i].length);
            out[at++] = i + 1 < rows.length ? bytes1(",") : bytes1("]");
        }
        out[at] = "}";
        return string(out);
    }

    /// Copies the first n bytes of src into out at `at`; the next offset.
    function _put(bytes memory out, uint256 at, bytes memory src, uint256 n) private pure returns (uint256) {
        assembly ("memory-safe") {
            mcopy(add(add(out, 32), at), add(src, 32), n)
        }
        return at + n;
    }

    function _baseName(string memory path) private pure returns (bytes memory f) {
        bytes memory p = bytes(path);
        uint256 s = p.length;
        while (s > 0 && p[s - 1] != "/") --s;
        f = new bytes(p.length - s);
        for (uint256 i; i < f.length; ++i) {
            f[i] = p[s + i];
        }
    }

    /// A row's file-name part: ASCII letters lower-cased, digits kept, every other run of bytes one "-", none at either end.
    function _slug(string memory name) internal pure returns (string memory) {
        bytes memory b = bytes(name);
        bytes memory s = new bytes(b.length);
        uint256 n;
        for (uint256 i; i < b.length; ++i) {
            bytes1 c = b[i];
            if (c >= "A" && c <= "Z") c = bytes1(uint8(c) + 32);
            if ((c >= "a" && c <= "z") || (c >= "0" && c <= "9")) s[n++] = c;
            else if (n > 0 && s[n - 1] != "-") s[n++] = "-";
        }
        if (n > 0 && s[n - 1] == "-") --n;
        assembly ("memory-safe") {
            mstore(s, n)
        }
        return string(s);
    }

    function _j() internal view returns (string memory j) {
        uint256 at = sjAt;
        assembly ("memory-safe") {
            j := at
        }
    }

    function _kemOf(bytes memory pk) internal pure returns (IUARegistry.KemKey memory k) {
        k.scheme = uint8(pk[0]);
        k.mlkemEk = new bytes(1568);
        for (uint256 i; i < 1568; ++i) {
            k.mlkemEk[i] = pk[1 + i];
        }
        bytes32 x;
        assembly ("memory-safe") {
            x := mload(add(pk, 1601))
        }
        k.x25519 = x;
    }

    // ----- reading the vectors -----

    function _sc(uint256 si) internal pure returns (string memory) {
        return string.concat(".scenarios[", vm.toString(si), "]");
    }

    function _has(string memory key) internal view returns (bool) {
        return vm.keyExistsJson(_j(), key);
    }

    function _genesis(uint256 si) internal view returns (IPqChat.PqChatSession memory s, IPqChat.Wrap[] memory w) {
        string memory g = string.concat(_sc(si), ".genesis.record");
        s.creator = _j().readBytes32(string.concat(g, ".creator"));
        s.nonce = uint64(_j().readUint(string.concat(g, ".nonce")));
        s.homeChain = _j().readBytes32(string.concat(g, ".homeChain"));
        s.homeChatContract = _j().readAddress(string.concat(g, ".homeChatContract"));
        s.admins = _j().readBytes32Array(string.concat(g, ".admins"));
        s.members = new IPqChat.MemberKey[](_len(string.concat(g, ".members")));
        for (uint256 i; i < s.members.length; ++i) {
            string memory k = _ix(string.concat(g, ".members"), i);
            s.members[i] = IPqChat.MemberKey(_b32(k, ".ua"), uint64(_u(k, ".keyId")), _b32(k, ".via"));
        }
        s.groupMode = uint8(_j().readUint(string.concat(g, ".groupMode")));
        s.pathRefreshBound = uint32(_j().readUint(string.concat(g, ".pathRefreshBound")));
        s.confirmTag = _j().readBytes32(string.concat(g, ".confirmTag"));
        s.treeLeaves = uint16(_j().readUint(string.concat(g, ".treeLeaves")));
        s.wrapHashes = _j().readBytes32Array(string.concat(g, ".wrapHashes"));
        s.sealedInfo = _j().readBytes(string.concat(g, ".sealedInfo"));
        w = _wrapsAt(string.concat(_sc(si), ".genesis.wraps"));
    }

    function _len(string memory key) internal view returns (uint256 n) {
        while (_has(_ix(key, n))) ++n;
    }

    function _ix(string memory key, uint256 i) internal pure returns (string memory) {
        return string.concat(key, "[", vm.toString(i), "]");
    }

    function _b32(string memory k, string memory f) internal view returns (bytes32) {
        return _j().readBytes32(string.concat(k, f));
    }

    function _u(string memory k, string memory f) internal view returns (uint256) {
        return _j().readUint(string.concat(k, f));
    }

    function _wrapsAt(string memory key) internal view returns (IPqChat.Wrap[] memory w) {
        w = new IPqChat.Wrap[](_len(key));
        for (uint256 i; i < w.length; ++i) {
            string memory k = _ix(key, i);
            w[i].member = _j().readBytes32(string.concat(k, ".member"));
            w[i].keyId = uint64(_j().readUint(string.concat(k, ".keyId")));
            w[i].mlkemCt = _j().readBytes(string.concat(k, ".mlkemCt"));
            w[i].x25519Eph = _j().readBytes32(string.concat(k, ".x25519Eph"));
            w[i].sealedKey = _j().readBytes(string.concat(k, ".sealedKey"));
        }
    }

    function _nSteps(uint256 si) internal view returns (uint256 n) {
        while (_has(string.concat(_sc(si), ".steps[", vm.toString(n), "]"))) ++n;
    }

    function _stepKey(uint256 si, uint256 k) internal pure returns (string memory) {
        return string.concat(_sc(si), ".steps[", vm.toString(k), "]");
    }

    function _isCommit(uint256 si, uint256 k) internal view returns (bool) {
        return _has(string.concat(_stepKey(si, k), ".record"));
    }

    function _step(uint256 si, uint256 k) internal view returns (Step memory st) {
        string memory s = _stepKey(si, k);
        st.c = _record(string.concat(s, ".record"));
        st.treeHash = _j().readBytes32(string.concat(s, ".treeHash"));
        st.epochId = _j().readBytes32(string.concat(s, ".epochId"));
        if (_has(string.concat(s, ".ctTargets[0]"))) {
            uint256[] memory t = _j().readUintArray(string.concat(s, ".ctTargets"));
            st.ctTargets = new uint32[](t.length);
            for (uint256 i; i < t.length; ++i) {
                st.ctTargets[i] = uint32(t[i]);
            }
            st.ctHashes = _j().readBytes32Array(string.concat(s, ".ctHashes"));
            st.nodeKeys = _j().readBytesArray(string.concat(s, ".nodeKeys"));
            st.cts = new IPqChat.PathCt[](t.length);
            for (uint256 i; i < t.length; ++i) {
                string memory k = string.concat(s, ".cts[", vm.toString(i), "]");
                st.cts[i] = IPqChat.PathCt(
                    _j().readBytes(string.concat(k, ".mlkemCt")),
                    _j().readBytes32(string.concat(k, ".x25519Eph")),
                    _j().readBytes(string.concat(k, ".sealedSecret"))
                );
            }
        }
        st.wraps = _wrapsAt(string.concat(s, ".wraps"));
    }

    function _record(string memory r) internal view returns (IPqChat.PqChatCommit memory c) {
        c.sessionId = _j().readBytes32(string.concat(r, ".sessionId"));
        c.author = _j().readBytes32(string.concat(r, ".author"));
        c.nonce = uint64(_j().readUint(string.concat(r, ".nonce")));
        c.epoch = uint64(_j().readUint(string.concat(r, ".epoch")));
        c.parentEpochId = _j().readBytes32(string.concat(r, ".parentEpochId"));
        c.treeId = _j().readBytes32(string.concat(r, ".treeId"));
        c.parentTreeHash = _j().readBytes32(string.concat(r, ".parentTreeHash"));
        c.leaf = uint32(_j().readUint(string.concat(r, ".leaf")));
        c.keyId = uint64(_j().readUint(string.concat(r, ".keyId")));
        c.leaves = uint32(_j().readUint(string.concat(r, ".leaves")));
        c.admins = _j().readBytes32Array(string.concat(r, ".admins"));
        c.removes = new IPqGroupTree.TreeRemove[](_len(string.concat(r, ".removes")));
        for (uint256 i; i < c.removes.length; ++i) {
            string memory k = _ix(string.concat(r, ".removes"), i);
            c.removes[i] = IPqGroupTree.TreeRemove(uint32(_u(k, ".leaf")), _b32(k, ".ua"), uint64(_u(k, ".keyId")));
        }
        c.adds = new IPqGroupTree.TreeAdd[](_len(string.concat(r, ".adds")));
        for (uint256 i; i < c.adds.length; ++i) {
            string memory k = _ix(string.concat(r, ".adds"), i);
            c.adds[i] = IPqGroupTree.TreeAdd(
                uint32(_u(k, ".leaf")), _b32(k, ".ua"), uint64(_u(k, ".keyId")), _b32(k, ".via"), _b32(k, ".kemHash")
            );
        }
        c.wrapHashes = _j().readBytes32Array(string.concat(r, ".wrapHashes"));
        c.nodeKeyHashes = _j().readBytes32Array(string.concat(r, ".nodeKeyHashes"));
        c.ctCount = uint32(_j().readUint(string.concat(r, ".ctCount")));
        c.ctListHash = _j().readBytes32(string.concat(r, ".ctListHash"));
        c.treeHash = _j().readBytes32(string.concat(r, ".treeHash"));
        c.sealedInfo = _j().readBytes(string.concat(r, ".sealedInfo"));
        c.pathless = _j().readBool(string.concat(r, ".pathless"));
        c.confirmTag = _j().readBytes32(string.concat(r, ".confirmTag"));
    }

    /// A `treeLeave` or `treeRemove` step, landed.
    function _landGone(PqChat c, uint256 si, uint256 k) internal {
        string memory g = string.concat(_stepKey(si, k), ".gone");
        string memory r = string.concat(g, ".record");
        bytes32 sid = _j().readBytes32(string.concat(r, ".sessionId"));
        bytes32 head = _head(c, sid);
        if (keccak256(bytes(_j().readString(string.concat(g, ".struct")))) == keccak256("PqChatTreeLeave")) {
            IPqChat.PqChatTreeLeave memory l = _leaveRec(r);
            uint256 n0 = c.leaveCount(head);
            c.treeLeave(l, _sigBy(l.member, th2.treeLeave(l)));
            (uint256 kind,) = _gone(c, sid, l.member);
            assertEq(kind, 1, string.concat(_stepKey(si, k), ": the leaver gone"));
            assertEq(c.leaveCount(head), n0 + 1, "the record under the head");
        } else {
            IPqChat.PqChatTreeRemove memory x = _removeRec(r);
            uint256 n0 = c.removalCount(head);
            c.treeRemove(
                x,
                kindOf[x.admin] == UAKinds.MSIG
                    ? _msigSig(string.concat(g, ".sig"), x.admin, th2.treeRemove(x))
                    : _sigBy(x.admin, th2.treeRemove(x))
            );
            for (uint256 i; i < x.members.length; ++i) {
                (uint256 kind,) = _gone(c, sid, x.members[i]);
                assertEq(kind, 2, string.concat(_stepKey(si, k), ": a removed UA gone"));
            }
            assertEq(c.removalCount(head), n0 + 1, "the record under the head");
        }
    }

    function _leaveRec(string memory r) internal view returns (IPqChat.PqChatTreeLeave memory l) {
        (l.sessionId, l.treeId, l.epochId) = (_b32(r, ".sessionId"), _b32(r, ".treeId"), _b32(r, ".epochId"));
        (l.member, l.nonce) = (_b32(r, ".member"), uint64(_u(r, ".nonce")));
    }

    function _removeRec(string memory r) internal view returns (IPqChat.PqChatTreeRemove memory x) {
        (x.sessionId, x.treeId, x.epochId) = (_b32(r, ".sessionId"), _b32(r, ".treeId"), _b32(r, ".epochId"));
        (x.nonce, x.nextEpoch, x.admin) = (uint64(_u(r, ".nonce")), uint64(_u(r, ".nextEpoch")), _b32(r, ".admin"));
        x.members = _j().readBytes32Array(string.concat(r, ".members"));
    }

    /// `ua`'s signature over `digest` in the mock verifier's form by its kind: an ML-DSA-65 person or member, the WebAuthn
    /// admin, or the `msig` admin by every slot of its structure.
    function _sigBy(bytes32 ua, bytes32 digest) internal view returns (IUARegistry.UASig memory s) {
        uint16 kind = kindOf[ua];
        if (kind == 0) return _sig(ua, digest);
        if (kind != UAKinds.MSIG) {
            s.signature = _sig(keyOf_[ua], UAKinds.uaMessage(kind, UAKinds.PURPOSE_PQCHAT, digest));
            return s;
        }
        s.members = _slots(ua, keyOf_[ua], UAKinds.PURPOSE_PQCHAT, digest);
    }

    /// The member signatures of the `msig` `ua` (structure `d`) over `purpose` and `digest`: its first slots up to its threshold
    /// (a `MemberSig` past it fails), an ML-DSA-65 member by its key, an `msig` member (world 22's X over N) by its own first
    /// slots up to its threshold at its registration structure (version 0, an empty tag).
    function _slots(bytes32 ua, bytes memory d, bytes32 purpose, bytes32 digest)
        internal
        view
        returns (IUARegistry.MemberSig[] memory sigs)
    {
        bytes32 md = _memberDigest(ua, purpose, digest);
        uint16[] memory x = _toThreshold(d);
        sigs = new IUARegistry.MemberSig[](x.length);
        for (uint256 i; i < x.length; ++i) {
            bytes32 id = _slotId(d, i);
            sigs[i] = _slotKind(d, i) == UAKinds.MSIG
                ? IUARegistry.MemberSig(uint16(i), _innerSigs(id, keyOf_[id], _toThreshold(keyOf_[id]), md), "")
                : IUARegistry.MemberSig(
                    uint16(i),
                    new IUARegistry.InnerSig[](0),
                    _sig(keyOf_[id], UAKinds.uaMessage(ML, UAKinds.PURPOSE_MEMBER, md))
                );
        }
    }

    /// Slots 0, 1, ... of the structure `d` until their weights reach its threshold.
    function _toThreshold(bytes memory d) internal pure returns (uint16[] memory x) {
        (uint256 t, uint256 m) = (_u16(d, 0), _u16(d, 2));
        (uint256 n, uint256 acc) = (0, 0);
        for (; n < m && acc < t; ++n) {
            acc += _u16(d, 4 + 36 * n + 34);
        }
        x = new uint16[](n);
        for (uint256 i; i < n; ++i) {
            x[i] = uint16(i);
        }
    }

    /// The slots `x` of the `msig` member `id` (its structure `di`, ML-DSA-65 members) under the outer `member_digest` `md`:
    /// each signs `memberDigest(id, uaMessage(MSIG, PURPOSE_MEMBER, md))` under `member` (the registry's `_memberOk`).
    function _innerSigs(bytes32 id, bytes memory di, uint16[] memory x, bytes32 md)
        internal
        view
        returns (IUARegistry.InnerSig[] memory l)
    {
        bytes32 inner = UAKinds.memberDigest(id, UAKinds.uaMessage(UAKinds.MSIG, UAKinds.PURPOSE_MEMBER, md));
        l = new IUARegistry.InnerSig[](x.length);
        for (uint256 j; j < x.length; ++j) {
            l[j] = IUARegistry.InnerSig(
                x[j], _sig(keyOf_[_slotId(di, x[j])], UAKinds.uaMessage(ML, UAKinds.PURPOSE_MEMBER, inner))
            );
        }
    }

    function _u16(bytes memory d, uint256 o) internal pure returns (uint256) {
        return uint16(bytes2(abi.encodePacked(d[o], d[o + 1])));
    }

    function _slotKind(bytes memory d, uint256 s) internal pure returns (uint16) {
        return uint16(_u16(d, 4 + 36 * s));
    }

    // ----- C-4 of the re-review of 2026-11-25 (the contract part): the worlds of this round's rules, on the contract -----

    /// The keyless admins of `tree-secrets/` (`signers`, kinds 0x0120 and 0x0100, beside their two ML-DSA-65 members):
    /// registered here under their vector key data, so their UA ids are the vectors'; each signs by the mock verifier's form
    /// (`_sigBy`).
    function _keyless() internal {
        uint256 n = _len(".signers");
        for (uint256 i; i < n; ++i) {
            string memory k = _ix(".signers", i);
            bytes32 ua = _b32(k, ".ua");
            uint16 kind = uint16(_u(k, ".kind"));
            bytes memory d = _j().readBytes(string.concat(k, ".keyData"));
            if (kind == ML && keyOf_[ua].length == 0) {
                IUARegistry.UAAttrs memory a;
                assertEq(_register(p, ML, d, a, _pop(p, ML, d, a), ""), ua, "a member of the msig");
                keyOf_[ua] = d;
            } else if (kind == UAKinds.WEBAUTHN_P256) {
                IUARegistry.UAAttrs memory a;
                assertEq(_register(p, kind, d, a, _pop(p, kind, d, a), ""), ua, "the WebAuthn admin");
                (keyOf_[ua], kindOf[ua]) = (d, kind);
            }
        }
        for (uint256 i; i < n; ++i) {
            string memory k = _ix(".signers", i);
            if (uint16(_u(k, ".kind")) != UAKinds.MSIG) continue;
            bytes32 ua = _b32(k, ".ua");
            bytes memory d = _j().readBytes(string.concat(k, ".keyData"));
            // PQ-eligible (two ML-DSA-65 members): registered by its members' PoP over the registration digest
            IUARegistry.MemberSig[] memory pop = _slots(ua, d, UAKinds.PURPOSE_POP_V2, _regDigest(ua, UAKinds.MSIG));
            assertEq(UACall.register(p, UAKinds.MSIG, d, _none(), abi.encode(pop), ""), ua, "the msig admin");
            (keyOf_[ua], kindOf[ua], signerKey[ua]) = (d, UAKinds.MSIG, k);
        }
    }

    /// An `msig` admin's signature as the vector `sig` (`{signature, members}`) gives it: its version tag as it is, the
    /// slots its `MemberSig[]` names re-signed in the mock verifier's form over the structure of that version. The `msig` is
    /// first updated on the test registry up to the tag's version (A-2 of the Fable fix check, worlds 17 and 21).
    function _msigSig(string memory key, bytes32 ua, bytes32 digest) internal returns (IUARegistry.UASig memory s) {
        s.signature = _j().readBytes(string.concat(key, ".signature"));
        uint64 v = s.signature.length == 0 ? 0 : uint64(bytes8(s.signature));
        _updateTo(ua, v);
        uint16[] memory named = _named(string.concat(key, ".members"));
        bytes memory d = _structureAt(ua, v);
        bytes32 md = _memberDigest(ua, UAKinds.PURPOSE_PQCHAT, digest);
        s.members = new IUARegistry.MemberSig[](named.length);
        for (uint256 i; i < named.length; ++i) {
            uint16 x = named[i];
            s.members[i] = _slotKind(d, x) == UAKinds.MSIG
                ? _nestedSig(string.concat(key, ".members"), i, x, _slotId(d, x), md)
                : IUARegistry.MemberSig(
                    x,
                    new IUARegistry.InnerSig[](0),
                    _sig(keyOf_[_slotId(d, x)], UAKinds.uaMessage(ML, UAKinds.PURPOSE_MEMBER, md))
                );
        }
    }

    /// Element `i` of a vector `MemberSig[]` whose slot `x` is the `msig` member `id` (world 22): its version tag and its
    /// inner slots as the vector names them, re-signed over the member's structure at that version, which the test registry
    /// first reaches by `_updateTo`.
    function _nestedSig(string memory key, uint256 i, uint16 x, bytes32 id, bytes32 md)
        internal
        returns (IUARegistry.MemberSig memory s)
    {
        bytes memory e = _j().readBytes(key);
        uint256 el = _w(e, 0) + 32 + _w(e, _w(e, 0) + 32 + 32 * i); // the element's head
        uint256 tag = el + _w(e, el + 64);
        s.sig = new bytes(_w(e, tag));
        for (uint256 b; b < s.sig.length; ++b) {
            s.sig[b] = e[tag + 32 + b];
        }
        uint64 v = s.sig.length == 0 ? 0 : uint64(bytes8(s.sig));
        _updateTo(id, v);
        uint256 arr = el + _w(e, el + 32); // InnerSig[]: its length, then offsets from the word after it
        uint16[] memory ix = new uint16[](_w(e, arr));
        for (uint256 j; j < ix.length; ++j) {
            ix[j] = uint16(_w(e, arr + 32 + _w(e, arr + 32 + 32 * j)));
        }
        s.index = x;
        s.members = _innerSigs(id, _structureAt(id, v), ix, md);
    }

    /// The slot indexes of a vector `abi.encode(MemberSig[])` (each element's first word; read by offset, the decoder of
    /// a nested struct array does not fit this contract's stack).
    function _named(string memory key) internal view returns (uint16[] memory x) {
        bytes memory e = _j().readBytes(key);
        uint256 base = _w(e, 0) + 32;
        x = new uint16[](_w(e, base - 32));
        for (uint256 i; i < x.length; ++i) {
            x[i] = uint16(_w(e, base + _w(e, base + 32 * i)));
        }
    }

    function _w(bytes memory e, uint256 o) internal pure returns (uint256 v) {
        assembly ("memory-safe") {
            v := mload(add(add(e, 32), o))
        }
    }

    /// The structure bytes of `ua` at `v`: the registration's at 0, else the vector row `versions[v - 1].msig`.
    function _structureAt(bytes32 ua, uint64 v) internal view returns (bytes memory) {
        if (v == 0) return keyOf_[ua];
        string memory k = string.concat(signerKey[ua], ".versions[", vm.toString(v - 1), "]");
        assertEq(_u(k, ".version"), v, "the versions row");
        return _j().readBytes(string.concat(k, ".msig"));
    }

    /// `updateMsig` of `ua` on the test registry to each vector version up to `v`, signed by every slot of the stored
    /// structure; each appended slot accepts.
    function _updateTo(bytes32 ua, uint64 v) internal {
        (uint64 cur,,) = p.msigStateOf(ua);
        for (; cur < v; ++cur) {
            _updateOne(ua, cur);
        }
        (cur,,) = p.msigStateOf(ua);
        assertEq(cur, v, "the msig at the tag's version");
    }

    function _updateOne(bytes32 ua, uint64 cur) internal {
        bytes memory od = _structureAt(ua, cur);
        IUARegistry.MsigStructure memory st = UACall.structure(_structureAt(ua, cur + 1));
        uint256 en = _u(string.concat(signerKey[ua], ".versions[", vm.toString(cur), "]"), ".enabled");
        bytes32 typed = UAKinds.msigUpdateDigest(ua, chainUidA, address(p), cur + 1, st, en, uint64(block.number));
        _send(ua, cur + 1, st, en, _slots(ua, od, UAKinds.PURPOSE_MSIG_UPDATE, typed));
        _acceptFrom(ua, st, (od.length - 4) / 36);
    }

    function _send(
        bytes32 ua,
        uint64 v,
        IUARegistry.MsigStructure memory st,
        uint256 en,
        IUARegistry.MemberSig[] memory q
    ) internal {
        p.updateMsig(ua, v, st, en, uint64(block.number), q, chainUidA);
    }

    /// Slots `from` on of `ua`'s structure `st` accept (the slots an update appended).
    function _acceptFrom(bytes32 ua, IUARegistry.MsigStructure memory st, uint256 from) internal {
        for (uint256 i = from; i < st.members.length; ++i) {
            bytes32 id = st.members[i].id;
            bytes memory sig = _sig(keyOf_[id], UAKinds.uaMessage(ML, UAKinds.PURPOSE_MEMBER, _membershipMd(ua, id)));
            p.acceptMembership(ua, IUARegistry.MemberSig(uint16(i), new IUARegistry.InnerSig[](0), sig));
        }
    }

    /// Slot `s`'s member id of an `msig` structure (`_msigKey`: threshold, count, then per slot kind, id, weight).
    function _slotId(bytes memory d, uint256 s) internal pure returns (bytes32 id) {
        uint256 o = 4 + s * 36 + 2;
        assembly ("memory-safe") {
            id := mload(add(add(d, 32), o))
        }
    }

    // ----- landing -----

    function _signC(IPqChat.PqChatCommit memory c) internal view returns (IUARegistry.UASig memory) {
        return _sig(c.author, th2.commit(c));
    }

    /// ARCH-POS-0033: the page hashes of a whole list, computed here (no call: `vm.expectRevert` names the next call).
    function _pages(uint32[] memory t, bytes32[] memory h) internal pure returns (bytes32[] memory p) {
        uint256 per = PqChatTypes.PATH_PAGE;
        p = new bytes32[]((t.length + per - 1) / per);
        for (uint256 k; k < p.length; ++k) {
            (uint32[] memory ts, bytes32[] memory hs) = _page(t, h, k);
            p[k] = keccak256(
                abi.encode(
                    PqChatTypes.PATH_LIST_TYPEHASH, keccak256(abi.encodePacked(ts)), keccak256(abi.encodePacked(hs))
                )
            );
        }
    }

    /// Page `k` of a list: the entries `k * PATH_PAGE..`.
    function _page(uint32[] memory t, bytes32[] memory h, uint256 k)
        internal
        pure
        returns (uint32[] memory ts, bytes32[] memory hs)
    {
        uint256 a = k * PqChatTypes.PATH_PAGE;
        uint256 b = a + PqChatTypes.PATH_PAGE < t.length ? a + PqChatTypes.PATH_PAGE : t.length;
        (ts, hs) = (new uint32[](b - a), new bytes32[](b - a));
        for (uint256 i; i < b - a; ++i) {
            (ts[i], hs[i]) = (t[a + i], h[a + i]);
        }
    }

    /// A whole list sent page by page, in order.
    function _addList(PqChat c, bytes32 eid, uint32[] memory t, bytes32[] memory h) internal {
        bytes32[] memory p = _pages(t, h);
        for (uint256 k; k < p.length; ++k) {
            (uint32[] memory ts, bytes32[] memory hs) = _page(t, h, k);
            c.addPathList(eid, uint32(k), p, ts, hs);
        }
    }

    function _commitAll(PqChat c, Step memory st) internal returns (bytes32) {
        return c.commit(st.c, st.ctTargets, st.ctHashes, st.nodeKeys, st.cts, st.wraps, _signC(st.c));
    }

    function _commitAlone(PqChat c, Step memory st) internal returns (bytes32) {
        return c.commit(
            st.c,
            new uint32[](0),
            new bytes32[](0),
            new bytes[](0),
            new IPqChat.PathCt[](0),
            new IPqChat.Wrap[](0),
            _signC(st.c)
        );
    }

    // ----- the tree's state (namespace `scaas.pqchat.tree`) -----

    function _t(bytes32 sid) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(sid, TREE_ROOT)));
    }

    function _m(bytes32 key, uint256 slot) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(key, slot)));
    }

    function _at(PqChat c, uint256 slot) internal view returns (uint256) {
        return uint256(vm.load(address(c), bytes32(slot)));
    }

    /// `used`, `leaves`, `owed`.
    function _sizes(PqChat c, bytes32 sid) internal view returns (uint256 used, uint256 leaves, uint256 owed) {
        uint256 w = _at(c, _t(sid) + 3);
        (used, leaves, owed) = (w & 0xffffffff, w >> 32 & 0xffffffff, w >> 64 & 0xffffffff);
    }

    function _root(PqChat c, bytes32 sid) internal view returns (bytes32) {
        (, uint256 leaves,) = _sizes(c, sid);
        return bytes32(_at(c, _m(bytes32(leaves - 1), _t(sid) + 5)));
    }

    function _head(PqChat c, bytes32 sid) internal view returns (bytes32) {
        return bytes32(_at(c, _t(sid) + 2));
    }

    /// `goneOf`: (kind, epoch).
    function _gone(PqChat c, bytes32 sid, bytes32 ua) internal view returns (uint256 kind, uint256 epoch) {
        uint256 w = _at(c, _m(ua, _t(sid) + 8));
        (kind, epoch) = (w & 0xff, w >> 8 & 0xffffffffffffffff);
    }

    /// `goneOwnKeyOf` / `goneKeyOf`: (set, joinEpoch, endEpoch).
    function _goneOwnKey(PqChat c, bytes32 sid, bytes32 ua, bytes32 kemHash)
        internal
        view
        returns (bool, uint256, uint256)
    {
        return _gk(_at(c, _m(kemHash, _m(ua, _t(sid) + 9))));
    }

    function _goneKey(PqChat c, bytes32 sid, bytes32 kemHash) internal view returns (bool, uint256, uint256) {
        return _gk(_at(c, _m(kemHash, _t(sid) + 10)));
    }

    function _gk(uint256 w) internal pure returns (bool, uint256, uint256) {
        return (w >> 128 & 1 == 1, w & 0xffffffffffffffff, w >> 64 & 0xffffffffffffffff);
    }

    function _liveCount(PqChat c, bytes32 sid, bytes32 ua) internal view returns (uint256) {
        return _at(c, _m(ua, _t(sid) + 6)) & 0xffffffff;
    }
}

/// CTR-CHAT-0027 (plan 2026-11-23-pqchat-treekem T3b): every commit scenario of `tree-secrets/` landed on chain from its
/// vector rows, its signed records, pieces and `treeLeave` / `treeRemove` steps, each completion's stored root equal to the
/// row's `treeHash`; whole in one transaction, and chunked through the piece entries by a third party in another order.
/// **UNAUDITED.**
contract PqChatTreeScenarioTest is PqChatTreeWorld {
    /// Lands scenario `si`. `chunked`: each commit's record alone by a third party, then by it the node keys, the list, the
    /// wraps and the ciphertexts one by one from the last to the first; the epoch completes only with the last piece.
    function _run(uint256 si, bool chunked) internal {
        _open();
        (IPqChat.PqChatSession memory s, IPqChat.Wrap[] memory w) = _genesis(si);
        bytes32 sid = vchat.createSession(s, w, _sig(s.creator, h.session(s)));
        assertTrue(vchat.epochComplete(sid));
        uint256 n = _nSteps(si);
        for (uint256 k; k < n; ++k) {
            if (!_isCommit(si, k)) {
                _landGone(vchat, si, k);
                continue;
            }
            Step memory st = _step(si, k);
            assertEq(_root(vchat, sid), st.c.parentTreeHash, "parentTreeHash is the stored root");
            bytes32 eid;
            if (!chunked) {
                eid = _commitAll(vchat, st);
            } else {
                vm.prank(STRANGER);
                eid = _commitAlone(vchat, st);
                bool none = st.c.ctCount == 0 && st.wraps.length == 0;
                assertEq(vchat.epochComplete(eid), none, "complete before its pieces");
                vm.startPrank(STRANGER);
                if (st.nodeKeys.length != 0) vchat.addPathKeys(eid, st.nodeKeys);
                if (st.ctTargets.length != 0) _addList(vchat, eid, st.ctTargets, st.ctHashes);
                if (st.wraps.length != 0) vchat.addWraps(eid, 0, st.wraps);
                for (uint256 j = st.cts.length; j > 0; --j) {
                    assertFalse(vchat.epochComplete(eid));
                    IPqChat.PathCt[] memory one = new IPqChat.PathCt[](1);
                    one[0] = st.cts[j - 1];
                    vchat.addPath(eid, uint32(j - 1), one);
                }
                vm.stopPrank();
            }
            assertEq(eid, st.epochId, "epochId");
            assertTrue(vchat.epochComplete(eid), "complete");
            assertEq(_head(vchat, sid), eid, "head");
            assertEq(_root(vchat, sid), st.treeHash, string.concat(_stepKey(si, k), " treeHash"));
        }
    }

    /// The tree records' typehashes (`*TypehashIsPinned`) against `tree.json`, and the empty list's hash (codex-r2-14).
    function test_treeRecordTypehashesArePinned() public view {
        string memory tj = vm.readFile("../vectors/pqchat/tree.json");
        string[8] memory names = [
            "PqChatCommit",
            "TreeAdd",
            "TreeRemove",
            "PathList",
            "PathCt",
            "PqChatTreeLeave",
            "PqChatTreeRemove",
            "TreeGenesis"
        ];
        bytes32[8] memory got = [
            PqChatTypes.COMMIT_TYPEHASH,
            PqChatTypes.TREE_ADD_TYPEHASH,
            PqChatTypes.TREE_REMOVE_TYPEHASH,
            PqChatTypes.PATH_LIST_TYPEHASH,
            PqChatTypes.PATH_CT_TYPEHASH,
            PqChatTypes.TREE_LEAVE_RECORD_TYPEHASH,
            PqChatTypes.TREE_REMOVE_RECORD_TYPEHASH,
            PqChatTypes.TREE_GENESIS_TYPEHASH
        ];
        for (uint256 i; i < 8; ++i) {
            assertEq(got[i], vm.parseJsonBytes32(tj, string.concat(".typehashes.", names[i], ".hash")), names[i]);
        }
        // the path-less delta (C42, C43; C41 for the genesis): PqChatCommit 0xce1e681e…23fd4d -> 0x871e8239…d62a01 (`bool
        // pathless`, `bytes32 confirmTag` after `sealedInfo`); TreeGenesis 0xb3b1ba63…e7337d -> 0xbdb75e71…fdc0ae
        // (`uint32 pathRefreshBound` after `groupMode`); ARCH-POS-0033 (owner 2026-11-30, `uint16 treeLeaves` last, as the
        // session record): TreeGenesis -> 0x4ee8ba22…2d96b6
        assertEq(PqChatTypes.COMMIT_TYPEHASH, 0x871e8239f743e42defe7cdfeaeefb9df9dc72f76b294214408868ef0e6d62a01);
        assertEq(PqChatTypes.TREE_GENESIS_TYPEHASH, 0x4ee8ba22457cf9e0b376bd3cac1b5b0b19b0f0d0bb770cde17eb48eba52d96b6);
        bytes32 empty = th2.pathList(new uint32[](0), new bytes32[](0));
        assertEq(empty, vm.parseJsonBytes32(tj, ".digests.emptyPathList"));
        // ARCH-POS-0033: `ctListHash` = keccak256 of the page hashes; the empty list's 0x314f8c45…f605da -> keccak256("")
        _pagedListIsTheVectors(tj);
        assertEq(
            empty, 0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470, "PqChatTree.EMPTY_PATH_LIST"
        );
    }

    /// `tree.json`'s `digests.pagedList` (300 entries: pages of 128, 128, 44): its page hashes and `ctListHash`.
    function _pagedListIsTheVectors(string memory tj) internal view {
        uint256[] memory tu = vm.parseJsonUintArray(tj, ".digests.pagedList.ctTargets");
        bytes32[] memory h = vm.parseJsonBytes32Array(tj, ".digests.pagedList.ctHashes");
        uint32[] memory t = new uint32[](tu.length);
        for (uint256 i; i < t.length; ++i) {
            t[i] = uint32(tu[i]);
        }
        assertEq(vm.parseJsonUint(tj, ".digests.pagedList.pathPage"), PqChatTypes.PATH_PAGE, "PATH_PAGE");
        bytes32[] memory want = vm.parseJsonBytes32Array(tj, ".digests.pagedList.pageHashes");
        assertEq(want.length, 3, "three pages");
        assertEq(th2.pathPages(t, h), want, "the page hashes");
        assertEq(_pages(t, h), want, "the tests' page hashes");
        assertEq(th2.pathList(t, h), vm.parseJsonBytes32(tj, ".digests.pagedList.ctListHash"), "ctListHash");
    }

    function test_scenario_main() public {
        _run(0, false);
    }

    function test_scenario_main_chunked() public {
        _run(0, true);
    }

    function test_scenario_joiner() public {
        _run(1, false);
    }

    function test_scenario_heal() public {
        _run(2, true);
    }

    function test_scenario_behind() public {
        _run(3, false);
    }

    function test_scenario_gap() public {
        _run(4, false);
    }

    function test_scenario_gapControl() public {
        _run(5, true);
    }

    function test_scenario_retired() public {
        _run(6, false);
    }

    function test_scenario_retired_chunked() public {
        _run(6, true);
    }

    function test_scenario_foreign() public {
        _run(7, false);
    }

    function test_scenario_emptyPath() public {
        _run(8, false);
    }

    function test_scenario_emptyPathForeign() public {
        _run(9, true);
    }

    function test_scenario_adminGap() public {
        _run(10, false);
    }

    // C-4 of the re-review of 2026-11-25 (the contract part): worlds 11 to 16, this round's rules, played whole; each exit
    // step's UAs gone with its kind and its record under the head (`_landGone`)

    /// The keyless admins' exits (an `msig`'s and a WebAuthn admin's `treeRemove`, an ancestor two below the head, a
    /// removal of a keyless admin and of its own signer, a removal and its signer's leave on one head).
    function test_scenario_exits() public {
        _open();
        _keyless();
        _run(11, false);
    }

    function test_scenario_smallOrder() public {
        _run(12, false);
    }

    function test_scenario_small() public {
        _run(13, true);
    }

    function test_scenario_pinExit() public {
        _run(14, false);
    }

    function test_scenario_returned() public {
        _run(15, false);
    }

    // A-2 of the Fable fix check (2026-11-26): worlds 17 to 21, and the world count pinned. 17 and 21 sign `treeRemove` by
    // the updated `msig` N with its version tag (`_msigSig` updates it on the test registry first); 18 and 19 have no step
    // (their genesis lands); 20 is commits alone.

    /// The number of worlds in `tree-secrets/` (its scenario files), each played by a test here: a new world is red until it is played and
    /// this constant moves. The merge with branch `review-fix4-client` (its nested-msig world 22) moved it 22 -> 23; the
    /// path-less delta's eight worlds (23 to 30) 23 -> 31; the faults world's control (26, aef1b9647) 31 -> 32.
    uint256 internal constant WORLDS = 32;

    function treeSecretsAt(string memory dir) external returns (string memory) {
        return _treeSecrets(dir);
    }

    /// ARCH-POS-0041: the forge reader refuses a gap, a duplicate number and a renamed row, one change at a time after the
    /// control (a directory laid out under cache/test-fixtures).
    function test_treeSecrets_layoutRefusals() public {
        string memory d = "cache/test-fixtures/tree-secrets-layout";
        _lay(d, "00-a.json", "a", "01-b.json", "b");
        assertEq(vm.parseJsonString(this.treeSecretsAt(d), ".scenarios[1].name"), "b", "the control");
        _lay(d, "00-a.json", "a", "02-b.json", "b");
        vm.expectRevert(bytes("tree-secrets/scenarios: a gap or a duplicate number"));
        this.treeSecretsAt(d);
        _lay(d, "00-a.json", "a", "00-b.json", "b");
        vm.expectRevert(bytes("tree-secrets/scenarios: a gap or a duplicate number"));
        this.treeSecretsAt(d);
        _lay(d, "00-a.json", "a", "01-b.json", "c");
        vm.expectRevert(bytes("tree-secrets/scenarios: a file not its row's"));
        this.treeSecretsAt(d);
        vm.removeDir(d, true);
    }

    function _lay(string memory d, string memory f0, string memory n0, string memory f1, string memory n1) private {
        if (vm.exists(d)) vm.removeDir(d, true);
        vm.createDir(string.concat(d, "/scenarios"), true);
        vm.writeFile(string.concat(d, "/fixtures.json"), '{"x": 1}\n');
        vm.writeFile(string.concat(d, "/scenarios/", f0), string.concat('{"name": "', n0, '"}'));
        vm.writeFile(string.concat(d, "/scenarios/", f1), string.concat('{"name": "', n1, '"}'));
    }

    function test_scenario_worldCount() public {
        _open();
        assertEq(
            vm.readDir(string.concat(TREE_SECRETS, "/scenarios")).length,
            WORLDS,
            "every world of tree-secrets/ is played"
        );
        assertEq(_len(".scenarios"), WORLDS, "every world read");
        assertFalse(_has(_ix(".scenarios", WORLDS)));
    }

    function test_scenario_msigUpdated() public {
        _open();
        _keyless();
        _run(17, false);
        (uint64 v,,) = p.msigStateOf(_b32(_stepKey(17, 1), ".gone.record.admin"));
        assertEq(v, 1, "the remove's tag named version 1");
    }

    function test_scenario_genesis() public {
        _run(18, false);
    }

    function test_scenario_backlog() public {
        _run(19, false);
    }

    function test_scenario_flagClear() public {
        _run(20, true);
    }

    /// N's version-0 removal (by the slot the update disables), the update, then its version-1 removal by the appended slot.
    function test_scenario_msigHistory() public {
        _open();
        _keyless();
        _run(21, false);
    }

    /// World 22: the keyless `msig` admin X (threshold 1; slot 0 the `msig` N, slot 1 an ML-DSA-65 key), registered by N's
    /// PoP one level down, removes by N at version 1 (N's tag; X's own empty, never updated): `_msigSig` nests N's slot.
    function test_scenario_msigNested() public {
        _open();
        _keyless();
        _run(22, false);
        IUARegistry.MsigStructure memory st = p.msigOf(_b32(_stepKey(22, 1), ".gone.record.admin"));
        assertEq(st.members[0].kind, UAKinds.MSIG, "X's slot 0 is an msig");
        (uint64 v,,) = p.msigStateOf(st.members[0].id);
        assertEq(v, 1, "N's tag named version 1");
        (v,,) = p.msigStateOf(_b32(_stepKey(22, 1), ".gone.record.admin"));
        assertEq(v, 0, "X never updated");
    }

    /// Worlds 23 to 31 by name: a world inserted before one of them moves its index, red here rather than another world played
    /// under the old name (the control world 26 moved 26..30 to 27..31).
    function test_scenario_pathlessNames() public {
        _open();
        string[9] memory n = [
            "pathless",
            "pathless-first",
            "pathless-faults",
            "pathless-faults-control",
            "pathless-own",
            "pathless-own-behind",
            "pathless-bound",
            "pathless-warn",
            "pathless-exit"
        ];
        for (uint256 i; i < n.length; ++i) {
            assertEq(vm.parseJsonString(_j(), string.concat(_sc(23 + i), ".name")), n[i], "world by name");
        }
    }

    // The path-less delta (§13): worlds 23 to 31, each landed whole or in pieces (a path-less record, then its wraps, the
    // last one completing it); the contract checks the shapes, R19, the bound and the counter, never a tag or a Welcome

    function test_scenario_pathless() public {
        _run(23, false);
    }

    function test_scenario_pathless_chunked() public {
        _run(23, true);
    }

    function test_scenario_pathlessFirst() public {
        _run(24, false);
    }

    function test_scenario_pathlessFaults() public {
        _run(25, true);
    }

    /// The faults world's control (the path-less review's trace test, aef1b9647): the same steps with honest tags
    function test_scenario_pathlessFaultsControl() public {
        _run(26, false);
    }

    function test_scenario_pathlessOwn() public {
        _run(27, false);
    }

    function test_scenario_pathlessOwnBehind() public {
        _run(28, false);
    }

    function test_scenario_pathlessBound() public {
        _run(29, true);
    }

    function test_scenario_pathlessWarn() public {
        _run(30, false);
    }

    function test_scenario_pathlessExit() public {
        _run(31, false);
    }

    /// The lag world (17 commits), then C9's lag on its head: a leave naming epoch 0, 17 below the head, is
    /// `PqChatExitLag(0, 17)`; naming epoch 1 (the first commit) it lands at the head (the control).
    function test_scenario_lag() public {
        _run(16, false);
        string memory r = string.concat(_sc(16), ".genesis.record");
        bytes32 sid = PqChatTypes.sessionId(_b32(r, ".creator"), uint64(_u(r, ".nonce")));
        bytes32 tid = _b32(_stepKey(16, 0), ".record.treeId");
        bytes32 c = person["C"];
        IPqChat.PqChatTreeLeave memory l = IPqChat.PqChatTreeLeave(sid, tid, sid, c, 9_000);
        IUARegistry.UASig memory ls = _sig(c, th2.treeLeave(l));
        vm.expectRevert(abi.encodeWithSelector(IPqChat.PqChatExitLag.selector, uint64(0), uint64(17)));
        vchat.treeLeave(l, ls);
        l.epochId = _b32(_stepKey(16, 0), ".epochId");
        vchat.treeLeave(l, _sig(c, th2.treeLeave(l)));
        (uint256 kind,) = _gone(vchat, sid, c);
        assertEq(kind, 1, "the control lands");
    }
}

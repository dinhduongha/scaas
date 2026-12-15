// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {NormalZetherToken} from "../../../src/zether/NormalZetherToken.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {IZetherPool} from "../../../src/zether/pool/IZetherPool.sol";
import {ZetherPoolStore} from "../../../src/zether/pool/ZetherPoolStore.sol";
import {ZetherPoolTypes} from "../../../src/zether/pool/ZetherPoolTypes.sol";
import {UACall} from "../../ua/UACall.sol";
import {PoolEntryBase} from "./harness/PoolEntryFixture.t.sol";

/// @notice zether-pool L3 Task 20 (CLI-UAL-0021; L3 plan controller call 6): the writer of
///         `smartcontracts/vectors/zether-pool/state.json`, the raw storage words the reading calls take. Its histories are
///         landed here with real proofs: forge writes the state a proof is made over, `ua-rs`'s prover
///         (`clients/ua-rs/examples/zether_pool_history.rs`, the `vectors` entry points of Tasks 16-18 on the spend handle of a
///         `derivations.json` seed, every draw from a seeded stream) proves it through `vm.ffi`, forge lands it, step by step.
///         Each page set is the token's every storage word written since the history began (`vm.accesses`), each word read
///         back against the views at the pinned layout (`test/v2/layout/namespaces.json`, `zetherPool`). Without
///         `ZETHER_POOL_HISTORY` (the built prover) the test is skipped; `POOL_STATE_VECTORS=1` writes the file, otherwise
///         the run compares it. From `smartcontracts/evm` (each step in `scripts/capped`):
///         `cargo build --release --example zether_pool_history --features zether,vectors,signers` (clients/ua-rs), then
///         `POOL_STATE_VECTORS=1 ZETHER_POOL_HISTORY=<path> forge test --ffi --match-path test/zether/pool/PoolStateVectors.t.sol`.
///         Test keys and test seeds only. UNAUDITED.
contract PoolStateVectorsTest is PoolEntryBase {
    /// `scaas.zether`'s namespace root (`namespaces.json` `.zether.root`): the account struct at `keccak256(ua ‖ ROOT + 8)`
    uint256 constant ZROOT = 0xd1eef6cbeb7b383e0a92b3cb723053d5c39c76707d89da6b14ff91b83198ce00;
    uint256 constant PROOT = uint256(ZetherPoolStore.SLOT);
    string constant OUT = "/../vectors/zether-pool/state.json";

    struct Seed {
        string id;
        uint256 account;
        User u;
        uint256 balance; // the acc balance forge funded, less what left it
    }

    Seed[] internal seeds;
    string internal histories;
    uint256 internal rngN;

    function setUp() public {
        vm.skip(bytes(vm.envOr("ZETHER_POOL_HISTORY", string(""))).length == 0);
        _poolStack();
    }

    // ------------------------------------------------------------------ the prover

    function _ffi(string memory req) internal returns (string memory out) {
        string[] memory a = new string[](5);
        (a[0], a[1], a[2]) = ("bash", "-c", "printf '%s' \"$1\" | \"$0\"");
        (a[3], a[4]) = (vm.envString("ZETHER_POOL_HISTORY"), req);
        out = string(vm.ffi(a));
        require(bytes(out).length != 0, "the prover answered nothing");
    }

    function _s(string memory k, string memory v) internal pure returns (string memory) {
        return string.concat('"', k, '":"', v, '"');
    }

    function _n(string memory k, uint256 v) internal pure returns (string memory) {
        return string.concat('"', k, '":', vm.toString(v));
    }

    /// The request's location: the token's chain words, a fresh `rng`.
    function _loc(address t) internal returns (string memory) {
        return string.concat(
            _n("chainId", block.chainid),
            ",",
            _s("chainUid", vm.toString(NormalZetherToken(t).chainUid())),
            ",",
            _s("token", vm.toString(t)),
            ",",
            _n("rng", ++rngN)
        );
    }

    function _seedReq(uint256 i) internal view returns (string memory) {
        return string.concat(_s("seed", seeds[i].id), ",", _n("account", seeds[i].account));
    }

    // ------------------------------------------------------------------ the seeds' Zether UAs

    function _seed(string memory id, uint256 account, address evm) internal returns (uint256 i) {
        string memory r = _ffi(
            string.concat(
                "{", _s("cmd", "account"), ",", _s("seed", id), ",", _n("account", account), ",", _n("rng", ++rngN), "}"
            )
        );
        User memory u;
        u.y = vm.parseJsonBytes(r, ".y");
        u.evm = evm;
        vm.prank(evm);
        u.ua = ZetherTypes.UA
            .wrap(UACall.register(reg, _zkind(), u.y, UACall.attrs("", 0, ""), vm.parseJsonBytes(r, ".pop"), ""));
        assertEq(ZetherTypes.UA.unwrap(u.ua), vm.parseJsonBytes32(r, ".ua"), "the registry's UA is ua-rs's");
        i = seeds.length;
        seeds.push(Seed(id, account, u, 0));
    }

    function _fundSeed(address t, uint256 i) internal {
        _held(t, seeds[i].u);
        seeds[i].balance = B_ACC;
    }

    // ------------------------------------------------------------------ the steps

    /// `[w0, …, w5]` of the account struct and `[{slot, word}]` of its `bytes` points' data (zether-prover `state`'s words).
    function _accountWords(address t, bytes32 ua) internal view returns (string memory words, string memory data) {
        uint256 base = uint256(keccak256(abi.encode(ua, ZROOT + 8)));
        for (uint256 i; i < 6; ++i) {
            words = string.concat(words, i == 0 ? "" : ",", '"', vm.toString(vm.load(t, bytes32(base + i))), '"');
        }
        for (uint256 i; i < 4; ++i) {
            uint256 lw = uint256(vm.load(t, bytes32(base + i)));
            if (lw & 1 == 0) continue;
            uint256 d = uint256(keccak256(abi.encode(base + i)));
            for (uint256 j; j < ((lw - 1) / 2 + 31) / 32; ++j) {
                data = string.concat(
                    data,
                    bytes(data).length == 0 ? "" : ",",
                    '{"slot":"',
                    vm.toString(bytes32(d + j)),
                    '","word":"',
                    vm.toString(vm.load(t, bytes32(d + j))),
                    '"}'
                );
            }
        }
    }

    /// Seed `i`'s account on `t` as zether-prover `state` reads it: the balance forge funded, `accSeq`, the block, `psid`
    /// and the raw words.
    function _accountReq(address t, uint256 i) internal view returns (string memory) {
        (string memory words, string memory data) = _accountWords(t, ZetherTypes.UA.unwrap(seeds[i].u.ua));
        return string.concat(
            _n("balance", seeds[i].balance),
            ",",
            _n("accSeq", NormalZetherToken(t).accountState(seeds[i].u.ua).accSeq),
            ",",
            _n("block", block.number),
            ",",
            _s("psid", vm.toString(vm.load(t, bytes32(ZROOT + 6)))),
            ',"accountWords":[',
            words,
            '],"accountData":[',
            data,
            "]"
        );
    }

    /// Seed `i`'s hidden self-deposit of `v` on `t`: the label and the transfer's salt (`ρ`'s, ZAP-0053).
    function _depositHidden(address t, uint256 i, uint64 v, bool compact)
        internal
        returns (bytes32 label, bytes16 salt)
    {
        string memory req = string.concat(
            "{",
            _s("cmd", "depositHidden"),
            ",",
            _seedReq(i),
            ",",
            _loc(t),
            ",",
            _n("amount", v),
            ',"compact":',
            compact ? "true" : "false",
            ",",
            _s("hPool", vm.toString(abi.encode(IZetherPool(t).poolSink()))),
            ",",
            _n("validUntilBlock", VUB),
            ",",
            _accountReq(t, i),
            "}"
        );
        string memory r = _ffi(req);
        (bool ok, bytes memory ret) = t.call(vm.parseJsonBytes(r, ".calldata"));
        require(ok, "mtxPoolDepositHidden");
        label = abi.decode(ret, (bytes32));
        assertEq(label, vm.parseJsonBytes32(r, ".label"), "the label is ua-rs's");
        salt = bytes16(uint128(uint256(_w(vm.parseJsonBytes(r, ".transfer"), 13 * 32))));
        seeds[i].balance -= v;
    }

    /// An own deposit's public fields: its label, value and the `source`, `nonce` and salt `ρ` is drawn over.
    struct Own {
        bytes32 label;
        uint64 v;
        bytes16 salt;
        uint64 nonce;
    }

    function _opening(address t, Own memory o) internal view returns (string memory) {
        return string.concat(
            '"opening":{',
            _n("v", o.v),
            ",",
            _s("label", vm.toString(o.label)),
            ",",
            _n("source", IZetherPool(t).poolDeposit(o.label).source),
            ",",
            _n("nonce", o.nonce),
            ",",
            _s("salt", vm.toString(abi.encodePacked(o.salt))),
            "}"
        );
    }

    /// The note at `index` with the leaves from 0 as read.
    function _at(address t, uint32 index) internal view returns (string memory) {
        IZetherPool p = IZetherPool(t);
        return string.concat(
            _n("index", index),
            ",",
            _s("leaves", vm.toString(abi.encodePacked(p.poolLeaves(0, uint32(p.poolNextIndex())))))
        );
    }

    /// Seed `i`'s public-amount withdraw of `amount` (leg `ZETHER`, to its own Zether UA, no fee) of its own deposit `o`.
    function _withdrawOwn(address t, uint256 i, Own memory o, uint64 amount) internal returns (bytes32 nf) {
        bytes32 ua = ZetherTypes.UA.unwrap(seeds[i].u.ua);
        string memory req = string.concat(
            "{",
            _s("cmd", "withdraw"),
            ",",
            _seedReq(i),
            ",",
            _loc(t),
            ",",
            _s("ua", vm.toString(ua)),
            ",",
            _at(t, IZetherPool(t).poolDeposit(o.label).leafIndex),
            ",",
            _opening(t, o),
            ","
        );
        req = string.concat(
            req,
            _n("leg", 2),
            ",",
            _s("recipient", vm.toString(ua)),
            ",",
            _n("amount", amount),
            ",",
            _s("relayer", vm.toString(bytes32(0))),
            ",",
            _n("fee", 0),
            ",",
            _n("validUntilBlock", VUB),
            "}"
        );
        string memory r = _ffi(req);
        ZetherPoolTypes.ZetherPoolWithdraw memory w = ZetherPoolTypes.ZetherPoolWithdraw(
            NormalZetherToken(t).chainUid(),
            vm.parseJsonBytes32(r, ".root"),
            vm.parseJsonBytes32(r, ".aspRoot"),
            vm.parseJsonBytes32(r, ".nullifier"),
            vm.parseJsonBytes32(r, ".changeLeaf"),
            2,
            ua,
            amount,
            bytes32(0),
            0,
            VUB
        );
        ZetherPoolTypes.ZetherPoolDelivery memory none;
        ZetherPoolTypes.ZetherPoolAuditorLink memory noLink;
        IZetherPool(t).mtxPoolWithdraw(w, none, noLink, vm.parseJsonBytes(r, ".proof"));
        nf = w.nullifier;
    }

    // ------------------------------------------------------------------ the words

    /// `[[slot, word], …]` of every slot of `t` written since `vm.record()` (from before its creation), each once, in
    /// first-write order.
    function _words(address t) internal returns (string memory out, bytes32[] memory slots) {
        (, bytes32[] memory w) = vm.accesses(t);
        slots = new bytes32[](w.length);
        uint256 n;
        for (uint256 i; i < w.length; ++i) {
            bool seen;
            for (uint256 j; j < n && !seen; ++j) {
                seen = slots[j] == w[i];
            }
            if (seen) continue;
            slots[n++] = w[i];
            out = string.concat(
                out, n == 1 ? "" : ",", '["', vm.toString(w[i]), '","', vm.toString(vm.load(t, w[i])), '"]'
            );
        }
        assembly ("memory-safe") {
            mstore(slots, n)
        }
    }

    function _has(bytes32[] memory slots, uint256 s) internal pure returns (bool) {
        for (uint256 i; i < slots.length; ++i) {
            if (slots[i] == bytes32(s)) return true;
        }
        return false;
    }

    /// The words read back at the pinned layout equal the views' answers: the counters, every leaf, each label's record.
    function _check(address t, bytes32[] memory slots, bytes32[] memory labels) internal view {
        IZetherPool p = IZetherPool(t);
        uint256 c = uint256(vm.load(t, bytes32(PROOT + 5)));
        assertTrue(_has(slots, PROOT + 5), "the counters word is written");
        assertEq(uint64(c), p.poolNextIndex(), "nextIndex at byte 0");
        assertEq(uint64(c >> 192), p.poolDeliveryCount(), "deliveryCount at byte 24");
        bytes32[] memory leaves = p.poolLeaves(0, uint32(p.poolNextIndex()));
        for (uint256 i; i < leaves.length; ++i) {
            uint256 s = uint256(keccak256(abi.encode(i, PROOT + 68)));
            assertTrue(_has(slots, s), "every leaf's word is written");
            assertEq(vm.load(t, bytes32(s)), leaves[i], "leaves[i]");
        }
        for (uint256 i; i < labels.length; ++i) {
            ZetherPoolTypes.ZetherPoolDepositRecord memory r = p.poolDeposit(labels[i]);
            uint256 s = uint256(keccak256(abi.encode(labels[i], PROOT + 72)));
            assertTrue(_has(slots, s) && _has(slots, s + 1) && _has(slots, s + 2), "the record's three words");
            assertEq(vm.load(t, bytes32(s)), r.depositor, "depositor");
            uint256 w2 = uint256(vm.load(t, bytes32(s + 2)));
            assertEq(uint32(w2), r.leafIndex, "leafIndex");
            assertEq(uint32(w2 >> 32), r.depositIndex, "depositIndex");
            assertEq(uint8(w2 >> 64), r.source, "source");
        }
    }

    // ------------------------------------------------------------------ the histories

    function _token(bool compact) internal returns (address t) {
        dMode = compact ? 1 : 0;
        t = _ptoken(2, false);
        dMode = 0;
    }

    /// The base history (part 1 of Task 20): seed `pq_kat`'s hidden self-deposit, then a partial withdraw of it.
    function _base(string memory name, bool compact, uint256 a) internal {
        vm.record();
        address t = _token(compact);
        _fundSeed(t, a);
        uint64 nonce = NormalZetherToken(t).accountState(seeds[a].u.ua).sendCounter;
        (bytes32 l0, bytes16 salt) = _depositHidden(t, a, V, compact);
        _withdrawOwn(t, a, Own(l0, V, salt, nonce), 300);
        bytes32[] memory labels = new bytes32[](1);
        labels[0] = l0;
        (string memory words, bytes32[] memory slots) = _words(t);
        _check(t, slots, labels);
        histories = string.concat(
            histories,
            bytes(histories).length == 0 ? "" : ",\n    ",
            "{",
            _s("name", name),
            ",",
            _s("token", vm.toString(t)),
            ",",
            _s("chainUid", vm.toString(NormalZetherToken(t).chainUid())),
            ',"pageSets":[{"name":"final","words":[',
            words,
            "]}]}"
        );
    }

    function test_poolStateVectors() public {
        uint256 a = _seed("pq_kat", 0, address(0x5EED01));
        _base("base_bundle", false, a);
        string memory out = string.concat(
            '{\n  "comment": "Written by smartcontracts/evm/test/zether/pool/PoolStateVectors.t.sol (POOL_STATE_VECTORS=1), do not edit: the raw storage words of the pool histories the reading calls take (zether-pool L3 Task 20); proofs by clients/ua-rs/examples/zether_pool_history.rs. Test keys and test seeds only. UNAUDITED.",\n  ',
            _n("chainId", block.chainid),
            ',\n  "histories": [\n    ',
            histories,
            "\n  ]\n}\n"
        );
        string memory path = string.concat(vm.projectRoot(), OUT);
        if (vm.envOr("POOL_STATE_VECTORS", false)) {
            vm.writeFile(path, out);
        } else {
            assertEq(out, vm.readFile(path), "state.json is current (POOL_STATE_VECTORS=1 rewrites it)");
        }
    }
}

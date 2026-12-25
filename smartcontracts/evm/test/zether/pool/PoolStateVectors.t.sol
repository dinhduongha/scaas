// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IERC5267} from "@openzeppelin/contracts/interfaces/IERC5267.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {IGovernance} from "../../../src/governance/IGovernance.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {NormalZetherToken} from "../../../src/zether/NormalZetherToken.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {IZetherPool} from "../../../src/zether/pool/IZetherPool.sol";
import {ZetherPoolStore} from "../../../src/zether/pool/ZetherPoolStore.sol";
import {ZetherPoolTypes} from "../../../src/zether/pool/ZetherPoolTypes.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {nid} from "../../helpers/Ids.sol";
import {UACall} from "../../ua/UACall.sol";
import {ZetherKeys} from "../helpers/ZetherKeys.sol";
import {PoolEntryBase} from "./harness/PoolEntryFixture.t.sol";

/// @notice zether-pool L3 Task 20 (CLI-UAL-0021; L3 plan controller call 6): the writer of
///         `smartcontracts/vectors/zether-pool/state.json`, the raw storage words the reading calls take. Its histories are
///         landed here with real proofs: forge writes the state a proof is made over, `ua-rs`'s prover
///         (`clients/ua-rs/examples/zether_pool_history.rs`, the `vectors` entry points of Tasks 16-18 on the spend handle of a
///         `derivations.json` seed, every draw from a seeded stream) proves it through `vm.ffi`, forge lands it, step by step.
///         Each page set is the token's every storage word written since the history began (`vm.accesses`) and the runtime
///         code of every contract the token created (the SSTORE2 records: deliveries, credits, transfer records), each word
///         read back against the views at the pinned layout (`test/v2/layout/namespaces.json`, `zetherPool`), and its
///         `expect` (review C-10): what each handle's `poolScan` finds, from the notes the prover reports it sealed. Without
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
    /// the auditor key that replaces the token's (`setAuditorKey`, epoch 1)
    uint256 constant X_AUD2 = 0xA0D172;
    /// a two-seed `msig` (building seeds A `pq_kat`, B `bip39_test`; `typed.json`'s `custody.scenario` msig before review
    /// E-5 derived that one from its first structure)
    bytes32 constant MSIG_UA = 0x8ab7d4bf99858cad5f2abb07d15c6e0f4a41cd461fa45ec7ad1a5b6347ee7a3c;
    /// a group-key UA (`BLS12381_MULTI` by the registry's mock)
    bytes32 constant GROUP_UA = keccak256("zether-pool.history.group");

    struct Seed {
        string id;
        uint256 account;
        User u;
        address native; // the seed's EVM key at index 0 (`m/44'/60'/0'/0/0`), the public depositor
    }

    Seed[] internal seeds;
    string internal histories;
    uint256 internal rngN;
    /// the acc balance forge funded on a token, less what left it, plus what rolled over
    mapping(address => mapping(uint256 => uint256)) internal bal;
    /// what landed in a seed's pending on a token since its last roll-over (a leg-`ZETHER` withdraw, a credit)
    mapping(address => mapping(uint256 => uint256)) internal pend;
    /// L3 Task 23: the history's token has `auditorLink` on and every withdraw carries the link
    bool internal linked;
    /// L4 Task 27: every hidden deposit carries the copy for the token's auditor
    bool internal audited;
    /// the history's token has ragequit mode `CREATOR` (the history's `creator`)
    bool internal creatorTok;
    /// the history uses the `msig` and the group-key UA (their member handles enter its `expect`)
    bool internal groupHistory;

    /// The note a landed delivery seals, as the prover reported it (review C-10; fields in the JSON's key order).
    struct Sealed {
        uint256 k;
        uint256 kemVersion;
        bytes32 label;
        bytes32 leaf;
        bool passed;
        string seed;
        bytes32 ua;
        uint256 v;
    }

    /// by `keccak256(token, leaf)`: the note sealed to its payee, and the nullifier a landed spend of it published
    mapping(bytes32 => Sealed) internal sealedOf;
    mapping(bytes32 => bytes32) internal spentNf;
    /// the leaf index of the spend [`_spendReq`] built last (`NONE`: no spend pending)
    uint32 internal spendAt = NONE;
    uint32 constant NONE = type(uint32).max;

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

    function _b(string memory k, bool v) internal pure returns (string memory) {
        return string.concat('"', k, '":', v ? "true" : "false");
    }

    /// The request's location: the token's chain words, the registry's domain (a native id's `UAAuth`), a fresh `rng`.
    function _loc(address t) internal returns (string memory) {
        (,, string memory gen,,, bytes32 regUid,) = IERC5267(address(reg)).eip712Domain();
        return string.concat(
            _n("chainId", block.chainid),
            ",",
            _s("chainUid", vm.toString(NormalZetherToken(t).chainUid())),
            ",",
            _s("token", vm.toString(t)),
            ",",
            _s("registry", vm.toString(address(reg))),
            ",",
            _n("regGeneration", vm.parseUint(gen)),
            ",",
            _s("regChainUid", vm.toString(regUid)),
            ",",
            _n("rng", ++rngN),
            ",",
            _n("validUntilBlock", VUB)
        );
    }

    function _seedReq(uint256 i) internal view returns (string memory) {
        return string.concat(_s("seed", seeds[i].id), ",", _n("account", seeds[i].account));
    }

    /// `"payee":{seed, account, k}`: seed `i`'s Zether UA's request of payment KEM version 1 at `k`.
    function _payee(uint256 i, uint256 k) internal view returns (string memory) {
        return string.concat('"payee":{', _seedReq(i), ",", _n("k", k), "}");
    }

    /// `"payee":{seed, account, ua, k}`: `ua`'s request (an `msig`'s) of payment KEM version 1 at `k`, by seed `i`'s
    /// member handle of it.
    function _payeeOf(uint256 i, bytes32 ua, uint256 k) internal view returns (string memory) {
        return string.concat('"payee":{', _seedReq(i), ",", _s("ua", vm.toString(ua)), ",", _n("k", k), "}");
    }

    function _ua(uint256 i) internal view returns (bytes32) {
        return ZetherTypes.UA.unwrap(seeds[i].u.ua);
    }

    function _nid(uint256 i) internal view returns (bytes32) {
        return nid(seeds[i].native);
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
        seeds.push(Seed(id, account, u, vm.parseJsonAddress(r, ".native")));
    }

    function _fundSeed(address t, uint256 i) internal {
        _held(t, seeds[i].u);
        bal[t][i] = B_ACC;
    }

    /// Seed `i` holds `amount` in `acc` on `t`.
    function _fundSeedOf(address t, uint256 i, uint256 amount) internal {
        _fund(NormalZetherToken(t), seeds[i].u, amount);
        NormalZetherToken(t).mtxRollOver(_ua(i), 1);
        bal[t][i] = amount;
    }

    function _rollOver(address t, uint256 i) internal {
        NormalZetherToken(t).mtxRollOver(_ua(i), 1);
        (bal[t][i], pend[t][i]) = (bal[t][i] + pend[t][i], 0);
    }

    // ------------------------------------------------------------------ the deposits

    function _ok(bool ok, bytes memory ret, string memory what) internal pure {
        if (!ok) revert(string.concat(what, ": ", vm.toString(ret)));
    }

    /// The note the prover reports it sealed to a payee (`note`, absent without one), kept by its leaf (review C-10).
    function _sealed(address t, string memory r) internal {
        if (!vm.keyExistsJson(r, ".note")) return;
        _keep(t, abi.decode(vm.parseJson(r, ".note"), (Sealed)));
    }

    function _keep(address t, Sealed memory n) internal {
        sealedOf[keccak256(abi.encode(t, n.leaf))] = n;
    }

    /// The spend [`_spendReq`] built last landed with `nf`: kept by the spent leaf (review C-10).
    function _spent(address t, bytes32 nf) internal {
        require(spendAt != NONE, "a spend without its request");
        spentNf[keccak256(abi.encode(t, IZetherPool(t).poolLeaves(spendAt, 1)[0]))] = nf;
        spendAt = NONE;
    }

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
        (string memory words, string memory data) = _accountWords(t, _ua(i));
        return string.concat(
            _n("balance", bal[t][i]),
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

    /// An own deposit's public fields: its label, value, `source` and the `nonce` and salt `ρ` is drawn over.
    struct Own {
        bytes32 label;
        uint64 v;
        bytes16 salt;
        uint64 nonce;
    }

    /// Seed `i`'s hidden deposit of `V` on `t` (`extra`: a payee, `creator`); its public fields.
    function _depositHidden(address t, uint256 i, string memory extra) internal returns (Own memory o) {
        return _depositHiddenOf(t, i, V, extra);
    }

    /// Seed `i`'s hidden deposit of `v` on `t` (`extra`: a payee, `creator`, `dummy`); its public fields.
    function _depositHiddenOf(address t, uint256 i, uint64 v, string memory extra) internal returns (Own memory o) {
        o.nonce = NormalZetherToken(t).accountState(seeds[i].u.ua).sendCounter;
        string memory r = _ffi(
            string.concat(
                "{",
                _s("cmd", "depositHidden"),
                ",",
                _seedReq(i),
                ",",
                _loc(t),
                ",",
                _n("amount", v),
                ",",
                _b("compact", dMode == 1),
                ",",
                _s("hPool", vm.toString(abi.encode(IZetherPool(t).poolSink()))),
                ",",
                _accountReq(t, i),
                string.concat(_copyFor(t), extra),
                "}"
            )
        );
        (bool ok, bytes memory ret) = t.call(vm.parseJsonBytes(r, ".calldata"));
        _ok(ok, ret, "mtxPoolDepositHidden");
        _sealed(t, r);
        o.label = abi.decode(ret, (bytes32));
        assertEq(o.label, vm.parseJsonBytes32(r, ".label"), "the label is ua-rs's");
        o.salt = bytes16(uint128(uint256(_w(vm.parseJsonBytes(r, ".transfer"), 13 * 32))));
        o.v = v;
        bal[t][i] -= v;
    }

    /// Seed `i`'s native id's public deposit of `V` on `t` (`extra`: a payee, `creator`); its public fields.
    function _depositPublic(address t, uint256 i, string memory extra) internal returns (Own memory o) {
        return _depositPublicAs(t, i, _nid(i), extra);
    }

    /// `dep`'s public deposit of `V` on `t`: seed `i`'s native id's, signed, or another UA's (an `msig`'s, a group-key
    /// UA's) built unsigned by seed `i`'s member handle of it (`extra`: a payee, `creator`); its public fields.
    function _depositPublicAs(address t, uint256 i, bytes32 dep, string memory extra) internal returns (Own memory o) {
        o.nonce = IZetherPool(t).poolNonce(dep);
        string memory r = _ffi(_publicReq(t, i, dep, extra));
        (bool ok, bytes memory ret) = t.call(vm.parseJsonBytes(r, ".calldata"));
        _ok(ok, ret, "mtxPoolDepositPublic");
        _sealed(t, r);
        o.label = vm.parseJsonBytes32(r, ".label");
        assertEq(IZetherPool(t).poolDeposit(o.label).depositor, dep, "the label is ua-rs's");
        o.salt = bytes16(vm.parseJsonBytes(r, ".salt"));
        o.v = V;
    }

    /// The prover's request of `dep`'s public deposit of `V` on `t` at its current nonce (as [`_depositPublicAs`]).
    function _publicReq(address t, uint256 i, bytes32 dep, string memory extra) internal returns (string memory) {
        if (dep != _nid(i)) extra = string.concat(",", _s("ua", vm.toString(dep)), extra);
        extra = string.concat(",", _n("nonce", IZetherPool(t).poolNonce(dep)), extra);
        return string.concat(
            "{", _s("cmd", "depositPublic"), ",", _seedReq(i), ",", _loc(t), ",", _n("amount", V), extra, "}"
        );
    }

    // ------------------------------------------------------------------ the openings

    function _ownOpening(address t, Own memory o) internal view returns (string memory) {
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

    /// The change of the spend `nf` (value `v` of the line `label`, the owner's `k` under `version`).
    function _changeOpening(bytes32 nf, uint64 v, bytes32 label, uint256 k, uint256 version, bool creator)
        internal
        pure
        returns (string memory)
    {
        return string.concat(
            '"opening":{"change":{',
            _s("nf", vm.toString(nf)),
            ",",
            _n("v", v),
            ",",
            _s("label", vm.toString(label)),
            ",",
            _n("k", k),
            ",",
            _n("version", version),
            ",",
            _b("creator", creator),
            "}}"
        );
    }

    /// The delivery record of the leaf at `index`, read from `poolDeliveries`, opened with payment KEM version 1.
    function _deliveryOpening(address t, uint32 index) internal view returns (string memory) {
        return string.concat('"opening":', _deliveryInner(t, index));
    }

    /// The delivery record at `index` (`poolDeliveries`).
    function _record(address t, uint32 index) internal view returns (ZetherPoolTypes.ZetherPoolDelivery memory) {
        ZetherPoolTypes.ZetherPoolDeliveryRecord[] memory d = _deliveries(IZetherPool(t));
        for (uint256 i; i < d.length; ++i) {
            if (d[i].leafIndex == index) return d[i].delivery;
        }
        revert("no delivery record at the index");
    }

    /// [`_deliveryOpening`]'s object.
    function _deliveryInner(address t, uint32 index) internal view returns (string memory) {
        ZetherPoolTypes.ZetherPoolDelivery memory d = _record(t, index);
        return string.concat(
            '{"delivery":{',
            _n("version", 1),
            ",",
            _s("kemCt", vm.toString(d.kemCt)),
            ",",
            _s("sealedNote", vm.toString(d.sealedNote)),
            "}}"
        );
    }

    /// Review cx-F-4 (ZAP-0033): the depositor's `CREATOR` opening of its deposit `o` for another owner, at `index`: the
    /// deposit's public fields and its delivery record's creator memo.
    function _createdInner(address t, Own memory o, uint32 index) internal view returns (string memory) {
        return string.concat(
            '{"created":{',
            _n("v", o.v),
            ",",
            _s("label", vm.toString(o.label)),
            ",",
            _n("source", IZetherPool(t).poolDeposit(o.label).source),
            ",",
            _n("nonce", o.nonce),
            ",",
            _s("salt", vm.toString(abi.encodePacked(o.salt))),
            ",",
            _s("creatorMemo", vm.toString(_record(t, index).creatorMemo)),
            "}}"
        );
    }

    /// Review cx-F-3 (ZAP-0033): a note of a passed line, `hops` changes on from the `root` opening at `rootIndex` (each
    /// `ρ′ = hash2(RHO, ρ, 0)`, the owner the root's), its value `v`, `label`, the owner's `k` under `version`.
    function _passedOpening(
        address t,
        string memory root,
        uint32 rootIndex,
        uint256 hops,
        uint64 v,
        bytes32 label,
        uint256 k,
        uint256 version
    ) internal view returns (string memory) {
        return string.concat(
            '"opening":{"passed":{"root":',
            root,
            ",",
            _n("rootIndex", rootIndex),
            ",",
            _s("rootLeaf", vm.toString(_leaves(IZetherPool(t))[rootIndex])),
            ",",
            _n("hops", hops),
            ",",
            _n("v", v),
            ",",
            _s("label", vm.toString(label)),
            ",",
            _n("k", k),
            ",",
            _n("version", version),
            "}}"
        );
    }

    /// The note at `index` with the leaves from 0 as read.
    function _at(address t, uint32 index) internal view returns (string memory) {
        IZetherPool p = IZetherPool(t);
        return string.concat(_n("index", index), ",", _s("leaves", vm.toString(abi.encodePacked(_leaves(p)))));
    }

    // ------------------------------------------------------------------ the page reads (`MAX_PAGE` 100 a read)

    uint32 constant READ = 100;

    function _leaves(IZetherPool p) internal view returns (bytes32[] memory out) {
        uint32 n = uint32(p.poolNextIndex());
        out = new bytes32[](n);
        for (uint32 i; i < n; i += READ) {
            bytes32[] memory part = p.poolLeaves(i, n - i < READ ? n - i : READ);
            for (uint256 j; j < part.length; ++j) {
                out[i + j] = part[j];
            }
        }
    }

    function _deliveries(IZetherPool p) internal view returns (ZetherPoolTypes.ZetherPoolDeliveryRecord[] memory out) {
        uint32 n = uint32(p.poolDeliveryCount());
        out = new ZetherPoolTypes.ZetherPoolDeliveryRecord[](n);
        for (uint32 i; i < n; i += READ) {
            ZetherPoolTypes.ZetherPoolDeliveryRecord[] memory part = p.poolDeliveries(i, n - i < READ ? n - i : READ);
            for (uint256 j; j < part.length; ++j) {
                out[i + j] = part[j];
            }
        }
    }

    function _labels(IZetherPool p) internal view returns (bytes32[] memory out) {
        uint32 n = uint32(p.poolDepositCount());
        out = new bytes32[](n);
        for (uint32 i; i < n; i += READ) {
            (bytes32[] memory part,) = p.poolDeposits(i, n - i < READ ? n - i : READ);
            for (uint256 j; j < part.length; ++j) {
                out[i + j] = part[j];
            }
        }
    }

    // ------------------------------------------------------------------ the spends

    /// A spend's request head: seed `i` proving on the handle of `ua` at `index` with `opening`.
    function _spendReq(address t, string memory cmd, uint256 i, bytes32 ua, uint32 index, string memory opening)
        internal
        returns (string memory)
    {
        spendAt = index;
        return string.concat(
            "{",
            _s("cmd", cmd),
            ",",
            _seedReq(i),
            ",",
            _loc(t),
            ",",
            _s("ua", vm.toString(ua)),
            ",",
            _at(t, index),
            ",",
            opening,
            ","
        );
    }

    /// A public-amount withdraw (leg `ZETHER` to `to`, no fee) of `amount`; its nullifier.
    function _withdraw(address t, string memory head, bytes32 to, uint64 amount, bool creator)
        internal
        returns (bytes32 nf)
    {
        return _withdrawX(t, head, to, amount, creator, "");
    }

    /// [`_withdraw`] with `extra` request fields (an in-pool transfer's `payee`, `change`, `foreignMemo`); the change's
    /// delivery the prover sealed is landed with it.
    function _withdrawX(address t, string memory head, bytes32 to, uint64 amount, bool creator, string memory extra)
        internal
        returns (bytes32 nf)
    {
        extra = string.concat(_linkReq(t, true), extra);
        string memory r = _ffi(
            string.concat(
                head,
                _n("leg", 2),
                ",",
                _s("recipient", vm.toString(to)),
                ",",
                _n("amount", amount),
                ",",
                _s("relayer", vm.toString(bytes32(0))),
                ",",
                _n("fee", 0),
                ",",
                _b("creator", creator),
                extra,
                "}"
            )
        );
        ZetherPoolTypes.ZetherPoolWithdraw memory w = ZetherPoolTypes.ZetherPoolWithdraw(
            NormalZetherToken(t).chainUid(),
            vm.parseJsonBytes32(r, ".root"),
            vm.parseJsonBytes32(r, ".aspRoot"),
            vm.parseJsonBytes32(r, ".nullifier"),
            vm.parseJsonBytes32(r, ".changeLeaf"),
            2,
            to,
            amount,
            bytes32(0),
            0,
            VUB
        );
        ZetherPoolTypes.ZetherPoolDelivery memory d;
        if (vm.keyExistsJson(r, ".delivery")) {
            d = ZetherPoolTypes.ZetherPoolDelivery(
                1,
                vm.parseJsonBytes(r, ".delivery.kemCt"),
                vm.parseJsonBytes(r, ".delivery.sealedNote"),
                vm.parseJsonBytes(r, ".delivery.creatorMemo")
            );
        }
        IZetherPool(t).mtxPoolWithdraw(w, d, _link(r), vm.parseJsonBytes(r, ".proof"));
        nf = w.nullifier;
        _spent(t, nf);
        _sealed(t, r);
    }

    /// A hidden-amount withdraw of `amount` to seed `to`'s Zether UA, the auditor copy at the token's current epoch, no
    /// fee; its nullifier.
    function _withdrawHidden(address t, string memory head, uint256 to, uint64 amount) internal returns (bytes32 nf) {
        return _withdrawHiddenX(t, head, to, amount, true);
    }

    /// [`_withdrawHidden`] with the auditor copy or without it (`copy`, the token's auditor `OPTIONAL`).
    function _withdrawHiddenX(address t, string memory head, uint256 to, uint64 amount, bool copy)
        internal
        returns (bytes32 nf)
    {
        head = string.concat(
            head,
            _s("yRcpt", vm.toString(seeds[to].u.y)),
            _linkReq(t, false),
            copy ? ',"auditorCopy":true,"auditor":{' : ',"auditorCopy":false,"auditor":{'
        );
        (uint32 epoch,,,,) = NormalZetherToken(t).auditorState();
        string memory r = _ffi(
            string.concat(
                head,
                _s("key", vm.toString(NormalZetherToken(t).auditorKey())),
                ",",
                _n("epoch", epoch),
                "},",
                _s("recipient", vm.toString(_ua(to))),
                ",",
                _n("amount", amount),
                ",",
                _s("relayer", vm.toString(bytes32(0))),
                ",",
                _n("fee", 0),
                "}"
            )
        );
        ZetherPoolTypes.ZetherPoolWithdrawHidden memory w = ZetherPoolTypes.ZetherPoolWithdrawHidden(
            NormalZetherToken(t).chainUid(),
            vm.parseJsonBytes32(r, ".root"),
            vm.parseJsonBytes32(r, ".aspRoot"),
            vm.parseJsonBytes32(r, ".nullifier"),
            vm.parseJsonBytes32(r, ".changeLeaf"),
            _ua(to),
            vm.parseJsonBytes32(r, ".wMemo"),
            bytes32(0),
            0,
            VUB
        );
        (ZetherPoolTypes.ZetherPoolCredit memory c, ZetherPoolTypes.ZetherPoolCreditSigma memory s) =
            _credit(vm.parseJsonBytes(r, ".credit"));
        ZetherPoolTypes.ZetherPoolDelivery memory none;
        IZetherPool(t).mtxPoolWithdrawHidden(w, c, s, none, _link(r), vm.parseJsonBytes(r, ".proof"));
        nf = w.nullifier;
        _spent(t, nf);
        pend[t][to] += amount;
    }

    /// The credit and its Σ from the prover's bytes: five points, then Σ's five points, five scalars and the PoK.
    function _credit(bytes memory b)
        internal
        pure
        returns (ZetherPoolTypes.ZetherPoolCredit memory c, ZetherPoolTypes.ZetherPoolCreditSigma memory s)
    {
        require(b.length == 10 * PT + 5 * 32 + PT + 3 * 32, "credit bytes");
        c = ZetherPoolTypes.ZetherPoolCredit(_pt(b, 0), _pt(b, PT), _pt(b, 2 * PT), _pt(b, 3 * PT), _pt(b, 4 * PT));
        (s.a1, s.a2, s.a3, s.a4, s.a5) =
        (_pt(b, 5 * PT), _pt(b, 6 * PT), _pt(b, 7 * PT), _pt(b, 8 * PT), _pt(b, 9 * PT));
        uint256 z = 10 * PT;
        (s.zW, s.zS, s.zT, s.zR0, s.zR1) =
        (
            uint256(_w(b, z)),
            uint256(_w(b, z + 32)),
            uint256(_w(b, z + 64)),
            uint256(_w(b, z + 96)),
            uint256(_w(b, z + 128))
        );
        z += 160;
        s.pok = ZetherPoolTypes.ZetherPoolOpeningPok(
            _pt(b, z), uint256(_w(b, z + PT)), uint256(_w(b, z + PT + 32)), uint256(_w(b, z + PT + 64))
        );
    }

    /// The request's link fields under [`linked`] (`auditorLink`, and on a public withdraw the token's `auditor` at its
    /// current epoch); none otherwise.
    function _linkReq(address t, bool withAuditor) internal view returns (string memory) {
        if (!linked) return "";
        if (!withAuditor) return ',"auditorLink":true';
        (uint32 epoch,,,,) = NormalZetherToken(t).auditorState();
        return string.concat(
            ',"auditorLink":true,"auditor":{',
            _s("key", vm.toString(NormalZetherToken(t).auditorKey())),
            ",",
            _n("epoch", epoch),
            "}"
        );
    }

    /// The prover's auditor link (`cA`, `dA`, `cCp`, `a1`..`a3`, four scalars, the PoK) under [`linked`]; the all-zero
    /// form otherwise.
    function _link(string memory r) internal view returns (ZetherPoolTypes.ZetherPoolAuditorLink memory l) {
        if (!linked) return l;
        bytes memory b = vm.parseJsonBytes(r, ".link");
        require(b.length == 6 * PT + 4 * 32 + PT + 3 * 32, "link bytes");
        (l.cA, l.dA, l.cCp, l.a1, l.a2, l.a3) =
        (_pt(b, 0), _pt(b, PT), _pt(b, 2 * PT), _pt(b, 3 * PT), _pt(b, 4 * PT), _pt(b, 5 * PT));
        uint256 z = 6 * PT;
        (l.zL, l.zT, l.zR0, l.zR1) =
        (uint256(_w(b, z)), uint256(_w(b, z + 32)), uint256(_w(b, z + 64)), uint256(_w(b, z + 96)));
        z += 128;
        l.pok = ZetherPoolTypes.ZetherPoolOpeningPok(
            _pt(b, z), uint256(_w(b, z + PT)), uint256(_w(b, z + PT + 32)), uint256(_w(b, z + PT + 64))
        );
    }

    /// A ragequit of `value` proved from `head`, the label's record `(depositor, source, nonce)`, signed by seed
    /// `signer`'s native id.
    function _ragequit(
        address t,
        string memory head,
        bytes32 depositor,
        uint256 source,
        uint64 nonce,
        uint64 value,
        uint256 signer,
        bool creator
    ) internal {
        string memory r = _ffi(
            string.concat(
                head,
                '"record":{',
                _s("depositor", vm.toString(depositor)),
                ",",
                _n("source", source),
                ",",
                _n("nonce", nonce),
                "},",
                _n("value", value),
                ",",
                _s("signer", seeds[signer].id),
                ",",
                _b("creator", creator),
                "}"
            )
        );
        (bool ok, bytes memory ret) = t.call(vm.parseJsonBytes(r, ".calldata"));
        _ok(ok, ret, "mtxPoolRagequit");
        assertTrue(IZetherPool(t).poolNullifier(vm.parseJsonBytes32(r, ".nullifier")).kind != 0, "the ragequit landed");
        _spent(t, vm.parseJsonBytes32(r, ".nullifier"));
    }

    // ------------------------------------------------------------------ the words

    /// `[[slot, word], …]` of every slot of `t` written since `vm.record()` (from before its creation), each once, in
    /// first-write order.
    function _words(address t) internal returns (string memory out, bytes32[] memory slots) {
        (, bytes32[] memory w) = vm.accesses(t);
        slots = new bytes32[](w.length);
        string[] memory parts = new string[](w.length);
        uint256 n;
        for (uint256 i; i < w.length; ++i) {
            bool seen;
            for (uint256 j; j < n && !seen; ++j) {
                seen = slots[j] == w[i];
            }
            if (seen) continue;
            slots[n] = w[i];
            parts[n] =
                string.concat(n == 0 ? "" : ",", '["', vm.toString(w[i]), '","', vm.toString(vm.load(t, w[i])), '"]');
            ++n;
        }
        out = _join(parts, 0, n);
        assembly ("memory-safe") {
            mstore(slots, n)
        }
    }

    /// `p[lo..hi)` joined by halves: each byte is copied about log2(n) times, not n times (a page set's string in
    /// memory stays near its own size; a joined-in-order loop ran out of memory gas).
    function _join(string[] memory p, uint256 lo, uint256 hi) internal pure returns (string memory) {
        if (hi == lo) return "";
        if (hi - lo == 1) return p[lo];
        uint256 m = (lo + hi) / 2;
        return string.concat(_join(p, lo, m), _join(p, m, hi));
    }

    /// `[[address, runtime code], …]` of every contract `t` created (`CREATE`, nonce 1 on), in creation order.
    function _code(address t) internal view returns (string memory out, address[] memory made) {
        uint256 n = vm.getNonce(t);
        made = new address[](n - 1);
        string[] memory parts = new string[](n - 1);
        for (uint256 i = 1; i < n; ++i) {
            address a = vm.computeCreateAddress(t, i);
            made[i - 1] = a;
            parts[i - 1] = string.concat(i == 1 ? "" : ",", '["', vm.toString(a), '","', vm.toString(a.code), '"]');
        }
        out = _join(parts, 0, n - 1);
    }

    /// `s` in `slots`, sorted ascending ([`_sorted`]): a binary search (a history of thousands of words).
    function _has(bytes32[] memory slots, uint256 s) internal pure returns (bool) {
        (uint256 lo, uint256 hi) = (0, slots.length);
        while (lo < hi) {
            uint256 mid = (lo + hi) / 2;
            if (uint256(slots[mid]) < s) lo = mid + 1;
            else hi = mid;
        }
        return lo < slots.length && slots[lo] == bytes32(s);
    }

    /// A sorted copy of `a` (heap sort, in place on the copy; the page set keeps first-write order).
    function _sorted(bytes32[] memory a) internal pure returns (bytes32[] memory b) {
        b = new bytes32[](a.length);
        for (uint256 i; i < a.length; ++i) {
            b[i] = a[i];
        }
        uint256 n = b.length;
        for (uint256 i = n / 2; i > 0; --i) {
            _sift(b, i - 1, n);
        }
        for (uint256 end = n; end > 1; --end) {
            (b[0], b[end - 1]) = (b[end - 1], b[0]);
            _sift(b, 0, end - 1);
        }
    }

    function _sift(bytes32[] memory b, uint256 i, uint256 n) internal pure {
        while (2 * i + 1 < n) {
            uint256 c = 2 * i + 1;
            if (c + 1 < n && b[c + 1] > b[c]) ++c;
            if (b[i] >= b[c]) return;
            (b[i], b[c]) = (b[c], b[i]);
            i = c;
        }
    }

    function _made(address[] memory made, address a) internal view returns (bool) {
        for (uint256 i; i < made.length; ++i) {
            if (made[i] == a) return a.code.length != 0;
        }
        return false;
    }

    /// The words read back at the pinned layout equal the views' answers: the counters, every leaf, each deposit's
    /// record, each spend's nullifier and credit, each delivery's leaf index and record code.
    function _check(address t, bytes32[] memory slots, address[] memory made) internal view {
        IZetherPool p = IZetherPool(t);
        uint256 c = uint256(vm.load(t, bytes32(PROOT + 5)));
        assertTrue(_has(slots, PROOT + 5), "the counters word is written");
        assertEq(uint64(c), p.poolNextIndex(), "nextIndex at byte 0");
        assertEq(uint64(c >> 192), p.poolDeliveryCount(), "deliveryCount at byte 24");
        bytes32[] memory leaves = _leaves(p);
        for (uint256 i; i < leaves.length; ++i) {
            uint256 s = uint256(keccak256(abi.encode(i, PROOT + 68)));
            assertTrue(_has(slots, s), "every leaf's word is written");
            assertEq(vm.load(t, bytes32(s)), leaves[i], "leaves[i]");
        }
        _checkDeposits(t, slots);
        _checkSpends(t, slots, made, uint64(c >> 128));
        ZetherPoolTypes.ZetherPoolDeliveryRecord[] memory d = _deliveries(p);
        for (uint256 i; i < d.length; ++i) {
            uint256 s = uint256(keccak256(abi.encode(i, PROOT + 75)));
            uint256 w = uint256(vm.load(t, bytes32(s)));
            assertTrue(_has(slots, s), "every delivery's word is written");
            assertEq(uint32(w), d[i].leafIndex, "deliveries[i].leafIndex at byte 0");
            assertTrue(_made(made, address(uint160(w >> 32))), "deliveries[i].pointer at byte 4: a record's code");
        }
    }

    function _checkDeposits(address t, bytes32[] memory slots) internal view {
        IZetherPool p = IZetherPool(t);
        bytes32[] memory labels = _labels(p);
        for (uint256 i; i < labels.length; ++i) {
            ZetherPoolTypes.ZetherPoolDepositRecord memory r = p.poolDeposit(labels[i]);
            (, ZetherPoolTypes.ZetherPoolDepositRecord[] memory page) = p.poolDeposits(uint32(i), 1);
            assertEq(keccak256(abi.encode(page[0])), keccak256(abi.encode(r)), "the page's record is the keyed view's");
            uint256 s = uint256(keccak256(abi.encode(labels[i], PROOT + 72)));
            assertTrue(_has(slots, s) && _has(slots, s + 1) && _has(slots, s + 2), "the record's three words");
            assertEq(vm.load(t, bytes32(s)), r.depositor, "depositor");
            uint256 w2 = uint256(vm.load(t, bytes32(s + 2)));
            assertEq(uint32(w2), r.leafIndex, "leafIndex");
            assertEq(uint32(w2 >> 32), r.depositIndex, "depositIndex");
            assertEq(uint8(w2 >> 64), r.source, "source");
            assertEq(uint64(w2 >> 80), r.sendCounter, "sendCounter at byte 10");
            if (r.source == ZetherPoolTypes.SOURCE_HIDDEN) {
                assertEq(_labelOf(t, r.depositor, r.sendCounter), labels[i], "the label from the stored counter");
                assertEq(_entryRefOf(t, r.depositor, r.sendCounter), r.entryRef, "entryRef from the stored counter");
            } else {
                assertEq(r.sendCounter, 0, "no sender counter on a public deposit");
            }
        }
    }

    function _checkSpends(address t, bytes32[] memory slots, address[] memory made, uint64 count) internal view {
        (ZetherPoolTypes.ZetherPoolSpendRecord[] memory sp, uint64 n) = IZetherPool(t).poolSpends(0, 100);
        assertEq(count, n, "spendCount at byte 16");
        for (uint256 i; i < sp.length; ++i) {
            uint256 s = uint256(keccak256(abi.encode(i, PROOT + 71)));
            assertTrue(_has(slots, s), "every spend's word is written");
            assertEq(vm.load(t, bytes32(s)), sp[i].nullifier, "spends[i]");
            assertTrue(_has(slots, uint256(keccak256(abi.encode(sp[i].nullifier, PROOT + 69)))), "the nullifier's word");
            uint256 lw = uint256(vm.load(t, keccak256(abi.encode(sp[i].nullifier, PROOT + 169))));
            assertEq(uint32(lw >> 160), sp[i].link.keyEpoch, "auditorLinks.keyEpoch at byte 20");
            assertTrue(lw == 0 || _made(made, address(uint160(lw))), "auditorLinks.pointer: a record's code");
            if (sp[i].credit.cW.x0 == 0 && sp[i].credit.cW.x1 == 0) continue;
            uint256 cw = uint256(vm.load(t, keccak256(abi.encode(sp[i].nullifier, PROOT + 170))));
            assertEq(uint32(cw >> 160), sp[i].credit.keyEpoch, "poolCredits.keyEpoch at byte 20");
            address ptr = address(uint160(cw));
            assertTrue(ptr == address(0) || _made(made, ptr), "poolCredits.pointer: a record's code");
        }
    }

    // ------------------------------------------------------------------ the tokens

    /// Kind 2, `CUSTOM` with the denomination `V`: `LINEAGE` with an `OPTIONAL` auditor the fixture may replace, or
    /// `CREATOR` without one; `BUNDLE` or `COMPACT` (`compact`).
    function _token(bool creator, bool compact) internal returns (address t) {
        IFactoryToken.ZetherPoolConfig memory z = _zp(1);
        z.denominations = new uint64[](1);
        z.denominations[0] = V;
        z.ragequitMode = creator ? 1 : 0;
        z.auditorLink = linked;
        dMode = compact ? 1 : 0;
        creatorTok = creator;
        IFactoryToken.TokenConfig memory c = _pcfg(2, !creator, z);
        if (!creator) {
            c.features |= uint256(1) << GovernanceBits.AUDITOR;
            (c.admin, c.lockedFeatures) = (nid(address(this)), 0);
        }
        t = factory.createToken(IOpenFactory.TokenKind(2), _release(2, SET_OK), abi.encode(c), bytes32(++saltN));
        if (!creator) IGovernance(t).grantRole(GovernanceBits.AUDITOR, nid(address(this)), EnvKit.codeUidOf(t));
    }

    /// A page set of `t` as it stands: the read's `nextIndex`, its delivery count and the ordinals of the delivery records
    /// it hands (`deliveryFirst` to below `deliveryEnd`: every record), its words and code, checked.
    function _set(string memory name, address t) internal returns (string memory) {
        return _setTo(name, t, IZetherPool(t).poolDeliveryCount());
    }

    /// [`_set`] whose delivery pages stop below the record of ordinal `end` (fix round 6, R6-1: a memo withheld).
    function _setTo(string memory name, address t, uint64 end) internal returns (string memory) {
        (string memory words, bytes32[] memory slots) = _words(t);
        (string memory code, address[] memory made) = _code(t);
        _check(t, _sorted(slots), made);
        IZetherPool p = IZetherPool(t);
        return string.concat(
            '{"name":"',
            name,
            '",',
            _n("nextIndex", p.poolNextIndex()),
            ",",
            _n("deliveryCount", p.poolDeliveryCount()),
            ',"deliveryFirst":0,',
            _n("deliveryEnd", end),
            ',"expect":[',
            _expect(t, end),
            '],"words":[',
            words,
            '],"code":[',
            code,
            "]}"
        );
    }

    /// The handles the history uses: each seed's Zether UA and native id, and with [`groupHistory`] `a`'s and `b`'s member
    /// handles of the `msig` and `a`'s of the group-key UA.
    function _handles() internal view returns (uint256[] memory hs, bytes32[] memory uas) {
        uint256 n = groupHistory ? 7 : 4;
        (hs, uas) = (new uint256[](n), new bytes32[](n));
        for (uint256 i; i < 2; ++i) {
            (hs[2 * i], uas[2 * i]) = (i, _ua(i));
            (hs[2 * i + 1], uas[2 * i + 1]) = (i, _nid(i));
        }
        if (groupHistory) {
            (hs[4], uas[4], hs[5], uas[5], hs[6], uas[6]) = (0, MSIG_UA, 1, MSIG_UA, 0, GROUP_UA);
        }
    }

    /// Review C-10 (ZAP-0079): per handle of the history, the notes its `poolScan` finds over the page set (versions
    /// `[1]`, the history's `creator`, no kept entries): each delivery record below `end` whose position lies below the
    /// leaf count and holds the leaf of a note the prover sealed to that handle (its seed and UA), in record order; its
    /// `nullifier` where a landed spend published it, else null.
    function _expect(address t, uint64 end) internal view returns (string memory) {
        IZetherPool p = IZetherPool(t);
        bytes32[] memory leaves = _leaves(p);
        ZetherPoolTypes.ZetherPoolDeliveryRecord[] memory d = _deliveries(p);
        (uint256[] memory hs, bytes32[] memory uas) = _handles();
        string[] memory parts = new string[](hs.length);
        for (uint256 j; j < hs.length; ++j) {
            string[] memory ns = new string[](end);
            uint256 n;
            for (uint256 i; i < end; ++i) {
                uint32 at = d[i].leafIndex;
                if (at >= leaves.length) continue;
                bytes32 key = keccak256(abi.encode(t, leaves[at]));
                Sealed storage s = sealedOf[key];
                if (s.ua != uas[j] || keccak256(bytes(s.seed)) != keccak256(bytes(seeds[hs[j]].id))) continue;
                ns[n] = string.concat(n == 0 ? "" : ",", _noteOut(p, at, s, spentNf[key]));
                ++n;
            }
            parts[j] = string.concat(
                j == 0 ? "" : ",",
                "{",
                _s("seed", seeds[hs[j]].id),
                ",",
                _s("ua", vm.toString(uas[j])),
                ',"notes":[',
                _join(ns, 0, n),
                "]}"
            );
        }
        return _join(parts, 0, hs.length);
    }

    function _noteOut(IZetherPool p, uint32 at, Sealed storage s, bytes32 nf) internal view returns (string memory) {
        if (nf != 0) assertTrue(p.poolNullifier(nf).kind != 0, "the nullifier is published");
        return string.concat(
            "{",
            _n("position", at),
            ",",
            _n("v", s.v),
            ",",
            _s("label", vm.toString(s.label)),
            ",",
            _n("k", s.k),
            ",",
            _n("kemVersion", s.kemVersion),
            ",",
            _b("passed", s.passed),
            ',"nullifier":',
            nf == 0 ? "null" : string.concat('"', vm.toString(nf), '"'),
            "}"
        );
    }

    /// A history of `t` (`extra`: its own fields) with its page sets, appended to the file's histories.
    function _push(string memory name, address t, string memory sets, string memory extra) internal {
        histories = string.concat(
            histories,
            bytes(histories).length == 0 ? "" : ",\n    ",
            "{",
            _s("name", name),
            ",",
            _s("token", vm.toString(t)),
            ",",
            _s("chainUid", vm.toString(NormalZetherToken(t).chainUid())),
            ",",
            _b("creator", creatorTok),
            extra,
            ',"pageSets":[',
            sets,
            "]}"
        );
    }

    function _page(string memory name, address t) internal {
        _push(name, t, _set("final", t), "");
    }

    // ------------------------------------------------------------------ the histories

    /// `a`'s hidden self-deposit and two partial withdraws along its line (the second from the first's change).
    function _ownLine(address t, uint256 a) internal {
        Own memory h1 = _depositHidden(t, a, "");
        uint32 i1 = IZetherPool(t).poolDeposit(h1.label).leafIndex;
        bytes32 nf = _withdraw(t, _spendReq(t, "withdraw", a, _ua(a), i1, _ownOpening(t, h1)), _ua(a), 300, false);
        nf = _withdraw(
            t,
            _spendReq(t, "withdraw", a, _ua(a), i1 + 1, _changeOpening(nf, V - 300, h1.label, 0, 0, false)),
            _ua(a),
            200,
            false
        );
        pend[t][a] += 500;
    }

    /// `a`'s native id's public self-deposit and its ragequit.
    function _publicRagequit(address t, uint256 a) internal {
        Own memory p1 = _depositPublic(t, a, "");
        _ragequit(
            t,
            _spendReq(t, "ragequit", a, _nid(a), IZetherPool(t).poolDeposit(p1.label).leafIndex, _ownOpening(t, p1)),
            _nid(a),
            2,
            p1.nonce,
            V,
            a,
            false
        );
    }

    /// A hidden-amount withdraw to `a` before and after the auditor key's replacement, the second of `b`'s unrelated note.
    function _credits(address t, uint256 a, uint256 b) internal {
        Own memory h2 = _depositHidden(t, a, "");
        _withdrawHidden(
            t,
            _spendReq(t, "withdraw", a, _ua(a), IZetherPool(t).poolDeposit(h2.label).leafIndex, _ownOpening(t, h2)),
            a,
            250
        );
        NormalZetherToken(t)
            .setAuditorKey(
                ZetherKeys.pub(X_AUD2, bls), 1, _auditorPop(NormalZetherToken(t), X_AUD2, 1), EnvKit.codeUidOf(t)
            );
        Own memory h3 = _depositHidden(t, b, "");
        _withdrawHidden(
            t,
            _spendReq(t, "withdraw", b, _ua(b), IZetherPool(t).poolDeposit(h3.label).leafIndex, _ownOpening(t, h3)),
            a,
            150
        );
    }

    /// ZAP-0053's recovery list on a `LINEAGE` token (seeds `a`, `b`): `a`'s hidden self-deposit and two partial withdraws
    /// along its line; `a`'s native id's public self-deposit and its ragequit; `a`'s hidden self-deposit spent by a
    /// hidden-amount withdraw to `a` with the auditor copy; the auditor key replaced; `b`'s hidden self-deposit spent by a
    /// hidden-amount withdraw to `a` (a credit from an unrelated note) under the new key; `a`'s roll-over of both
    /// credits; `a`'s hidden deposit for `b` (a received note).
    function _lineage(string memory name, bool compact, uint256 a, uint256 b) internal {
        vm.record();
        address t = _token(false, compact);
        _fundSeed(t, a);
        _fundSeed(t, b);
        _public(NormalZetherToken(t), seeds[a].native, 10 * V * SCALE);
        _ownLine(t, a);
        _publicRagequit(t, a);
        _credits(t, a, b);
        _rollOver(t, a);
        // a hidden deposit for b: b's received note
        _depositHidden(t, a, string.concat(",", _payee(b, 1)));
        _page(name, t);
    }

    /// On a `CREATOR` token: `a`'s native id's public deposit for `b` (passed, ZAP-0033), `b`'s partial withdraw of it (its
    /// delivery opened), and the ragequit of `b`'s change by the label's depositor alone (review cx-F-3, cx-F-4: proved on
    /// `a`'s handle from its creator opening of the deposit, one hop on, and signed by `a`).
    function _creator(string memory name, bool compact, uint256 a, uint256 b) internal {
        vm.record();
        address t = _token(true, compact);
        _public(NormalZetherToken(t), seeds[a].native, 10 * V * SCALE);
        Own memory p = _depositPublic(t, a, string.concat(",", _payee(b, 1), ',"creator":true'));
        uint32 i = IZetherPool(t).poolDeposit(p.label).leafIndex;
        _withdraw(t, _spendReq(t, "withdraw", b, _ua(b), i, _deliveryOpening(t, i)), _ua(b), 400, true);
        string memory op = _passedOpening(t, _createdInner(t, p, i), i, 1, V - 400, p.label, 1, 0);
        _ragequit(t, _spendReq(t, "ragequit", a, _nid(a), i + 1, op), _nid(a), 2, p.nonce, V - 400, a, true);
        _page(name, t);
    }

    /// U-12 (`above bound`, CTR-ZTH-0019 at `boundBits` 20: a discrete log found in `[0, 2^20]`): `a`'s full-record hidden
    /// self-deposits of `2^20` (at the bound) and `2^20 + 1` (above it), unspent; `b`'s received credits of the same two
    /// amounts, each a hidden-amount withdraw of an own deposit of `2^21` by `a`.
    function _bound(string memory name) internal {
        (uint256 a, uint256 b) = (0, 1);
        vm.record();
        address t = _token(false, false);
        _fundSeedOf(t, a, 1 << 23);
        _depositHiddenOf(t, a, 1 << 20, "");
        _depositHiddenOf(t, a, (1 << 20) + 1, "");
        for (uint64 w = 1 << 20; w <= (1 << 20) + 1; ++w) {
            Own memory o = _depositHiddenOf(t, a, 1 << 21, "");
            _withdrawHidden(
                t,
                _spendReq(t, "withdraw", a, _ua(a), IZetherPool(t).poolDeposit(o.label).leafIndex, _ownOpening(t, o)),
                b,
                w
            );
        }
        _push(name, t, _set("final", t), ',"boundBits":20');
    }

    /// U-10 (`LINEAGE`): `a`'s hidden self-deposit with a dummy delivery beside its hidden deposit for `b` (page set
    /// `unspent`), then the first one's spend (page set `spent`).
    function _dummy(string memory name) internal {
        (uint256 a, uint256 b) = (0, 1);
        vm.record();
        address t = _token(false, false);
        _fundSeed(t, a);
        Own memory o = _depositHidden(t, a, ',"dummy":true');
        _depositHidden(t, a, string.concat(",", _payee(b, 1)));
        string memory sets = _set("unspent", t);
        _withdraw(
            t,
            _spendReq(t, "withdraw", a, _ua(a), IZetherPool(t).poolDeposit(o.label).leafIndex, _ownOpening(t, o)),
            _ua(a),
            100,
            false
        );
        _push(name, t, string.concat(sets, ",", _set("spent", t)), "");
    }

    /// U-12 (Task 10's recheck): leaf index 1 holds `a`'s hidden deposit for `b` in page set `first`, and, from the same
    /// state before it, `a`'s native id's public self-deposit in page set `second`.
    function _replaced(string memory name) internal {
        (uint256 a, uint256 b) = (0, 1);
        vm.record();
        address t = _token(false, false);
        _fundSeed(t, a);
        _public(NormalZetherToken(t), seeds[a].native, 10 * V * SCALE);
        _depositHidden(t, a, "");
        uint256 snap = vm.snapshotState();
        _depositHidden(t, a, string.concat(",", _payee(b, 1)));
        string memory sets = _set("first", t);
        bytes32 first = IZetherPool(t).poolLeaves(1, 1)[0];
        vm.revertToState(snap);
        _depositPublic(t, a, "");
        assertTrue(IZetherPool(t).poolLeaves(1, 1)[0] != first, "index 1 holds another leaf");
        _push(name, t, string.concat(sets, ",", _set("second", t)), "");
    }

    /// `ua` of `kind` funded on `t` (its UA-ledger balance): the registry's `kindOf` and `requireAuthorized` answer for
    /// it by mock (L3 controller call 20n; PoolDepositPublic.t.sol's `test_msigDepositor` route).
    function _groupUA(address t, bytes32 ua, uint16 kind) internal {
        vm.mockCall(address(reg), abi.encodeCall(IUARegistry.kindOf, (ua)), abi.encode(kind));
        vm.mockCall(address(reg), abi.encodeWithSelector(IUARegistry.requireAuthorized.selector, ua), "");
        NormalZetherToken(t).mintToUA(ua, 10 * V * SCALE, EnvKit.codeUidOf(t));
    }

    /// U-10 (`LINEAGE`): the two-seed `msig` M's public deposits, each built by a member's handle of M: member B's on
    /// member A's request of M, A's and B's own self-deposits, B's deposit for `a`'s Zether UA (an outgoing payment);
    /// and a group-key UA's public self-deposit built by `a`'s handle of it.
    function _groups(string memory name) internal {
        _groupsOn(name, false);
    }

    /// [`_groups`] on a `LINEAGE` token, or (`creator`) on a `CREATOR` token, every deposit built with its creator memo
    /// (L3 Task 22's group rows under `CREATOR`).
    function _groupsOn(string memory name, bool creator) internal {
        (uint256 a, uint256 b) = (0, 1);
        string memory c = creator ? ',"creator":true' : "";
        vm.record();
        address t = _token(creator, false);
        _groupUA(t, MSIG_UA, UAKinds.MSIG);
        _groupUA(t, GROUP_UA, UAKinds.BLS12381_MULTI);
        _depositPublicAs(t, b, MSIG_UA, string.concat(",", _payeeOf(a, MSIG_UA, 1), c));
        _depositPublicAs(t, a, MSIG_UA, c);
        _depositPublicAs(t, b, MSIG_UA, c);
        _depositPublicAs(t, b, MSIG_UA, string.concat(",", _payee(a, 1), c));
        _depositPublicAs(t, a, GROUP_UA, c);
        _push(
            name,
            t,
            _set("final", t),
            string.concat(",", _s("msig", vm.toString(MSIG_UA)), ",", _s("group", vm.toString(GROUP_UA)))
        );
    }

    /// Fix rounds 3-4 (R3-1, R3-3, R4-2, R4-4, R4-5) on a `LINEAGE` token at `boundBits` 20: `a`'s native id's public
    /// deposit for `b` on `b`'s request (Task 5's family-1 key), its label built twice and the second build landed (the
    /// first's request named in `unlanded`); `a`'s hidden deposit for `b` beside it; `a`'s hidden full-record
    /// self-deposit of `2^20 + 1` (above the bound). Lines: the hidden deposit's received note and three zero-value
    /// withdraws (ZAP-0021); the public deposit's note (the one whose resend is imported) spent twice; the above-bound
    /// note spent twice. Page sets: `unspent` (the deposits), `full` (every spend), `lastAbsent` (the last spend of each
    /// line absent), `importedAbsent` (both spends of the imported line and the zero-value line's last absent).
    function _imports(string memory name) internal {
        vm.record();
        address t = _token(false, false);
        _fundSeedOf(t, 0, 1 << 22);
        _public(NormalZetherToken(t), seeds[0].native, 10 * V * SCALE);
        string memory unlanded = _publicReq(t, 0, _nid(0), string.concat(",", _payee(1, 1)));
        Own memory p = _depositPublic(t, 0, string.concat(",", _payee(1, 1)));
        assertEq(p.label, vm.parseJsonBytes32(_ffi(unlanded), ".label"), "one label built twice");
        Own memory h = _depositHidden(t, 0, string.concat(",", _payee(1, 2)));
        Own memory x = _depositHiddenOf(t, 0, (1 << 20) + 1, "");
        string memory sets = _set("unspent", t);
        sets = _importSpends(t, p, h, x, sets);
        _push(name, t, sets, string.concat(',"boundBits":20,"unlanded":[', unlanded, "]"));
    }

    /// The leaf index of `o`'s deposit, and the last leaf's.
    function _leafOf(address t, Own memory o) internal view returns (uint32) {
        return IZetherPool(t).poolDeposit(o.label).leafIndex;
    }

    function _last(address t) internal view returns (uint32) {
        return uint32(IZetherPool(t).poolNextIndex() - 1);
    }

    /// The nullifiers of [`_imports`]'s lines, their changes' positions and the two state snapshots.
    struct Lines {
        bytes32 nx;
        bytes32 nh;
        bytes32 np;
        uint32 cx;
        uint32 ch;
        uint32 cp;
        uint256 s1;
        uint256 s2;
    }

    /// [`_imports`]'s spends and page sets after `sets` (seeds `a` 0, `b` 1).
    function _importSpends(address t, Own memory p, Own memory h, Own memory x, string memory sets)
        internal
        returns (string memory)
    {
        Lines memory l;
        string memory q = _ownOpening(t, x);
        q = _spendReq(t, "withdraw", 0, _ua(0), _leafOf(t, x), q);
        l.nx = _withdraw(t, q, _ua(0), 5, false);
        l.cx = _last(t);
        q = _deliveryOpening(t, _leafOf(t, h));
        q = _spendReq(t, "withdraw", 1, _ua(1), _leafOf(t, h), q);
        l.nh = _withdraw(t, q, _ua(1), 0, false);
        q = _changeOpening(l.nh, V, h.label, 2, 1, false);
        q = _spendReq(t, "withdraw", 1, _ua(1), _last(t), q);
        l.nh = _withdraw(t, q, _ua(1), 0, false);
        l.ch = _last(t);
        l.s1 = vm.snapshotState();
        q = _deliveryOpening(t, _leafOf(t, p));
        q = _spendReq(t, "withdraw", 1, _ua(1), _leafOf(t, p), q);
        l.np = _withdraw(t, q, _ua(1), 100, false);
        l.cp = _last(t);
        l.s2 = vm.snapshotState();
        q = _changeOpening(l.nh, V, h.label, 2, 1, false);
        q = _spendReq(t, "withdraw", 1, _ua(1), l.ch, q);
        _withdraw(t, q, _ua(1), 0, false);
        q = _changeOpening(l.np, V - 100, p.label, 1, 1, false);
        q = _spendReq(t, "withdraw", 1, _ua(1), l.cp, q);
        _withdraw(t, q, _ua(1), 100, false);
        q = _changeOpening(l.nx, (1 << 20) - 4, x.label, 0, 0, false);
        q = _spendReq(t, "withdraw", 0, _ua(0), l.cx, q);
        _withdraw(t, q, _ua(0), 5, false);
        sets = string.concat(sets, ",", _set("full", t));
        vm.revertToState(l.s2);
        sets = string.concat(sets, ",", _set("lastAbsent", t));
        vm.revertToState(l.s1);
        return string.concat(sets, ",", _set("importedAbsent", t));
    }

    /// Above the bound of `boundBits` 20.
    uint64 constant ABOVE = (1 << 20) + 1;
    /// The `fvk` word whose creator memo key seals [`_memoUnopened`]'s memos (not a seed's; L3 controller call 20s).
    bytes32 constant FOREIGN_FVK = bytes32(uint256(0xF0E1));

    /// A line of notes under `CREATOR`: its label, the value and leaf index of its current note, the opening of that
    /// note, its owner (seed, `k`, payment KEM version) and every position it took (`positions`).
    struct Line {
        bytes32 label;
        uint64 v;
        uint32 at;
        string op;
        uint256 seed;
        uint256 k;
        uint256 version;
        string positions;
        /// a passed line (seed 1's, ZAP-0033): its root's opening and position, the changes since
        string root;
        uint32 rootAt;
        uint256 hops;
    }

    /// A line from seed 0's hidden deposit of `v` under `CREATOR`: its own, or (`payeeK` != 0) seed 1's on its request
    /// at `payeeK`, opened from the delivery record.
    function _line(address t, uint64 v, uint256 payeeK) internal returns (Line memory l) {
        Own memory o = _depositHiddenOf(
            t, 0, v, payeeK == 0 ? ',"creator":true' : string.concat(",", _payee(1, payeeK), ',"creator":true')
        );
        (l.label, l.v, l.at) = (o.label, v, _leafOf(t, o));
        l.positions = vm.toString(l.at);
        if (payeeK == 0) {
            l.op = _ownOpening(t, o);
        } else {
            (l.seed, l.k, l.version, l.op) = (1, payeeK, 1, _deliveryOpening(t, l.at));
            (l.root, l.rootAt) = (_deliveryInner(t, l.at), l.at);
        }
    }

    /// The owner's partial withdraw of `amount` from the line's current note; the line moves to its change.
    function _step(address t, Line memory l, uint64 amount) internal {
        string memory q = _spendReq(t, "withdraw", l.seed, _ua(l.seed), l.at, l.op);
        bytes32 nf = _withdrawX(t, q, _ua(l.seed), amount, true, "");
        (l.v, l.at) = (l.v - amount, _last(t));
        if (bytes(l.root).length != 0) {
            l.op = _passedOpening(t, l.root, l.rootAt, ++l.hops, l.v, l.label, l.k, l.version);
        } else {
            l.op = _changeOpening(nf, l.v, l.label, l.k, l.version, true);
        }
        l.positions = string.concat(l.positions, ",", vm.toString(l.at));
    }

    /// The owner's in-pool transfer: `amount` withdrawn, the change passed to seed 1 on its request at `k` (with
    /// `foreign`, its creator memo sealed under [`FOREIGN_FVK`]'s key); the line moves to the change, seed 1's to open
    /// from its delivery record.
    function _transfer(address t, Line memory l, uint64 amount, uint256 k, bool foreign) internal {
        string memory q = _spendReq(t, "withdraw", l.seed, _ua(l.seed), l.at, l.op);
        string memory x = string.concat(",", _payee(1, k), ",", _n("change", l.v - amount));
        if (foreign) x = string.concat(x, ",", _s("foreignMemo", vm.toString(FOREIGN_FVK)));
        _withdrawX(t, q, _ua(l.seed), amount, true, x);
        (l.v, l.at, l.seed, l.k, l.version) = (l.v - amount, _last(t), 1, k, 1);
        l.op = _deliveryOpening(t, l.at);
        l.positions = string.concat(l.positions, ",", vm.toString(l.at));
    }

    function _lines(Line[] memory l, string[4] memory names) internal pure returns (string memory out) {
        for (uint256 i; i < l.length; ++i) {
            out = string.concat(out, i == 0 ? "" : ",", '"', names[i], '":[', l[i].positions, "]");
        }
        return string.concat(',"lines":{', out, "}");
    }

    /// Fix rounds 5-7 (R5-2, R5-3, R6-1) on a `CREATOR` token at `boundBits` 20, seeds `a` 0 and `b` 1. Lines: `unpassed`
    /// (`a`'s hidden self-deposit above the bound and its own changes, no delivery record), `passed` (`a`'s hidden deposit
    /// above the bound for `b`, spent by `b`), `transfer` (`a`'s own above the bound, its second spend an in-pool
    /// transfer to `b`, its third `b`'s), `transferUnder` (`V`, its second spend an in-pool transfer to `b`). Runs:
    /// `run1`, `run2`, `full` (one spend of each line per run; `unpassed` spent last in the third); `withheld` (`full`
    /// whose delivery pages stop below the `transfer` change's record); `shortened` (`unpassed`'s last spend discarded:
    /// the tree ends at its change position); `replaced` (that position holds `a`'s public self-deposit).
    function _creatorLines(string memory name) internal {
        vm.record();
        address t = _token(true, false);
        _fundSeedOf(t, 0, 1 << 23);
        _public(NormalZetherToken(t), seeds[0].native, 10 * V * SCALE);
        Line[] memory l = new Line[](4);
        (l[0], l[1], l[2], l[3]) = (_line(t, ABOVE, 0), _line(t, ABOVE, 1), _line(t, ABOVE, 0), _line(t, V, 0));
        _step(t, l[0], 5);
        _step(t, l[1], 5);
        _step(t, l[2], 5);
        _step(t, l[3], 100);
        string memory sets = _set("run1", t);
        _step(t, l[0], 5);
        _step(t, l[1], 5);
        _transfer(t, l[2], 5, 2, false);
        uint64 end = IZetherPool(t).poolDeliveryCount() - 1;
        _transfer(t, l[3], 100, 3, false);
        sets = string.concat(sets, ",", _set("run2", t));
        _step(t, l[1], 5);
        _step(t, l[2], 5);
        uint256 snap = vm.snapshotState();
        _step(t, l[0], 5);
        sets = string.concat(sets, ",", _set("full", t), ",", _setTo("withheld", t, end));
        string memory lines = _lines(l, ["unpassed", "passed", "transfer", "transferUnder"]);
        vm.revertToState(snap);
        sets = string.concat(sets, ",", _set("shortened", t));
        _depositPublic(t, 0, ',"creator":true');
        _push(name, t, string.concat(sets, ",", _set("replaced", t)), string.concat(',"boundBits":20', lines));
    }

    /// Fix round 7 (R7-3) on a `CREATOR` token at `boundBits` 20: `a`'s own lines above (`transfer`) and under the bound
    /// (`transferUnder`), each spent once, then an in-pool transfer to `b` whose delivery record has valid lengths and a
    /// creator memo sealed under another key's (it does not open under `a`'s creator memo key).
    function _memoUnopened(string memory name) internal {
        vm.record();
        address t = _token(true, false);
        _fundSeedOf(t, 0, 1 << 22);
        Line[] memory l = new Line[](2);
        (l[0], l[1]) = (_line(t, ABOVE, 0), _line(t, V, 0));
        _step(t, l[0], 5);
        _step(t, l[1], 100);
        _transfer(t, l[0], 5, 2, true);
        _transfer(t, l[1], 100, 3, true);
        _push(
            name,
            t,
            _set("final", t),
            string.concat(',"boundBits":20', _lines(l, ["transfer", "transferUnder", "", ""]))
        );
    }

    /// Fix round 7 (R7-1, R7-2) on `CREATOR` tokens at `boundBits` 20: `no_deliveries`, `a`'s hidden self-deposit above
    /// the bound (no dummy) and its own partial withdraw, nothing else (delivery count 0); `delivery_above_change`, the
    /// same, then `a`'s hidden deposit of `V` for `b`: the first delivery record lies above the change's position.
    function _deliveryEdges() internal {
        for (uint256 i; i < 2; ++i) {
            vm.record();
            address t = _token(true, false);
            _fundSeedOf(t, 0, 1 << 22);
            Line[] memory l = new Line[](1);
            l[0] = _line(t, ABOVE, 0);
            _step(t, l[0], 5);
            if (i == 1) _depositHiddenOf(t, 0, V, string.concat(",", _payee(1, 1), ',"creator":true'));
            assertEq(IZetherPool(t).poolDeliveryCount(), i, "the delivery count");
            _push(
                i == 0 ? "no_deliveries" : "delivery_above_change",
                t,
                _set("final", t),
                string.concat(',"boundBits":20', _lines(l, ["unpassed", "", "", ""]))
            );
        }
    }

    /// L3 Task 22 (ZAP-0021, ZAP-0053 (2)): on a `LINEAGE` token `a`'s hidden self-deposit of `V` withdrawn whole to its
    /// own account (its change of 0 live: page set `zeroLive`), then that zero change spent by a zero-value withdraw (page
    /// set `zeroSpent`).
    function _zeroLine(string memory name) internal {
        vm.record();
        address t = _token(false, false);
        _fundSeed(t, 0);
        Own memory o = _depositHidden(t, 0, "");
        string memory q = _spendReq(t, "withdraw", 0, _ua(0), _leafOf(t, o), _ownOpening(t, o));
        bytes32 nf = _withdraw(t, q, _ua(0), V, false);
        string memory sets = _set("zeroLive", t);
        q = _spendReq(t, "withdraw", 0, _ua(0), _last(t), _changeOpening(nf, 0, o.label, 0, 0, false));
        _withdraw(t, q, _ua(0), 0, false);
        _push(name, t, string.concat(sets, ",", _set("zeroSpent", t)), "");
    }

    /// More notes than one command takes entries (L3 controller call 12, `POOL_KEPT_MAX` 1,024).
    uint256 constant MANY = 1025;

    /// L3 Task 22 (R4-3, controller call 12, Task 24's page bound): on a `LINEAGE` token `a`'s native id's [`MANY`] public
    /// deposits for `b` on its request at `k` 1 (one prover call), then `b`'s partial withdraw of 100 from the last one
    /// (its change the last leaf): more than one command's entries, eleven pages of leaves. Gas metering is paused for
    /// this history alone (its 1,025 deposits and its page set of ~10,000 words pass the test's gas limit; a writer's gas
    /// is no figure of anything).
    function _manyImports(string memory name) internal {
        vm.pauseGasMetering();
        vm.record();
        address t = _token(false, false);
        _public(NormalZetherToken(t), seeds[0].native, (MANY + 10) * V * SCALE);
        this.manyDeposits(t);
        uint32 last = _last(t);
        string memory q = _spendReq(t, "withdraw", 1, _ua(1), last, _deliveryOpening(t, last));
        _withdraw(t, q, _ua(1), 100, false);
        _push(name, t, _set("final", t), string.concat(",", _n("count", MANY)));
        vm.resumeGasMetering();
    }

    /// [`_manyImports`]' deposits in their own call (its memory, the prover's answer of every calldata, freed after).
    function manyDeposits(address t) external {
        require(msg.sender == address(this), "the writer's own call");
        string memory r = _ffi(_publicReq(t, 0, _nid(0), string.concat(",", _payee(1, 1), ",", _n("count", MANY))));
        bytes[] memory cd = vm.parseJsonBytesArray(r, ".calldata");
        Sealed[] memory ns = abi.decode(vm.parseJson(r, ".note"), (Sealed[]));
        assertEq(cd.length, MANY, "one calldata per deposit");
        assertEq(ns.length, MANY, "one sealed note per deposit");
        for (uint256 i; i < cd.length; ++i) {
            (bool ok, bytes memory ret) = t.call(cd[i]);
            _ok(ok, ret, "mtxPoolDepositPublic");
            _keep(t, ns[i]);
        }
    }

    /// L3 Task 23 (ZAP-0074 `zetherPoolLinkRead`; ZAP-0013, ZAP-0040, ZAP-0065): on a `LINEAGE` token with `auditorLink`
    /// on, `a`'s hidden self-deposits each spent with the link: hidden-amount withdraws to `a` with the auditor copy
    /// (250), without it (150) and a zero payout with it; a public-amount withdraw (100); the auditor key replaced
    /// (`X_AUD2`, epoch 1); a hidden-amount withdraw with the copy (120) under the new key.
    function _linked(string memory name) internal {
        uint256 a = 0;
        linked = true;
        vm.record();
        address t = _token(false, false);
        _fundSeed(t, a);
        uint64[3] memory w = [uint64(250), 150, 0];
        for (uint256 i; i < 3; ++i) {
            Own memory o = _depositHidden(t, a, "");
            _withdrawHiddenX(t, _spendReq(t, "withdraw", a, _ua(a), _leafOf(t, o), _ownOpening(t, o)), a, w[i], i != 1);
        }
        Own memory p = _depositHidden(t, a, "");
        _withdraw(t, _spendReq(t, "withdraw", a, _ua(a), _leafOf(t, p), _ownOpening(t, p)), _ua(a), 100, false);
        NormalZetherToken(t)
            .setAuditorKey(
                ZetherKeys.pub(X_AUD2, bls), 1, _auditorPop(NormalZetherToken(t), X_AUD2, 1), EnvKit.codeUidOf(t)
            );
        Own memory q = _depositHidden(t, a, "");
        _withdrawHidden(t, _spendReq(t, "withdraw", a, _ua(a), _leafOf(t, q), _ownOpening(t, q)), a, 120);
        _page(name, t);
        linked = false;
    }

    /// The request's `auditor`: `t`'s auditor key, in the histories whose hidden deposits carry the copy.
    function _copyFor(address t) internal view returns (string memory) {
        return audited
            ? string.concat(',"auditor":{', _s("key", vm.toString(NormalZetherToken(t).auditorKey())), "}")
            : "";
    }

    /// `t`'s auditor key replaced by the first seed's Zether key of `account`, for `epoch`.
    function _auditedBy(address t, uint256 account, uint32 epoch) internal {
        string memory r = _ffi(
            string.concat(
                "{",
                _s("cmd", "auditor"),
                ",",
                _s("seed", seeds[0].id),
                ",",
                _n("account", account),
                ",",
                _loc(t),
                ",",
                _n("epoch", epoch),
                "}"
            )
        );
        NormalZetherToken(t)
            .setAuditorKey(vm.parseJsonBytes(r, ".key"), epoch, vm.parseJsonBytes(r, ".pop"), EnvKit.codeUidOf(t));
    }

    /// L4 Task 27 (ZAP-0077's rotation): on a `LINEAGE` token with `auditorLink` on, under the auditor of epoch 1 (the first
    /// seed's account 2) `a`'s hidden deposit spent by a hidden-amount withdraw (250) and a second one left unspent; under
    /// the auditor of epoch 2 (account 3) a third, spent by one of 120. Every deposit and credit has its proved copy.
    function _auditors(string memory name, bool compact) internal {
        uint256 a = 0;
        (linked, audited) = (true, true);
        vm.record();
        address t = _token(false, compact);
        _fundSeed(t, a);
        _auditedBy(t, 2, 1);
        Own memory o = _depositHidden(t, a, "");
        _withdrawHidden(t, _spendReq(t, "withdraw", a, _ua(a), _leafOf(t, o), _ownOpening(t, o)), a, 250);
        _depositHidden(t, a, "");
        _auditedBy(t, 3, 2);
        Own memory q = _depositHidden(t, a, "");
        _withdrawHidden(t, _spendReq(t, "withdraw", a, _ua(a), _leafOf(t, q), _ownOpening(t, q)), a, 120);
        _page(name, t);
        (linked, audited) = (false, false);
    }

    /// History `i` in its own call (a fresh memory frame: the histories' strings never add up in one), seeds `a` 0,
    /// `b` 1.
    function history(uint256 i) external {
        require(msg.sender == address(this), "the writer's own call");
        groupHistory = i == 7 || i == 13;
        if (i == 0) _lineage("lineage_bundle", false, 0, 1);
        else if (i == 1) _creator("creator_bundle", false, 0, 1);
        else if (i == 2) _lineage("lineage_compact", true, 0, 1);
        else if (i == 3) _creator("creator_compact", true, 0, 1);
        else if (i == 4) _bound("bound_bundle");
        else if (i == 5) _dummy("dummy_lineage");
        else if (i == 6) _replaced("replaced_leaf");
        else if (i == 7) _groups("group_uas");
        else if (i == 8) _imports("import_lines");
        else if (i == 9) _creatorLines("creator_lines");
        else if (i == 10) _memoUnopened("memo_unopened");
        else if (i == 11) _deliveryEdges();
        else if (i == 12) _zeroLine("zero_line");
        else if (i == 13) _groupsOn("creator_groups", true);
        else if (i == 14) _manyImports("many_imports");
        else if (i == 15) _linked("link_lineage");
        else if (i == 16) _auditors("auditors_bundle", false);
        else _auditors("auditors_compact", true);
    }

    function test_poolStateVectors() public {
        _seed("pq_kat", 0, address(0x5EED01));
        _seed("bip39_test", 0, address(0x5EED02));
        for (uint256 i; i < 18; ++i) {
            this.history(i);
        }
        string memory out = string.concat(
            '{\n  "comment": "Written by smartcontracts/evm/test/zether/pool/PoolStateVectors.t.sol (POOL_STATE_VECTORS=1), do not edit: the raw storage words and created code of the pool histories the reading calls take (zether-pool L3 Task 20); proofs by clients/ua-rs/examples/zether_pool_history.rs; per page set, expect: per handle, the notes poolScan finds, from the notes the prover sealed (review C-10). Test keys and test seeds only. UNAUDITED.",\n  ',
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

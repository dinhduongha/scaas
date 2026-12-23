// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {UARegistry} from "../../src/ua/UARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {Secp256k1Verifier} from "../../src/ua/verifiers/Secp256k1Verifier.sol";
import {Musig2Secp256k1Verifier} from "../../src/ua/verifiers/Musig2Secp256k1Verifier.sol";
import {BlsMultiBls12381Verifier} from "../../src/ua/verifiers/BlsMultiBls12381Verifier.sol";
import {UARegistryBase, MockWallet} from "./UARegistryBase.sol";
import {GroupFixtures} from "./GroupFixtures.sol";
import {UACall} from "./UACall.sol";
import {BlsMultiKit} from "./BlsMultiKit.sol";

/// zether-pool L3 Task 7 (controller call (a), 2026-12-14): the published-request check's rows of ZAP-0076 as storage words
/// at the pinned layout (`UAStoreLayout.t.sol`), written by the registry itself. Real registrations and real
/// `setPaymentKemKey` / `setPaymentRequest` calls; each row is the words and the pointer code a payer reads for one payee
/// (`registrationOf`, an `msig`'s `msigStateOf` / `msigAt` / `memberAccepted`, `paymentKemAt`, `paymentRequests`), taken by
/// the state-diff recorder; a substituted row is what a node serving forged words gives (`vm.store` on a snapshot, or the
/// words of two registries combined). `PAY_STATE_VECTORS=1` writes `smartcontracts/vectors/ua/payment_request_state.json`;
/// otherwise the test regenerates every line and compares it with the file (the `--check`). The KEM keys and `aK` words
/// are genuine ones of `zether-pool/derivations.json`. No `src/` change. UNAUDITED.
///
/// pqz-pool L3 Task 7 (controller call 6: one check for both families): the same rows for payment KEM family 2,
/// `PAY_STATE_VECTORS=1` writing `ua/payment_request_state_family2.json` (`test_paymentRequestStateFamily2`), with
/// `k = 2^32 − 1` and `k = 0` rows; key A the PQZ pool's genuine family-2 key of `pqz-pool/<set>/requests.json` (one
/// key at every set), key B another canonical KEM key (`zether-pool/derivations.json`'s), `aK` the genuine 64-byte
/// words of `pqz-pool/n2048-kmax1024/requests.json`'s published rows (every word below each pool set's `q`).
contract PaymentRequestStateTest is UARegistryBase, GroupFixtures {
    address internal constant REG_P = 0x5CA0000000000000000000000000000000000071;
    address internal constant REG_Q = 0x5CA0000000000000000000000000000000000072;
    uint16 internal constant SECP = UAKinds.SECP256K1;
    uint16 internal constant BLSM = UAKinds.BLS12381_MULTI;
    uint256 internal constant ALICE_K = 0xA11CE;
    uint256 internal constant BOB_K = 0xB0B;
    uint256 internal constant WALLET_K = 0xC0C;

    string internal path;
    bool internal writing;
    UARegistry internal rp; // the registry every payee is registered on
    UARegistry internal rq; // the same chain word: the msig G with key B at version 1
    bytes32 internal chain;
    address internal token;
    bytes internal kemA;
    bytes internal kemB;
    bytes internal aK1;
    bytes internal aK2;
    uint8 internal fam; // the payment KEM family of every record and read
    uint32 internal kq; // `k` of every request `_publish` writes

    // the reads of one view session
    bytes32[] internal slots;
    bytes32[] internal values;
    address[] internal ptrs;
    // their positions + 1 (a lookup instead of a scan: a row of an msig of 300 versions reads thousands of words)
    mapping(bytes32 => uint256) internal slotAt;
    mapping(address => uint256) internal ptrAt;

    struct Payee {
        UARegistry r;
        bytes32 ua;
        uint16 kind;
        uint256 slotCount; // an msig's slots (memberAccepted), else 0
        uint64 msigVersion; // the current structure version of an msig
    }

    // ----- fixtures -----

    function _fixture() internal {
        string memory d = vm.readFile("../vectors/zether-pool/derivations.json");
        chain = vm.parseJsonBytes32(d, ".fixture.chainUid");
        token = vm.parseJsonAddress(d, ".fixture.token");
        kemA = vm.parseJsonBytes(d, ".paymentKem[0].versions[0].kemPk");
        kemB = vm.parseJsonBytes(d, ".paymentKem[0].versions[1].kemPk");
        aK1 = abi.encodePacked(vm.parseJsonBytes32(d, ".seeds[0].versions[0].addresses[0].a"));
        aK2 = abi.encodePacked(vm.parseJsonBytes32(d, ".seeds[0].versions[0].addresses[1].a"));
        (fam, kq) = (1, 1);
        UARegistry.KindConfig[] memory c = new UARegistry.KindConfig[](3);
        c[0] = UARegistry.KindConfig(SECP, address(new Secp256k1Verifier()), 400_000, false, 0);
        c[1] = UARegistry.KindConfig(MS, address(new Musig2Secp256k1Verifier()), 400_000, false, 0);
        c[2] = UARegistry.KindConfig(BLSM, address(new BlsMultiBls12381Verifier()), 330_000, false, 0);
        rp = _deploy(REG_P, chain, address(0), false, BUDGET, address(0), true, c);
        rq = _deploy(REG_Q, chain, address(0), false, BUDGET, address(0), true, c);
    }

    /// Family 2: key A the PQZ pool's, key B `derivations.json`'s key A, `aK` the n2048 published rows' (module doc).
    function _fixture2() internal {
        _fixture();
        string memory q = vm.readFile("../vectors/pqz-pool/n2048-kmax1024/requests.json");
        assertEq(vm.parseJsonString(q, ".requests[40].name"), "published/genuine");
        assertEq(vm.parseJsonString(q, ".requests[41].name"), "published/k-max");
        kemB = kemA;
        kemA = vm.parseJsonBytes(q, ".requests[40].fields.kemPk");
        aK1 = vm.parseJsonBytes(q, ".requests[40].fields.aK");
        aK2 = vm.parseJsonBytes(q, ".requests[41].fields.aK");
        fam = 2;
    }

    function _secpKey(string memory label) internal returns (uint256 k, bytes memory key) {
        k = uint256(keccak256(bytes(label))) % N_K1;
        Vm.Wallet memory w = vm.createWallet(k);
        key = abi.encodePacked(w.publicKeyX, w.publicKeyY);
    }

    function _secp(UARegistry r, string memory label) internal returns (bytes32 u, uint256 k) {
        bytes memory key;
        (k, key) = _secpKey(label);
        u = UACall.register(
            r,
            SECP,
            key,
            _none(),
            _ecdsa(k, UAKinds.uaMessage(SECP, UAKinds.PURPOSE_POP_V2, _regDigest(UAKinds.uaOf(SECP, key), SECP))),
            ""
        );
    }

    /// An `msig` of `alice`'s EOA and `second` (an EOA or an ERC-1271 wallet), every slot accepted.
    function _msig(UARegistry r, uint16 t, Member memory second, uint256 secondK)
        internal
        returns (bytes32 u, bytes memory d)
    {
        Member[] memory m = new Member[](2);
        m[0] = Member(UAKinds.EVM_EOA, _pad(vm.addr(ALICE_K)), 1);
        m[1] = second;
        d = _msigKey(t, m);
        u = UACall.register(r, UAKinds.MSIG, d, _none(), "", "");
        r.acceptMembership(u, _acceptEoaSig(d, ALICE_K));
        r.acceptMembership(
            u,
            IUARegistry.MemberSig(
                _indexOf(d, second.id),
                new IUARegistry.InnerSig[](0),
                _ecdsa(secondK, UAKinds.membershipDigest(u, second.id))
            )
        );
    }

    function _eoa(uint256 k) internal pure returns (Member memory) {
        return Member(UAKinds.EVM_EOA, _pad(vm.addr(k)), 1);
    }

    /// The quorum's signature over a portable payment record digest `rd`: each native member signs `rd` itself.
    function _msigSig(bytes memory d, uint256[] memory keys, bytes32[] memory ids, bytes32 rd)
        internal
        pure
        returns (IUARegistry.UASig memory s)
    {
        s.members = new IUARegistry.MemberSig[](ids.length);
        for (uint256 i; i < ids.length; ++i) {
            s.members[i] =
                IUARegistry.MemberSig(_indexOf(d, ids[i]), new IUARegistry.InnerSig[](0), _ecdsa(keys[i], rd));
        }
        if (s.members.length == 2 && s.members[0].index > s.members[1].index) {
            (s.members[0], s.members[1]) = (s.members[1], s.members[0]);
        }
    }

    function _aliceSig(bytes memory d, bytes32 rd) internal pure returns (IUARegistry.UASig memory) {
        return _msigSig(d, _one(ALICE_K), _oneId(ALICE_K), rd);
    }

    function _one(uint256 k) internal pure returns (uint256[] memory a) {
        a = new uint256[](1);
        a[0] = k;
    }

    function _oneId(uint256 k) internal pure returns (bytes32[] memory a) {
        a = new bytes32[](1);
        a[0] = _pad(vm.addr(k));
    }

    function _reqDigest(bytes32 u, uint32 seq, bytes32 kh, bytes memory aK) internal view returns (bytes32) {
        return UAKinds.paymentRequestDigest(u, fam, chain, token, seq, 1, kh, kq, aK);
    }

    function _kemSig(uint16 kind, bytes32 rd, uint256 k) internal pure returns (IUARegistry.UASig memory s) {
        s.signature = _ecdsa(k, UAKinds.uaMessage(kind, UAKinds.PURPOSE_PAYMENT_KEM, rd));
    }

    /// `setPaymentKemKey` of `(u, fam, version 1)`.
    function _setKem(UARegistry r, bytes32 u, bytes memory kem, IUARegistry.UASig memory s) internal {
        r.setPaymentKemKey(u, fam, 1, UACall.kem(kem), s);
    }

    /// `setPaymentRequest` of `(u, fam, token)` at `seq`, version 1, `k` `kq`, `aK1`.
    function _publish(UARegistry r, bytes32 u, uint32 seq, bytes32 kh, IUARegistry.UASig memory s) internal {
        r.setPaymentRequest(u, fam, chain, token, seq, 1, kh, kq, aK1, s);
    }

    // ----- the reads -----

    function _clear() internal {
        for (uint256 i; i < slots.length; ++i) {
            delete slotAt[slots[i]];
        }
        for (uint256 i; i < ptrs.length; ++i) {
            delete ptrAt[ptrs[i]];
        }
        delete slots;
        delete values;
        delete ptrs;
    }

    /// Runs `data` on `r` under the state-diff recorder and adds the storage words of `r` it read and every account whose
    /// code it read (the `SSTORE2` pointers), each once.
    function _read(UARegistry r, bytes memory data) internal {
        vm.startStateDiffRecording();
        (bool ok,) = address(r).call(data);
        VmSafe.AccountAccess[] memory a = vm.stopAndReturnStateDiff();
        require(ok, "view");
        for (uint256 i; i < a.length; ++i) {
            VmSafe.AccountAccessKind k = a[i].kind;
            if (k == VmSafe.AccountAccessKind.Extcodecopy || k == VmSafe.AccountAccessKind.Extcodesize) {
                _ptr(a[i].account);
            }
            for (uint256 j; j < a[i].storageAccesses.length; ++j) {
                VmSafe.StorageAccess memory s = a[i].storageAccesses[j];
                if (s.account == address(r) && !s.isWrite) _word(s.slot, s.previousValue);
            }
        }
    }

    function _word(bytes32 slot, bytes32 v) internal {
        uint256 at = slotAt[slot];
        if (at != 0) {
            require(values[at - 1] == v, "one value per slot");
            return;
        }
        slots.push(slot);
        values.push(v);
        slotAt[slot] = slots.length;
    }

    function _ptr(address p) internal {
        if (p.code.length == 0 || ptrAt[p] != 0) return;
        ptrs.push(p);
        ptrAt[p] = ptrs.length;
    }

    function _readKey(Payee memory p) internal {
        _read(p.r, abi.encodeWithSignature("registrationOf(bytes32)", p.ua));
        if (p.kind != UAKinds.MSIG) return;
        _read(p.r, abi.encodeWithSignature("msigStateOf(bytes32)", p.ua));
        for (uint64 v; v <= p.msigVersion; ++v) {
            _read(p.r, abi.encodeWithSignature("msigAt(bytes32,uint64)", p.ua, v));
        }
        for (uint256 i; i < p.slotCount; ++i) {
            _read(p.r, abi.encodeWithSignature("memberAccepted(bytes32,uint256)", p.ua, i));
        }
    }

    function _readKem(Payee memory p) internal {
        _read(p.r, abi.encodeWithSignature("paymentKemAt(bytes32,uint8,uint64)", p.ua, fam, uint64(1)));
    }

    function _readRequest(Payee memory p, uint32 seq) internal {
        _read(
            p.r,
            abi.encodeWithSignature(
                "paymentRequests(bytes32,uint8,address,uint256,uint256)", p.ua, fam, token, uint256(seq), uint256(1)
            )
        );
    }

    function _readAll(Payee memory p, uint32 seq) internal {
        _readKey(p);
        _readKem(p);
        _readRequest(p, seq);
    }

    // ----- the rows -----

    function _q(string memory s) internal pure returns (string memory) {
        return string.concat("\"", s, "\"");
    }

    function _hx(bytes memory b) internal pure returns (string memory) {
        return _q(vm.toString(b));
    }

    /// One row on one line, from the reads collected since the last `_clear`.
    function _row(string memory name, string memory outcome, bool agreed, Payee memory p, uint32 seq, bool last)
        internal
    {
        string memory w;
        for (uint256 i; i < slots.length; ++i) {
            w = string.concat(
                w, i == 0 ? "" : ",", "[", _hx(abi.encodePacked(slots[i])), ",", _hx(abi.encodePacked(values[i])), "]"
            );
        }
        string memory c;
        for (uint256 i; i < ptrs.length; ++i) {
            c = string.concat(c, i == 0 ? "" : ",", "[", _hx(abi.encodePacked(ptrs[i])), ",", _hx(ptrs[i].code), "]");
        }
        _line(
            string.concat(
                "{\"name\": ",
                _q(name),
                ", \"outcome\": ",
                _q(outcome),
                ", \"agreed\": ",
                agreed ? "true" : "false",
                ", \"payee\": ",
                _hx(abi.encodePacked(p.ua)),
                ", \"kind\": ",
                vm.toString(uint256(p.kind)),
                ", \"family\": ",
                vm.toString(uint256(fam)),
                ", \"seq\": ",
                vm.toString(uint256(seq)),
                ", \"kemVersion\": 1, \"words\": [",
                w,
                "], \"code\": [",
                c,
                last ? "]}" : "]},"
            )
        );
        _clear();
    }

    function _line(string memory s) internal {
        if (writing) vm.writeLine(path, s);
        else assertEq(vm.readLine(path), s, "payment_request_state.json differs: rerun with PAY_STATE_VECTORS=1");
    }

    // ----- the payees -----

    /// A secp256k1 UA, key A at version 1, two requests (seq 0, 1).
    function _secpPayee() internal returns (Payee memory p) {
        (bytes32 u, uint256 k) = _secp(rp, "scaas.vectors.payment-request-state.secp");
        _setKem(rp, u, kemA, _kemSig(SECP, UAKinds.paymentKemRecordDigest(u, fam, 1, kemA), k));
        for (uint32 s; s < 2; ++s) {
            bytes32 kh = s == 0 ? bytes32(0) : keccak256(kemA);
            _publish(rp, u, s, kh, _kemSig(SECP, _reqDigest(u, s, kh, aK1), k));
        }
        p = Payee(rp, u, SECP, 0, 0);
    }

    /// The slot of `payReq[u][fam][token][seq]`'s word `w` (UAStoreLayout: slot 30, stride 4).
    function _reqSlot(bytes32 u, uint32 seq, uint256 w) internal view returns (bytes32) {
        bytes32 base =
            keccak256(abi.encode(token, keccak256(abi.encode(uint256(fam), keccak256(abi.encode(u, uint256(30)))))));
        return bytes32(uint256(keccak256(abi.encode(base))) + 4 * seq + w);
    }

    function _m(bytes32 k, uint256 slot) internal pure returns (bytes32) {
        return keccak256(abi.encode(k, slot));
    }

    function _copy(address r, bytes32 from, bytes32 to) internal {
        vm.store(r, to, vm.load(r, from));
    }

    /// Copies `v`'s registration (records, reg) and its version-1 payment KEM record of `fam` (payKem, payKemHash) onto `u`'s
    /// slots: a node serving another UA's key data and KEM record as `u`'s.
    function _serveAs(address r, bytes32 v, bytes32 u) internal {
        _copy(r, _m(v, 0), _m(u, 0));
        _copyArray(r, _m(v, 6), _m(u, 6));
        _copyArray(
            r,
            keccak256(abi.encode(uint256(1), keccak256(abi.encode(uint256(fam), _m(v, 27))))),
            keccak256(abi.encode(uint256(1), keccak256(abi.encode(uint256(fam), _m(u, 27)))))
        );
        _copy(
            r,
            keccak256(abi.encode(uint256(1), keccak256(abi.encode(uint256(fam), _m(v, 28))))),
            keccak256(abi.encode(uint256(1), keccak256(abi.encode(uint256(fam), _m(u, 28)))))
        );
    }

    function _copyArray(address r, bytes32 from, bytes32 to) internal {
        uint256 n = uint256(vm.load(r, from));
        vm.store(r, to, bytes32(n));
        for (uint256 i; i < n; ++i) {
            _copy(r, bytes32(uint256(keccak256(abi.encode(from))) + i), bytes32(uint256(keccak256(abi.encode(to))) + i));
        }
    }

    function test_paymentRequestState() public {
        _fixture();
        _open("payment_request_state.json", COMMENT_1);
        _secpRows();
        _msigRows();
        _memberRows();
        _groupRows();
        _kemHashRows();
        _close();
    }

    /// Family 2 (pqz-pool L3 Task 7): the same rows, then `k = 2^32 − 1` and `k = 0`.
    function test_paymentRequestStateFamily2() public {
        _fixture2();
        _open("payment_request_state_family2.json", COMMENT_2);
        _secpRows();
        _msigRows();
        _memberRows();
        _groupRows();
        _kemHashRows();
        _kRows();
        _close();
    }

    string internal constant COMMENT_1 =
        "\"_comment\": \"GENERATED by smartcontracts/evm/test/ua/PaymentRequestState.t.sol (PAY_STATE_VECTORS=1), do not edit. zether-pool L3 Task 7: the published-request check's rows of ZAP-0076 (ZAP-0054's payer rule) as the registry's storage words at the layout UAStoreLayout.t.sol pins (UAStore.Layout at slot 0) and the code of every SSTORE2 pointer read, per payee: what registrationOf (an msig: msigStateOf, msigAt for every version, memberAccepted for every slot), paymentKemAt(ua, 1, 1) and paymentRequests(ua, 1, token, seq, 1) read. words: [slot, value]; code: [address, runtime code]. outcome: built (the request form is built), or the refusal. agreed: the caller's majority flag (ARCH-POS-0015). UNAUDITED.\",";
    string internal constant COMMENT_2 =
        "\"_comment\": \"GENERATED by smartcontracts/evm/test/ua/PaymentRequestState.t.sol (PAY_STATE_VECTORS=1, test_paymentRequestStateFamily2), do not edit. pqz-pool L3 Task 7: the published-request check's rows of PQP-0115 (ZAP-0054's payer rule, one check for both families) for payment KEM family 2, as the registry's storage words at the layout UAStoreLayout.t.sol pins (UAStore.Layout at slot 0) and the code of every SSTORE2 pointer read, per payee: what registrationOf (an msig: msigStateOf, msigAt for every version, memberAccepted for every slot), paymentKemAt(ua, 2, 1) and paymentRequests(ua, 2, token, seq, 1) read. Key A the PQZ pool's family-2 key of pqz-pool/<set>/requests.json, key B another canonical KEM key; aK the genuine words of pqz-pool/n2048-kmax1024/requests.json's published rows, each below every pool set's q. words: [slot, value]; code: [address, runtime code]. outcome: built (the request form is built), or the refusal. agreed: the caller's majority flag (ARCH-POS-0015). UNAUDITED.\",";

    function _open(string memory file, string memory comment) internal {
        path = string.concat(vm.projectRoot(), "/../vectors/ua/", file);
        writing = vm.envOr("PAY_STATE_VECTORS", false);
        if (writing) vm.writeFile(path, "");
        _line("{");
        _line(comment);
        _line(
            string.concat(
                "\"chainUid\": ", _hx(abi.encodePacked(chain)), ", \"token\": ", _hx(abi.encodePacked(token)), ","
            )
        );
        _line("\"rows\": [");
    }

    function _close() internal {
        _line("]");
        _line("}");
        if (!writing) assertEq(vm.readLine(path), "", "the file ends there");
    }

    /// A secp256k1 UA with key A at version 1: seq 0 at `k = 2^32 − 1` (`aK2`, the n2048 `published/k-max` words, naming
    /// key A), taken; seq 1 at `k = 0` (the registry stores any `k`), refused by the request form (`Argument`).
    function _kRows() internal {
        (bytes32 u, uint256 k) = _secp(rp, "scaas.vectors.payment-request-state.k");
        _setKem(rp, u, kemA, _kemSig(SECP, UAKinds.paymentKemRecordDigest(u, fam, 1, kemA), k));
        bytes memory a1 = aK1;
        (kq, aK1) = (type(uint32).max, aK2);
        _publish(rp, u, 0, keccak256(kemA), _kemSig(SECP, _reqDigest(u, 0, keccak256(kemA), aK1), k));
        (kq, aK1) = (0, a1);
        _publish(rp, u, 1, 0, _kemSig(SECP, _reqDigest(u, 1, 0, aK1), k));
        Payee memory p = Payee(rp, u, SECP, 0, 0);
        _readAll(p, 0);
        _row("secp256k1/k-max", "built", false, p, 0, false);
        _readAll(p, 1);
        _row("secp256k1/k-zero", "Argument", false, p, 1, true);
    }

    function _secpRows() internal {
        Payee memory p = _secpPayee();
        _readAll(p, 1);
        _row("secp256k1/honest", "built", false, p, 1, false);
        _readAll(p, 0);
        _row("secp256k1/older-request", "built", false, p, 0, false);
        uint256 snap = vm.snapshotState();
        vm.store(address(rp), _reqSlot(p.ua, 1, 1), bytes32(aK2));
        _readAll(p, 1);
        _row("secp256k1/substituted-aK", "AnonRequestUnverified", false, p, 1, false);
        vm.revertToState(snap);
        // another UA's genuine key data and KEM record (key B at version 1, its hash) served as the payee's
        (bytes32 v, uint256 k) = _secp(rp, "scaas.vectors.payment-request-state.other");
        _setKem(rp, v, kemB, _kemSig(SECP, UAKinds.paymentKemRecordDigest(v, fam, 1, kemB), k));
        _serveAs(address(rp), v, p.ua);
        _readAll(p, 1);
        _row("secp256k1/substituted-kemPk-and-key-data-of-another-ua", "AnonRequestUnverified", false, p, 1, false);
        vm.revertToState(snap);
        _isolatingRows(p);
    }

    /// The code of the pointer read since the last `_clear` of length `n` whose byte `at` is `b` (`at` 0: any).
    function _ptrOf(uint256 n, uint256 at, bytes1 b) internal view returns (address a, bytes memory c) {
        for (uint256 i; i < ptrs.length; ++i) {
            c = ptrs[i].code;
            if (c.length == n && (at == 0 || c[at] == b)) return (ptrs[i], c);
        }
        revert("no such pointer");
    }

    function _put(bytes memory c, uint256 at, bytes memory b) internal pure {
        for (uint256 i; i < b.length; ++i) {
            c[at + i] = b[i];
        }
    }

    /// Review C-2 (ZAP-0076's published-request check, 11b): rows each refused by one check alone, the forged pointer code a
    /// node serves (`vm.etch` on a snapshot); twin `secp256k1/honest`. (1) The payment KEM record's stored signature one
    /// byte off. (2) The blob holds another secp256k1 key's data; the KEM record and the request are signed by that key
    /// over the payee's id: every signature verifies under the served key data, only the key data hashed whole against the
    /// id refuses it.
    function _isolatingRows(Payee memory p) internal {
        uint256 snap = vm.snapshotState();
        _readAll(p, 1);
        (address kp, bytes memory kc) = _ptrOf(KEM_LEN, 1, 0x01);
        kc[KEM_LEN - 1] ^= 0x01;
        vm.etch(kp, kc);
        _row("secp256k1/kem-record-signature-one-byte-off", "AnonRequestUnverified", false, p, 1, false);
        vm.revertToState(snap);
        _readAll(p, 1);
        (uint256 k, bytes memory kd) = _secpKey("scaas.vectors.payment-request-state.served-key");
        _serveKey(p.ua, kd);
        bytes memory kem = _signKem(p.ua, k);
        _signRequest(p.ua, kem, k);
        _row("secp256k1/another-key-signs-for-the-payee", "AnonRequestUnverified", false, p, 1, false);
        vm.revertToState(snap);
    }

    uint256 internal constant KEM_LEN = 1 + 1601 + 65;

    /// The payee's blob `abi.encode(keyRest, ...)` (keyRest at 0x40 + 32, 64 bytes: byte 97 of the code) with `kd`.
    function _serveKey(bytes32 ua, bytes memory kd) internal {
        for (uint256 i; i < ptrs.length; ++i) {
            bytes memory c = ptrs[i].code;
            if (c.length > 33 && uint256(bytes32(_slice(c, 1, 32))) == 0x40) {
                require(UAKinds.uaOf(SECP, _slice(c, 97, 64)) == ua, "the payee's blob");
                _put(c, 97, kd);
                vm.etch(ptrs[i], c);
                return;
            }
        }
        revert("no blob");
    }

    /// The KEM record's signature by `k` over the payee's id; returns the record's key.
    function _signKem(bytes32 ua, uint256 k) internal returns (bytes memory kem) {
        (address kp, bytes memory kc) = _ptrOf(KEM_LEN, 1, 0x01);
        kem = _slice(kc, 1, 1601);
        _put(kc, 1 + 1601, _kemSig(SECP, UAKinds.paymentKemRecordDigest(ua, fam, 1, kem), k).signature);
        vm.etch(kp, kc);
    }

    /// The request's (seq 1, `kemPkHash` of `kem`) signature by `k` over the payee's id.
    function _signRequest(bytes32 ua, bytes memory kem, uint256 k) internal {
        (address rp_, bytes memory rc) = _ptrOf(1 + 65, 0, 0);
        _put(rc, 1, _kemSig(SECP, _reqDigest(ua, 1, keccak256(kem), aK1), k).signature);
        vm.etch(rp_, rc);
    }

    /// The msig G (alice, bob; threshold 1): never updated; and M, whose records landed at version 0 before an `updateMsig`.
    function _msigRows() internal {
        (bytes32 g, bytes memory d) = _msig(rp, 1, _eoa(BOB_K), BOB_K);
        _msigRecords(rp, g, d, kemA, 0, keccak256(kemA));
        Payee memory p = Payee(rp, g, UAKinds.MSIG, 2, 0);
        _readAll(p, 0);
        _row("msig/never-updated/one-node", "AnonRequestUnverified", false, p, 0, false);
        _readAll(p, 0);
        _row("msig/never-updated/agreed", "built", true, p, 0, false);
        // M: alice and the wallet owner's EOA, threshold 1
        uint256 carol = 0xCA201;
        (bytes32 m, bytes memory dm) = _msig(rp, 1, _eoa(carol), carol);
        _msigRecords(rp, m, dm, kemA, 0, 0);
        _updateMsig(rp, m, dm);
        p = Payee(rp, m, UAKinds.MSIG, 2, 1);
        _readAll(p, 0);
        _row("msig/version-0-record-at-version-1/one-node", "AnonRequestUnverified", false, p, 0, false);
        _readAll(p, 0);
        _row("msig/version-0-record-at-version-1/agreed", "built", true, p, 0, false);
        _erc1271Row();
    }

    // ----- members that are not native (Codex P2-1, row 8 of the pqz-pool L3 verification) -----

    /// An `msig` of the two members `a` and `b` at threshold `t`, registered; no slot accepted yet.
    function _pair(Member memory a, Member memory b, uint16 t) internal returns (bytes32 u, bytes memory d) {
        Member[] memory m = new Member[](2);
        (m[0], m[1]) = (a, b);
        d = _msigKey(t, m);
        u = UACall.register(rp, UAKinds.MSIG, d, _none(), "", "");
    }

    /// The slot signature of the secp256k1 UA member `id` (key `k`) of the `msig` `u` (structure `d`) over `(purpose, digest)`:
    /// a derived member signs `uaMessage(SECP, member, memberDigest(u, uaMessage(MSIG, purpose, digest)))`.
    function _derivedSig(bytes memory d, bytes32 u, bytes32 id, uint256 k, bytes32 purpose, bytes32 digest)
        internal
        pure
        returns (IUARegistry.MemberSig memory)
    {
        bytes32 md = _memberDigest(u, purpose, digest);
        return IUARegistry.MemberSig(
            _indexOf(d, id),
            new IUARegistry.InnerSig[](0),
            _ecdsa(k, UAKinds.uaMessage(SECP, UAKinds.PURPOSE_MEMBER, md))
        );
    }

    /// The slot signature of the `msig` member `iu` (structure `di`, version 0) of `u` (structure `d`), by its native member
    /// `pk`, which signs the portable `digest` itself; the slot carries `iu`'s version tag (empty at 0).
    function _nestedSig(bytes memory d, bytes32 iu, bytes memory di, uint256 pk, bytes32 digest)
        internal
        pure
        returns (IUARegistry.MemberSig memory)
    {
        IUARegistry.InnerSig[] memory l = new IUARegistry.InnerSig[](1);
        l[0] = IUARegistry.InnerSig(_indexOf(di, _pad(vm.addr(pk))), _ecdsa(pk, digest));
        return IUARegistry.MemberSig(_indexOf(d, iu), l, "");
    }

    /// The native member `pk`'s slot signature of `d` over the portable `digest`.
    function _nativeSig(bytes memory d, uint256 pk, bytes32 digest)
        internal
        pure
        returns (IUARegistry.MemberSig memory)
    {
        return IUARegistry.MemberSig(_indexOf(d, _pad(vm.addr(pk))), new IUARegistry.InnerSig[](0), _ecdsa(pk, digest));
    }

    function _two(IUARegistry.MemberSig memory a, IUARegistry.MemberSig memory b)
        internal
        pure
        returns (IUARegistry.UASig memory s)
    {
        s.members = new IUARegistry.MemberSig[](2);
        (s.members[0], s.members[1]) = a.index < b.index ? (a, b) : (b, a);
    }

    /// A 2-of-2 `msig` of alice's EOA and a secp256k1 UA (a derived member), and a 2-of-2 `msig` of bob's EOA and an `msig`
    /// member (alice and carol, threshold 1), each with key A and one request signed by both slots: built with the agreed
    /// reads, which give each member's registration (and the `msig` member's structures and accepted word) beside the
    /// payee's. The derived member's registration served as another secp256k1 UA's: its key data does not hash to its id.
    function _memberRows() internal {
        (bytes32 sm, uint256 sk) = _secp(rp, "scaas.vectors.payment-request-state.member");
        (bytes32 h, bytes memory dh) = _pair(_eoa(ALICE_K), Member(SECP, sm, 1), 2);
        rp.acceptMembership(h, _acceptEoaSig(dh, ALICE_K));
        rp.acceptMembership(h, _derivedSig(dh, h, sm, sk, UAKinds.PURPOSE_MEMBERSHIP, UAKinds.membershipDigest(h, sm)));
        bytes32 rd;
        rd = UAKinds.paymentKemRecordDigest(h, fam, 1, kemA);
        _setKem(
            rp, h, kemA, _two(_nativeSig(dh, ALICE_K, rd), _derivedSig(dh, h, sm, sk, UAKinds.PURPOSE_PAYMENT_KEM, rd))
        );
        rd = _reqDigest(h, 0, keccak256(kemA), aK1);
        _publish(
            rp,
            h,
            0,
            keccak256(kemA),
            _two(_nativeSig(dh, ALICE_K, rd), _derivedSig(dh, h, sm, sk, UAKinds.PURPOSE_PAYMENT_KEM, rd))
        );
        Payee memory p = Payee(rp, h, UAKinds.MSIG, 2, 0);
        Payee memory pm = Payee(rp, sm, SECP, 0, 0);
        _readAll(p, 0);
        _readKey(pm);
        _row("msig/derived-member/agreed", "built", true, p, 0, false);
        uint256 snap = vm.snapshotState();
        (bytes32 v,) = _secp(rp, "scaas.vectors.payment-request-state.member-other");
        _serveAs(address(rp), v, sm);
        _readAll(p, 0);
        _readKey(pm);
        _row("msig/derived-member/substituted-key/agreed", "AnonRequestUnverified", true, p, 0, false);
        vm.revertToState(snap);
        _readAll(p, 0);
        _row("msig/derived-member/member-not-read/agreed", "AnonRequestUnverified", true, p, 0, false);
        _nestedRow();
    }

    /// The nested row of [`_memberRows`].
    function _nestedRow() internal {
        uint256 carol = 0xCA202;
        (bytes32 iu, bytes memory di) = _msig(rp, 1, _eoa(carol), carol);
        (bytes32 n, bytes memory dn) = _pair(_eoa(BOB_K), Member(UAKinds.MSIG, iu, 1), 2);
        rp.acceptMembership(n, _acceptEoaSig(dn, BOB_K));
        rp.acceptMembership(n, _nestedSig(dn, iu, di, ALICE_K, UAKinds.membershipDigest(n, iu)));
        bytes32 rd = UAKinds.paymentKemRecordDigest(n, fam, 1, kemA);
        _setKem(rp, n, kemA, _two(_nativeSig(dn, BOB_K, rd), _nestedSig(dn, iu, di, ALICE_K, rd)));
        rd = _reqDigest(n, 0, keccak256(kemA), aK1);
        _publish(rp, n, 0, keccak256(kemA), _two(_nativeSig(dn, BOB_K, rd), _nestedSig(dn, iu, di, ALICE_K, rd)));
        Payee memory p = Payee(rp, n, UAKinds.MSIG, 2, 0);
        _readAll(p, 0);
        _readKey(Payee(rp, iu, UAKinds.MSIG, 2, 0));
        _row("msig/nested-member/agreed", "built", true, p, 0, false);
        _manyUpdatesRow();
    }

    /// Codex P2-2 (row 9; CTR-UA-0074: every version stays readable, `updateMsig` has no cap): an `msig` whose records were
    /// signed at version 5 (their tag) and which was then updated to version 300. The reads give every version, more pointers
    /// than one call takes (`Argument` for the one-call form); the resumable walk reads them in steps.
    function _manyUpdatesRow() internal {
        uint256 dave = 0xDA7E;
        (bytes32 m, bytes memory dm) = _msig(rp, 1, _eoa(dave), dave);
        for (uint256 i; i < 5; ++i) {
            _updateMsig(rp, m, dm);
        }
        IUARegistry.UASig memory s = _aliceSig(dm, UAKinds.paymentKemRecordDigest(m, fam, 1, kemA));
        s.signature = abi.encodePacked(uint64(5));
        _setKem(rp, m, kemA, s);
        s = _aliceSig(dm, _reqDigest(m, 0, keccak256(kemA), aK1));
        s.signature = abi.encodePacked(uint64(5));
        _publish(rp, m, 0, keccak256(kemA), s);
        for (uint256 i = 5; i < 300; ++i) {
            _updateMsig(rp, m, dm);
        }
        Payee memory p = Payee(rp, m, UAKinds.MSIG, 2, 300);
        // what the check reads: the registration, the current state, `msigAt(5)` (the walk from version 300 down to the tag's,
        // every blob between) and the accepted slots; reading every version alone would walk the chain 300 times
        _read(rp, abi.encodeWithSignature("registrationOf(bytes32)", m));
        _read(rp, abi.encodeWithSignature("msigStateOf(bytes32)", m));
        _read(rp, abi.encodeWithSignature("msigAt(bytes32,uint64)", m, uint64(5)));
        for (uint256 i; i < 2; ++i) {
            _read(rp, abi.encodeWithSignature("memberAccepted(bytes32,uint256)", m, i));
        }
        _readKem(p);
        _readRequest(p, 0);
        _rowLong("msig/300-updates-record-at-5/agreed", "Argument", true, p, 0);
    }

    /// [`_row`] with each word and each pointer on a line of its own (a row of hundreds of pointers built as one string
    /// runs out of gas); the same JSON.
    function _rowLong(string memory name, string memory outcome, bool agreed, Payee memory p, uint32 seq) internal {
        _line(
            string.concat(
                "{\"name\": ",
                _q(name),
                ", \"outcome\": ",
                _q(outcome),
                ", \"agreed\": ",
                agreed ? "true" : "false",
                ", \"payee\": ",
                _hx(abi.encodePacked(p.ua)),
                ", \"kind\": ",
                vm.toString(uint256(p.kind)),
                ", \"family\": ",
                vm.toString(uint256(fam)),
                ", \"seq\": ",
                vm.toString(uint256(seq)),
                ", \"kemVersion\": 1, \"words\": ["
            )
        );
        for (uint256 i; i < slots.length; ++i) {
            _line(
                string.concat(
                    "[",
                    _hx(abi.encodePacked(slots[i])),
                    ",",
                    _hx(abi.encodePacked(values[i])),
                    i + 1 < slots.length ? "]," : "]"
                )
            );
        }
        _line("], \"code\": [");
        for (uint256 i; i < ptrs.length; ++i) {
            _line(
                string.concat(
                    "[", _hx(abi.encodePacked(ptrs[i])), ",", _hx(ptrs[i].code), i + 1 < ptrs.length ? "]," : "]"
                )
            );
        }
        _line("]},");
        _clear();
    }

    /// A quorum needing an ERC-1271 member (threshold 2: alice and the wallet).
    function _erc1271Row() internal {
        MockWallet wallet = new MockWallet(vm.addr(WALLET_K), 0, 0, address(0));
        Member memory wm = Member(UAKinds.EVM_CONTRACT, _pad(address(wallet)), 1);
        (bytes32 q, bytes memory dq) = _msig(rp, 2, wm, WALLET_K);
        uint256[] memory keys = new uint256[](2);
        (keys[0], keys[1]) = (ALICE_K, WALLET_K);
        bytes32[] memory ids = new bytes32[](2);
        (ids[0], ids[1]) = (_pad(vm.addr(ALICE_K)), wm.id);
        _setKem(rp, q, kemA, _msigSig(dq, keys, ids, UAKinds.paymentKemRecordDigest(q, fam, 1, kemA)));
        _publish(rp, q, 0, 0, _msigSig(dq, keys, ids, _reqDigest(q, 0, 0, aK1)));
        Payee memory p = Payee(rp, q, UAKinds.MSIG, 2, 0);
        _readAll(p, 0);
        _row("msig/erc1271-quorum/agreed", "AnonRequestUnverified", true, p, 0, false);
    }

    /// Key `kem` at version 1 and one request (seq `seq`, `kemPkHash` `kh`) by alice alone.
    function _msigRecords(UARegistry r, bytes32 u, bytes memory d, bytes memory kem, uint32 seq, bytes32 kh) internal {
        IUARegistry.UASig memory s = _aliceSig(d, UAKinds.paymentKemRecordDigest(u, fam, 1, kem));
        _setKem(r, u, kem, s);
        s = _aliceSig(d, _reqDigest(u, seq, kh, aK1));
        _publish(r, u, seq, kh, s);
    }

    /// `updateMsig` to version 1, the same structure, signed by alice (threshold 1; a native member signs the typed digest).
    function _updateMsig(UARegistry r, bytes32 u, bytes memory d) internal {
        (uint64 v, uint256 en,) = r.msigStateOf(u);
        IUARegistry.MsigStructure memory st = r.msigOf(u);
        uint64 until = uint64(block.number + 100);
        bytes32 typed = UAKinds.msigUpdateDigest(u, chain, address(r), v + 1, st, en, until);
        bytes32 id = _pad(vm.addr(ALICE_K));
        IUARegistry.MemberSig[] memory s = new IUARegistry.MemberSig[](1);
        s[0] = IUARegistry.MemberSig(_indexOf(d, id), new IUARegistry.InnerSig[](0), _ecdsa(ALICE_K, typed));
        r.updateMsig(u, v + 1, st, en, until, s, chain);
    }

    /// MuSig2 (2 of 2, `groups.json`; a group signature is `verifyPop`'s form, BIP-340 ‖ the hints) and `bls12381-multi` (2 of 3) payees.
    function _groupRows() internal {
        Group memory g = _group(MS, 2, 2);
        bytes32 u = UACall.register(rp, MS, g.keyData, _none(), g.pop, "");
        IUARegistry.UASig memory s;
        s.signature = bytes.concat(
            _gsign(
                MS,
                g.secret,
                g.vk,
                UAKinds.uaMessage(MS, UAKinds.PURPOSE_PAYMENT_KEM, UAKinds.paymentKemRecordDigest(u, fam, 1, kemA))
            ),
            g.hints
        );
        _setKem(rp, u, kemA, s);
        s.signature = bytes.concat(
            _gsign(MS, g.secret, g.vk, UAKinds.uaMessage(MS, UAKinds.PURPOSE_PAYMENT_KEM, _reqDigest(u, 0, 0, aK1))),
            g.hints
        );
        _publish(rp, u, 0, 0, s);
        Payee memory p = Payee(rp, u, MS, 0, 0);
        _readAll(p, 0);
        _row("musig2/full-key-data", "built", false, p, 0, false);
        // only the stored key Q: the blob's words (reg) withheld, served as an empty list
        _readAll(p, 0);
        _withhold(_m(u, 6));
        _row("musig2/stored-key-only", "AnonRequestUnverified", false, p, 0, false);
        // bls12381-multi, 2 of 3
        uint256[] memory sks = new uint256[](3);
        uint16[] memory w = new uint16[](3);
        for (uint256 i; i < 3; ++i) {
            sks[i] = uint256(keccak256(abi.encode(uint256(26), i)))
                % 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
            w[i] = 1;
        }
        BlsMultiKit.Group memory b = BlsMultiKit.group(sks, w, 2);
        assertEq(rp.register(BLSM, b.d, _none(), BlsMultiKit.pop(b, BlsMultiKit.popMsg(b.ua)), ""), b.ua);
        s.signature = BlsMultiKit.sign(
            b,
            3,
            UAKinds.uaMessage(BLSM, UAKinds.PURPOSE_PAYMENT_KEM, UAKinds.paymentKemRecordDigest(b.ua, fam, 1, kemA))
        );
        _setKem(rp, b.ua, kemA, s);
        s.signature =
            BlsMultiKit.sign(b, 3, UAKinds.uaMessage(BLSM, UAKinds.PURPOSE_PAYMENT_KEM, _reqDigest(b.ua, 0, 0, aK1)));
        _publish(rp, b.ua, 0, 0, s);
        p = Payee(rp, b.ua, BLSM, 0, 0);
        _readAll(p, 0);
        _row("bls12381-multi", "built", false, p, 0, false);
    }

    /// The array at `slot` served empty: its length word 0, its element words and the code they point to dropped.
    function _withhold(bytes32 slot) internal {
        uint256 n = uint256(vm.load(address(rp), slot));
        bytes32 base = keccak256(abi.encode(slot));
        for (uint256 i; i < slots.length; ++i) {
            if (slots[i] == slot) values[i] = 0;
        }
        for (uint256 e; e < n; ++e) {
            bytes32 es = bytes32(uint256(base) + e);
            address a = address(uint160(uint256(vm.load(address(rp), es))));
            for (uint256 i; i < slots.length; ++i) {
                if (slots[i] == es) {
                    (slots[i], values[i]) = (slots[slots.length - 1], values[values.length - 1]);
                    slots.pop();
                    values.pop();
                    break;
                }
            }
            for (uint256 i; i < ptrs.length; ++i) {
                if (ptrs[i] == a) {
                    ptrs[i] = ptrs[ptrs.length - 1];
                    ptrs.pop();
                    break;
                }
            }
        }
    }

    /// ZAP-0054's request `kemPkHash` (owner 2026-12-13): the msig G with two genuine records of `fam` for version 1, key A
    /// on `rp` (landed above) and key B on `rq`; requests on `rp`: seq 0 naming A, seq 1 zero. A row reads G's key data and
    /// its request on `rp` and the KEM record of `rp` (A) or `rq` (B).
    function _kemHashRows() internal {
        bytes32 g = UAKinds.uaOf(UAKinds.MSIG, _gKey());
        _publish(rp, g, 1, 0, _msigSig(_gKey(), _one(ALICE_K), _oneId(ALICE_K), _reqDigest(g, 1, 0, aK1)));
        (bytes32 g2, bytes memory d) = _msig(rq, 1, _eoa(BOB_K), BOB_K);
        assertEq(g2, g, "one id on both registries");
        _setKem(rq, g, kemB, _msigSig(d, _one(BOB_K), _oneId(BOB_K), UAKinds.paymentKemRecordDigest(g, fam, 1, kemB)));
        Payee memory pa = Payee(rp, g, UAKinds.MSIG, 2, 0);
        Payee memory pb = Payee(rq, g, UAKinds.MSIG, 2, 0);
        _kemHashRow("kemPkHash/A-request/A-record", pa, pa, 0, "built", false);
        _kemHashRow("kemPkHash/A-request/B-record", pa, pb, 0, "KemHashMismatch", false);
        _kemHashRow("kemPkHash/zero-request/A-record", pa, pa, 1, "built", false);
        _kemHashRow("kemPkHash/zero-request/B-record", pa, pb, 1, "built", fam == 1);
    }

    function _gKey() internal pure returns (bytes memory) {
        Member[] memory m = new Member[](2);
        m[0] = Member(UAKinds.EVM_EOA, _pad(vm.addr(ALICE_K)), 1);
        m[1] = Member(UAKinds.EVM_EOA, _pad(vm.addr(BOB_K)), 1);
        return _msigKey(1, m);
    }

    function _kemHashRow(
        string memory name,
        Payee memory p,
        Payee memory kemFrom,
        uint32 seq,
        string memory outcome,
        bool last
    ) internal {
        _readKey(p);
        _readRequest(p, seq);
        _readKem(kemFrom);
        _row(name, outcome, true, p, seq, last);
    }
}

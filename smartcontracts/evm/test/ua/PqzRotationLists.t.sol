// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {UARegistry} from "../../src/ua/UARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {PqzSet} from "../../src/pqz/PqzSet.sol";
import {UARegistryBase} from "./UARegistryBase.sol";
import {VerifyOnlyStandIn} from "./UARegistryLine.t.sol";
import {MockScopeToken} from "./PqzScopedKeys.t.sol";
import {UACall} from "./UACall.sol";

/// An append alone and an empty call of the same shape: their difference is the append's gas.
contract Appender {
    bytes32[] internal list;

    function append(bytes32 ua) external {
        list.push(ua);
    }

    function nothing(bytes32) external {}
}

/// The PQZ rotation lists (CTR-UA-0078, spec 2026-12-23-pqz-pool-key-refresh PKR-0007): a generation appends a UA wherever it
/// writes a field that UA's current PQZ word reads, for the registry key, for scope 0 and for a token scope. The `0x0142`
/// verifier is an accept-all stand-in (any stored proof `01` proves). The exact counts change one thing at a time; the property
/// runs random registry writes on every three-generation line. UNAUDITED.
contract PqzRotationListsTest is UARegistryBase {
    uint16 internal constant PQZ = UAKinds.PQZ_MLWE;
    bytes internal constant POP = hex"01";
    bytes32 internal constant POP_HASH = keccak256(hex"01");
    uint64 internal constant FAR = type(uint64).max;
    uint256 internal constant APPEND_GAS = 22_500;

    uint16[3] internal KIND = [UAKinds.FNDSA512, UAKinds.MLDSA44, UAKinds.MLDSA65]; // generation i + 1's single-key kind
    UARegistry[3] internal g;
    address internal all;
    address internal token; // a token's scope: `pqzOwnKey` 1, `pqzOpening` 0
    uint256 internal salt;
    uint256 internal lines; // a fresh address each deploy: no storage of the line before
    mapping(uint256 l => mapping(bytes32 ua => uint64)) internal next; // the property run's next version to store
    mapping(bytes32 ua => bytes) internal pkOf;
    mapping(bytes32 ua => uint16) internal kindOf_;

    function setUp() public override {
        super.setUp();
        all = _pqzIdOf(address(new VerifyOnlyStandIn(address(0), 0, 1)));
        token = address(new MockScopeToken(0));
    }

    // ----- fixtures -----

    /// Generations 1 … `n`, bit `i` of `with142`: generation `i + 1` enables `0x0142`.
    function _line(uint256 n, uint256 with142) internal {
        for (uint256 i; i < n; ++i) {
            bool w = with142 >> i & 1 != 0;
            UARegistry.KindConfig[] memory k = new UARegistry.KindConfig[](w ? 2 : 1);
            k[0] = UARegistry.KindConfig(KIND[i], address(mock), 400_000, false, 0);
            if (w) k[1] = UARegistry.KindConfig(PQZ, all, 1_000_000, false, 0);
            address p = i == 0 ? address(0) : address(g[i - 1]);
            g[i] = _deploy(address(uint160(++lines + 0x7f00)), chainUidA, p, false, BUDGET, address(0), true, k);
        }
    }

    function _key(uint256 s, bool other) internal pure returns (bytes memory k) {
        k = new bytes(other ? (PqzSet.PK == 16_384 ? 18_432 : 16_384) : PqzSet.PK);
        (k[0], k[1]) = (bytes1(uint8(s)), bytes1(uint8(s >> 8)));
    }

    /// A key of this build's set, never used before.
    function _fresh() internal returns (bytes memory) {
        return _key(++salt, false);
    }

    /// A fresh record of generation `i + 1`'s kind, with the PQZ key `key` (none if empty) and its proof `pqzPop`.
    function _rec(uint256 i, bytes memory key, bytes memory pqzPop) internal returns (bytes32 ua) {
        uint16 kind = KIND[i];
        bytes memory pk = new bytes(kind == UAKinds.FNDSA512 ? 897 : kind == UAKinds.MLDSA44 ? 1312 : 1952);
        (pk[0], pk[3], pk[4]) = (bytes1(i == 0 ? 0x09 : 0x01), bytes1(uint8(++salt)), bytes1(uint8(salt >> 8)));
        IUARegistry.UAAttrs memory a;
        if (key.length != 0) (a.pqzKey, a.pqzPopHash) = (key, POP_HASH);
        ua = _register(g[i], kind, pk, a, _pop(g[i], kind, pk, a), pqzPop);
        (pkOf[ua], kindOf_[ua]) = (pk, kind);
    }

    function _bare(uint256 i) internal returns (bytes32) {
        return _rec(i, "", "");
    }

    function _call(UARegistry at, bytes memory data) internal returns (bool ok) {
        (ok,) = address(at).call(data);
    }

    function _setData(bytes32 ua, uint64 v, bytes memory key) internal view returns (bytes memory) {
        bytes32 h = UAKinds.keyHashOf(PQZ, key);
        bytes32 rd = v == 0
            ? UAKinds.pqzKeyRecordDigest(ua, h, POP_HASH)
            : UAKinds.pqzKeyVersionRecordDigest(ua, v, h, POP_HASH);
        bytes memory s = _sig(pkOf[ua], UAKinds.uaMessage(kindOf_[ua], UAKinds.PURPOSE_PQZ_KEY, rd));
        return abi.encodeCall(IUARegistry.setPqzKey, (ua, v, key, POP_HASH, UACall.sig(s)));
    }

    function _scopedData(bytes32 ua, address scope, uint64 v, bytes memory key) internal view returns (bytes memory) {
        IUARegistry.KemKey memory kem;
        if (scope == address(0)) {
            (kem.scheme, kem.mlkemEk, kem.x25519) = (1, new bytes(1568), bytes32(uint256(7)));
            kem.mlkemEk[0] = 0x01;
        }
        bytes32 rd = UAKinds.pqzScopedKeyRecordDigest(
            ua,
            scope == address(0) ? 2 : 3,
            chainUidA,
            scope,
            v,
            UAKinds.keyHashOf(PQZ, key),
            POP_HASH,
            scope == address(0) ? keccak256(UAKinds.kemPk(kem)) : bytes32(0),
            FAR
        );
        bytes memory s = _sig(pkOf[ua], UAKinds.uaMessage(kindOf_[ua], UAKinds.PURPOSE_PQZ_SCOPED_KEY, rd));
        return abi.encodeCall(IUARegistry.setPqzScopedKey, (ua, scope, v, key, POP_HASH, kem, FAR, UACall.sig(s)));
    }

    /// The three lists, `l`: 0 the registry key, 1 scope 0, 2 the token's scope.
    function _scope(uint256 l) internal view returns (address) {
        return l == 2 ? token : address(0);
    }

    function _len(UARegistry at, uint256 l) internal view returns (uint256) {
        return l == 0 ? at.pqzRotationCount() : at.pqzScopedRotationCount(_scope(l));
    }

    function _page(UARegistry at, uint256 l, uint256 start, uint256 n) internal view returns (bytes32[] memory) {
        return l == 0 ? at.pqzRotationPage(start, n) : at.pqzScopedRotationPage(_scope(l), start, n);
    }

    function _write(uint256 l, bytes32 ua, uint64 v, bytes memory key) internal view returns (bytes memory) {
        return l == 0 ? _setData(ua, v, key) : _scopedData(ua, _scope(l), v, key);
    }

    function _proof(uint256 l, bytes32 ua, uint64 v) internal view returns (bytes memory) {
        return l == 0
            ? abi.encodeCall(IUARegistry.storePqzPop, (ua, v, POP))
            : abi.encodeCall(IUARegistry.storePqzScopedPop, (ua, _scope(l), v, POP));
    }

    /// The call lands and appends `ua` exactly `n` times to list `l` of `at`, nothing to its two other lists.
    function _appends(UARegistry at, uint256 l, bytes32 ua, bytes memory data, uint256 n, string memory why) internal {
        uint256[3] memory b = [_len(at, 0), _len(at, 1), _len(at, 2)];
        assertTrue(_call(at, data), why);
        for (uint256 i; i < 3; ++i) {
            assertEq(_len(at, i), b[i] + (i == l ? n : 0), why);
        }
        bytes32[] memory p = _page(at, l, b[l], 10);
        assertEq(p.length, n, why);
        for (uint256 i; i < n; ++i) {
            assertEq(p[i], ua, why);
        }
    }

    // ----- the append places, exact counts -----

    /// `register`: no PQZ key 0; with one 1; with its eligible proof too 2, by the verifier or, without one, by this build's
    /// length; without the verifier a key of another set's length with its proof 1.
    function test_register_counts() public {
        for (uint256 w; w < 2; ++w) {
            _line(1, w);
            _bare(0);
            assertEq(g[0].pqzRotationCount(), 0, "no key");
            bytes32 a = _rec(0, _fresh(), "");
            assertEq(g[0].pqzRotationCount(), 1, "a key");
            bytes32 b = _rec(0, _fresh(), POP);
            assertEq(g[0].pqzRotationCount(), 3, "a key and its eligible proof");
            bytes32[] memory p = g[0].pqzRotationPage(0, 10);
            assertEq(abi.encode(p[0], p[1], p[2]), abi.encode(a, b, b));
            _rec(0, _key(++salt, true), POP);
            assertEq(g[0].pqzRotationCount(), w == 0 ? 4 : 5, "another set's length: eligible by the verifier only");
        }
    }

    /// Each list, with the verifier and without: version 0's store 1, version 1's 0; version 0's proof 1 (on equality), stored
    /// again 0; version 2 proven before version 1: 1, then 0.
    function test_stores_and_proofs_counts() public {
        for (uint256 w; w < 2; ++w) {
            _line(1, w);
            for (uint256 l; l < 3; ++l) {
                bytes32 ua = _bare(0);
                _appends(g[0], l, ua, _write(l, ua, 0, _fresh()), 1, "version 0 stored");
                _appends(g[0], l, ua, _proof(l, ua, 0), 1, "version 0 proven");
                _appends(g[0], l, ua, _proof(l, ua, 0), 0, "the same proof again");
                _appends(g[0], l, ua, _write(l, ua, 1, _fresh()), 0, "version 1 stored");
                _appends(g[0], l, ua, _write(l, ua, 2, _fresh()), 0, "version 2 stored");
                _appends(g[0], l, ua, _proof(l, ua, 2), 1, "version 2 proven first");
                _appends(g[0], l, ua, _proof(l, ua, 1), 0, "version 1 after it: below current");
            }
        }
    }

    /// The proof of a key of another set's length: the registry key without the verifier 0, scope 0 with it or without 0, a token's
    /// scope 1.
    function test_otherSetLength_counts() public {
        for (uint256 w; w < 2; ++w) {
            _line(1, w);
            for (uint256 l = w; l < 3; ++l) {
                bytes32 ua = _bare(0);
                _appends(g[0], l, ua, _write(l, ua, 0, _key(++salt, true)), 1, "stored");
                _appends(g[0], l, ua, _proof(l, ua, 0), l == 2 ? 1 : 0, "its proof");
            }
        }
    }

    /// Without the `0x0142` verifier: version 1's proof while version 0's never was, the UA not `listed`: 1.
    function test_notListed_v1Proof_appends() public {
        _line(1, 0);
        bytes32 ua = _rec(0, _fresh(), "");
        _appends(g[0], 0, ua, _write(0, ua, 1, _fresh()), 0, "version 1 stored");
        _appends(g[0], 0, ua, _proof(0, ua, 1), 1, "version 1 proven");
        assertEq(g[0].uaCount(PQZ), 0, "not listed");
    }

    /// Two generations, the holder without `0x0142`: it appends for its own word, the home's length unchanged by it; the home's copy
    /// of version 1 appends at the home by its proof alone (1); of version 0 1 while `current` is 0, 0 once version 1 is current.
    function test_homeCopy_counts() public {
        _line(2, 2);
        bytes32 a = _bare(0);
        _appends(g[0], 0, a, _write(0, a, 0, _fresh()), 1, "the holder's version 0");
        _appends(g[0], 0, a, _write(0, a, 1, _fresh()), 0, "the holder's version 1");
        _appends(g[0], 0, a, _proof(0, a, 1), 1, "the holder's proof");
        assertEq(g[1].pqzRotationCount(), 0, "the home's list is its own");
        _appends(g[1], 0, a, _proof(0, a, 1), 1, "the home's copy of version 1");
        _appends(g[1], 0, a, _proof(0, a, 0), 0, "of version 0, version 1 current");
        bytes32 b = _rec(0, _fresh(), "");
        _appends(g[1], 0, b, _proof(0, b, 0), 1, "of version 0, current 0");
        assertEq(g[0].pqzRotationCount(), 3, "the holder's list is unchanged by the home");
    }

    /// What one append costs, regular and state gas apart (`isolate`, cold): the first of a list also writes its length word. The
    /// first is the dearer in both; `UARegistryRegLib.PQZ_KEY_WRITE_GAS` counts its regular part.
    function test_gas_append() public {
        Appender a = new Appender();
        uint256[2][3] memory m;
        for (uint256 i; i < 3; ++i) {
            if (i == 0) a.nothing(bytes32(uint256(7)));
            else a.append(bytes32(uint256(7)));
            m[i] = [uint256(vm.lastCallGas().gasTotalUsed), uint256(int256(vm.lastCallGas().gasStateUsed))];
        }
        emit log_named_uint("append, the first: regular", m[1][0] - m[0][0]);
        emit log_named_uint("append, a later one: regular", m[2][0] - m[0][0]);
        assertEq(m[1][1], 195_840, "the first: two words of state");
        assertEq(m[2][1], 97_920, "a later one: one word");
        assertLe(m[1][0] - m[0][0], APPEND_GAS, "what PQZ_KEY_WRITE_GAS counts");
        assertLe(m[2][0], m[1][0], "a later append is no dearer");
    }

    // ----- the views -----

    /// Pages of each list on a home whose predecessor's lists are not empty: this generation's words alone, cut at the length, at the
    /// count asked and at 1,024.
    function test_pages() public {
        _line(2, 3);
        for (uint256 l; l < 3; ++l) {
            bytes32 ua = _bare(0);
            assertTrue(_call(g[0], _write(l, ua, 0, _fresh())));
            assertEq(_len(g[0], l), 1);
            assertEq(_len(g[1], l), 0, "the predecessor's words are never answered here");
            assertEq(_page(g[1], l, 0, 10).length, 0);
            uint256 slot = l == 0 ? 31 : uint256(keccak256(abi.encode(_scope(l), uint256(32))));
            uint256 n = 1_100;
            vm.store(address(g[1]), bytes32(slot), bytes32(n));
            for (uint256 i; i < n; ++i) {
                vm.store(address(g[1]), bytes32(uint256(keccak256(abi.encode(slot))) + i), keccak256(abi.encode(l, i)));
            }
            assertEq(_len(g[1], l), n);
            _is(_page(g[1], l, 0, 2_000), l, 0, 1_024);
            _is(_page(g[1], l, 50, type(uint256).max), l, 50, 1_024);
            _is(_page(g[1], l, 7, 10), l, 7, 10);
            _is(_page(g[1], l, 1_095, 10), l, 1_095, 5);
            _is(_page(g[1], l, 1_100, 10), l, 0, 0);
            _is(_page(g[1], l, type(uint256).max, 10), l, 0, 0);
            _is(_page(g[1], l, 0, 0), l, 0, 0);
        }
    }

    function _is(bytes32[] memory p, uint256 l, uint256 start, uint256 n) internal pure {
        assertEq(p.length, n);
        for (uint256 i; i < n; ++i) {
            assertEq(p[i], keccak256(abi.encode(l, start + i)));
        }
    }

    // ----- the property -----

    /// What a token on generation `r + 1` reads for `ua` (`pqzKeyOf`, or `pqzScopedKeyOf` at its scope).
    function _word(uint256 r, uint256 l, bytes32 ua) internal view returns (bytes32) {
        (bool ok, bytes memory w) = address(g[r])
            .staticcall(
                l == 0
                    ? abi.encodeCall(IUARegistry.pqzKeyOf, (ua))
                    : abi.encodeCall(IUARegistry.pqzScopedKeyOf, (ua, _scope(l)))
            );
        assertTrue(ok);
        return keccak256(w);
    }

    uint256 internal changes; // word changes seen: the property is not vacuous

    /// A write of the UA's next version (one in four another), or a proof of a stored one, at a random generation.
    function _random(uint256 rnd, bytes32 ua) internal {
        (uint256 l, uint64 n) = (rnd % 3, next[rnd % 3][ua]);
        bool write = rnd >> 32 & 1 == 0;
        uint64 v = write && (rnd >> 48) % 4 != 0 ? n : uint64((rnd >> 24) % (n + 1));
        bytes memory data = write ? _write(l, ua, v, _key(++salt, (rnd >> 40) % 4 == 0)) : _proof(l, ua, v);
        if (_call(g[(rnd >> 16) % 3], data) && write) next[l][ua] = v + 1;
    }

    /// One random registry write at a random generation (a refused one writes nothing), then: for every reader of the line, list and
    /// UA, a changed word has its UA in the tail of one of that reader's lines' lists.
    function _step(uint256 rnd, bytes32[4] memory uas) internal {
        bytes32[36] memory before;
        uint256[9] memory len;
        for (uint256 i; i < 9; ++i) {
            len[i] = _len(g[i / 3], i % 3);
            for (uint256 u; u < 4; ++u) {
                before[4 * i + u] = _word(i / 3, i % 3, uas[u]);
            }
        }
        _random(rnd, uas[(rnd >> 8) % 4]);
        for (uint256 i; i < 9; ++i) {
            for (uint256 u; u < 4; ++u) {
                if (_word(i / 3, i % 3, uas[u]) == before[4 * i + u]) continue;
                ++changes;
                assertTrue(_inTail(i, len, uas[u]), "a changed word is in a tail");
            }
        }
    }

    /// Is `ua` past `len` in list `i % 3` of a generation up to `i / 3`?
    function _inTail(uint256 i, uint256[9] memory len, bytes32 ua) internal view returns (bool) {
        for (uint256 k; k <= i / 3; ++k) {
            bytes32[] memory p = _page(g[k], i % 3, len[3 * k + i % 3], 10);
            for (uint256 j; j < p.length; ++j) {
                if (p[j] == ua) return true;
            }
        }
        return false;
    }

    /// forge-config: default.fuzz.runs = 6
    function testFuzz_property_changedWordIsInATail(uint256 seed) public {
        for (uint256 w; w < 8; ++w) {
            _line(3, w);
            bytes32[4] memory uas = [_bare(0), _rec(0, _fresh(), ""), _bare(1), _bare(2)];
            next[0][uas[1]] = 1;
            for (uint256 i; i < 40; ++i) {
                _step(uint256(keccak256(abi.encode(seed, w, i))), uas);
            }
        }
        assertGt(changes, 8, "the run changed words");
    }
}

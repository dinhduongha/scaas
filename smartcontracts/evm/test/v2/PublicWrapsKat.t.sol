// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {Create3} from "../../src/factory/Create3.sol";
import {PublicWrapsBase} from "./PublicWraps.t.sol";

/// PWR-0016 (public wraps plan, Task A4): `smartcontracts/vectors/factory/public_wraps.json`, the public wraps' address
/// vector in the CREATE3 KAT's form. `rows`: `(factory, underlying, wrap_kind, token_kind, d) -> salt, address` for both
/// kinds (each kind under its two names and numbers), the three `d`, an ERC-20 and the native coin (`address(0)`).
/// Three known answers every reproducer reads (plan A4, review X-5 and Codex A-1): `calls`, per `(underlying, wrap_kind)`
/// the bytes of `abi.encodeCall(IOpenFactory.createPublicWraps, (underlying, kind))`; `answer`, the six words of
/// `publicWraps(underlying)` after a partial creation, with its six named places; `returned`, the three words of one
/// `createPublicWraps` call that created a place, stopped for gas and answered a later record, with its three named
/// places. `answer` and `returned` come from this test's factory and stub releases (`factory` beside them).
/// `WRITE_PUBLIC_WRAPS_KAT=true forge test --match-path test/v2/PublicWrapsKat.t.sol` rewrites it; else the file must
/// equal what the contracts give. Read by `ua-rs`, `clientkeys` and the SDK. **UNAUDITED.**
contract PublicWrapsKatTest is PublicWrapsBase {
    string constant OUT = "../vectors/factory/public_wraps.json";
    address constant FACTORY = 0x5caA5CAa5Caa5caa5cAa5CAa5caa5caa5caa5CAa; // any address: the formula's input

    function setUp() public {
        _factory(0);
    }

    /// PWR-0004 by hand: the factory's own address as the creator id, class 1, the token kind, `keccak256(abi.encode(u, d))`.
    function _formula(address fac, address u, IOpenFactory.TokenKind k, uint8 d) internal pure returns (address) {
        bytes32 salt = keccak256(abi.encode(u, d));
        return Create3.addressOf(
            fac, keccak256(abi.encode(bytes32(uint256(uint160(fac))), uint16(1), uint16(uint8(k)), salt))
        );
    }

    function _kindNames(uint256 w)
        internal
        pure
        returns (string memory wn, IOpenFactory.TokenKind tk, string memory tn)
    {
        return w == 0 ? ("ZETHER", WZ, "WRAPPED_ZETHER") : ("PQZ", WP, "WRAPPED_PQZ");
    }

    function _rows(address erc20) internal pure returns (string memory j) {
        address[2] memory us = [erc20, address(0)];
        string[2] memory names = ["erc20", "native"];
        uint256 n;
        for (uint256 x; x < 2; ++x) {
            for (uint256 w; w < 2; ++w) {
                (string memory wn, IOpenFactory.TokenKind tk, string memory tn) = _kindNames(w);
                for (uint256 i; i < 3; ++i) {
                    uint8 d = uint8(i * (i + 1));
                    j = string.concat(
                        j,
                        '  {"underlying": "',
                        vm.toString(us[x]),
                        '", "underlying_name": "',
                        names[x],
                        '", "wrap_kind": ',
                        vm.toString(w),
                        ', "wrap_kind_name": "',
                        wn,
                        '", "token_kind": ',
                        vm.toString(uint8(tk)),
                        ', "token_kind_name": "',
                        tn,
                        '", "d": ',
                        vm.toString(d)
                    );
                    j = string.concat(
                        j,
                        ', "salt": "',
                        vm.toString(keccak256(abi.encode(us[x], d))),
                        '", "address": "',
                        vm.toString(_formula(FACTORY, us[x], tk, d)),
                        ++n < 12 ? '"},\n' : '"}\n'
                    );
                }
            }
        }
    }

    function _calls(address erc20) internal pure returns (string memory j) {
        address[2] memory us = [erc20, address(0)];
        for (uint256 x; x < 2; ++x) {
            for (uint256 w; w < 2; ++w) {
                (string memory wn,,) = _kindNames(w);
                j = string.concat(
                    j,
                    '  {"underlying": "',
                    vm.toString(us[x]),
                    '", "wrap_kind": ',
                    vm.toString(w),
                    ', "wrap_kind_name": "',
                    wn,
                    '", "calldata": "',
                    vm.toString(
                        abi.encodeCall(IOpenFactory.createPublicWraps, (us[x], IOpenFactory.PublicWrapKind(uint8(w))))
                    ),
                    x + w < 2 ? '"},\n' : '"}\n'
                );
            }
        }
    }

    /// The partial state: kind 3 at d = 6 by a release that answers only d = 6, then d = 0 by a newer release in a call
    /// stopped for gas at d = 2 (`returned` = `[a0, 0, a6]`, test 10e's shape); kind 5 by a release that answers d = 0
    /// and d = 2 only (d = 6 empty). `answer` = `[z0, 0, z6, p0, p2, 0]`.
    function _partial() internal returns (address u, bytes memory ret, bytes memory answer) {
        _masked(WZ, 1, 3);
        u = _u(18);
        _make(u, ZETHER);
        _std(WZ, 2);
        uint256 g = _leastFor(u, ZETHER, 2, R, AMPLE);
        assertTrue(g != 0, "a limit that stops at d = 2");
        bool ok;
        (ok, ret) = _call(u, ZETHER, g);
        assertTrue(ok, "the stopped call");
        _masked(WP, 1, 4); // d = 6 empty: d = 0 and d = 2 only
        _make(u, PQZK);
        answer = abi.encodeCall(IOpenFactory.publicWraps, (u));
        (ok, answer) = address(f).staticcall(answer);
        assertTrue(ok);
    }

    function _places(bytes memory words, uint256 n, address u) internal view returns (string memory j) {
        string[6] memory names = ["zether_d0", "zether_d2", "zether_d6", "pqz_d0", "pqz_d2", "pqz_d6"];
        assertEq(words.length, 32 * n, "words");
        for (uint256 i; i < n; ++i) {
            address a;
            assembly ("memory-safe") {
                a := mload(add(words, add(32, mul(32, i))))
            }
            IOpenFactory.TokenKind tk = n == 6 && i >= 3 ? WP : WZ;
            uint256 di = i % 3;
            if (a != address(0)) {
                assertEq(a, _formula(address(f), u, tk, uint8(di * (di + 1))), "a place is PWR-0004's");
            }
            j = string.concat(
                j,
                '"',
                n == 3 ? string.concat("d", vm.toString(di * (di + 1))) : names[i],
                '": "',
                vm.toString(a),
                i + 1 < n ? '", ' : '"'
            );
        }
    }

    function _json() internal returns (string memory j) {
        address erc20 = address(uint160(uint256(keccak256("public wraps: an ERC-20"))));
        (address u, bytes memory ret, bytes memory answer) = _partial();
        j = string.concat(
            '{"_comment": "public wraps PWR-0016: the address of the public wrap of (underlying, kind, d), the entry\'s',
            " calldata, a six-word publicWraps answer and a three-word createPublicWraps return. Generated by",
            ' test/v2/PublicWrapsKat.t.sol (WRITE_PUBLIC_WRAPS_KAT=true); UNAUDITED",\n"factory": "',
            vm.toString(FACTORY),
            '",\n"rows": [\n',
            _rows(erc20),
            '],\n"calls": [\n',
            _calls(erc20),
            '],\n"answer": {"factory": "',
            vm.toString(address(f))
        );
        j = string.concat(
            j,
            '", "underlying": "',
            vm.toString(u),
            '", "bytes": "',
            vm.toString(answer),
            '", "places": {',
            _places(answer, 6, u),
            '}},\n"returned": {"factory": "',
            vm.toString(address(f)),
            '", "underlying": "',
            vm.toString(u),
            '", "wrap_kind": 0, "wrap_kind_name": "ZETHER", "bytes": "',
            vm.toString(ret),
            '", "places": {',
            _places(ret, 3, u),
            "}}}\n"
        );
    }

    function test_publicWrapsKat() public {
        string memory j = _json();
        if (vm.envOr("WRITE_PUBLIC_WRAPS_KAT", false)) {
            vm.writeFile(OUT, j);
            return;
        }
        assertEq(
            vm.readFile(OUT),
            j,
            "public_wraps.json is stale: WRITE_PUBLIC_WRAPS_KAT=true forge test --match-path test/v2/PublicWrapsKat.t.sol"
        );
    }

    /// The vector's formula is the factory's: on this test's factory, every row's form gives `predictAddress` under the
    /// public creator id.
    function test_formulaIsTheFactorys() public view {
        address[2] memory us = [address(0xBEEF), address(0)];
        for (uint256 x; x < 2; ++x) {
            for (uint256 w; w < 2; ++w) {
                (, IOpenFactory.TokenKind tk,) = _kindNames(w);
                for (uint256 i; i < 3; ++i) {
                    uint8 d = uint8(i * (i + 1));
                    assertEq(_formula(address(f), us[x], tk, d), _at(us[x], tk, d));
                }
            }
        }
    }
}

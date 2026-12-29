// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IERC5267} from "@openzeppelin/contracts/interfaces/IERC5267.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {IPqzPoolTax} from "../../../src/pqz/pool/IPqzPoolTax.sol";
import {PQZ_UID} from "../helpers/PqzRegistryBase.sol";
import {PqzPoolPrecompile} from "./PqzPoolPrecompile.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {PqzSafety} from "../../../src/pqz/PqzSafety.sol";
import {PqzPoolEntriesBase} from "./PqzPoolEntriesBase.sol";

/// @notice pqz-pool L2 Task 9 Step 3b (controller call 5; controller Q2 / Q3 of 2026-12-14): the fixture tokens the
///         entry-bound rows are made for, and the writer of `smartcontracts/vectors/pqz-pool/<set>/entries-fixture.json`
///         (`FIXTURE=1`; its fields are `entries-fixture.schema.json`). One token per distinct (kind, verify mode, matrix,
///         options) combination the rows of Steps 3b / 3c name (Q2), each made by `createToken` with the salt
///         `keccak256(<its stable name>)`, in a fixed order on one stack (so fixed addresses). At `n2304-kmax4096`, `mds`:
///         every variant of the 31 (the four form-1 tokens carry `WITHDRAW-HIDDEN` C x U, the two `OFFCHAIN` tokens
///         `WITHDRAW-COMMIT` A0 C L0 and `NOTE-OUT` U, the link, `NAMED_ASP` and `CHAIN_DERIVED` tokens the other
///         `WITHDRAW` / `WITHDRAW-COMMIT` A C L rows; the two `CHAIN_DERIVED` tokens share deposit numbers for the
///         association leaf); under `p2`, and at the two other pool sets under both matrices, the three tokens of the
///         dearest variant per op (L0 / L1's controller call 12). The depositor (alice) holds `FUND` shielded units on every
///         token as one TRIVIAL entry: the stage reads that account from the file (Q3), it never rebuilds it. UNAUDITED.
contract PqzPoolEntriesFixtureTest is PqzPoolEntriesBase {
    address[] internal toks;
    string[] internal names;

    function setUp() public virtual override {
        super.setUp();
        V[] memory list = _variants();
        for (uint256 i; i < list.length; ++i) {
            names.push(_name(list[i]));
            toks.push(_make(list[i]));
        }
        string[] memory suffix;
        (list, suffix) = _taxVariants();
        for (uint256 i; i < list.length; ++i) {
            names.push(string.concat(_name(list[i]), suffix[i]));
            toks.push(_makeTaxed(list[i], suffix[i]));
        }
    }

    // ------------------------------------------------------------------ the file

    function _file() internal view returns (string memory) {
        return string.concat(vm.projectRoot(), "/../vectors/pqz-pool/", PqzSet.NAME, "/entries-fixture.json");
    }

    function _kv(string memory k, string memory v) internal pure returns (string memory) {
        return string.concat('"', k, '": ', v);
    }

    function _q(string memory v) internal pure returns (string memory) {
        return string.concat('"', v, '"');
    }

    function _h(bytes memory b) internal pure returns (string memory) {
        return _q(vm.toString(b));
    }

    function _w(bytes32 w) internal pure returns (string memory) {
        return _q(vm.toString(w));
    }

    function _a(address a) internal pure returns (string memory) {
        return _h(abi.encodePacked(a));
    }

    function _n(uint256 x) internal pure returns (string memory) {
        return vm.toString(x);
    }

    /// `items` joined into a JSON array, one per line at `ind`
    function _arr(string[] memory items, string memory ind) internal pure returns (string memory) {
        return items.length == 0 ? "[]" : _join("[\n", items, ind, "]");
    }

    /// `fields` joined into a JSON object
    function _obj(string[] memory fields, string memory ind) internal pure returns (string memory) {
        return _join("{\n", fields, ind, "}");
    }

    /// One allocation of the joined length: a concat per item copies the file so far each time (EVM memory limit).
    function _join(string memory open, string[] memory items, string memory ind, string memory close)
        internal
        pure
        returns (string memory)
    {
        uint256 n = bytes(open).length + bytes(ind).length + bytes(close).length;
        for (uint256 i; i < items.length; ++i) {
            n += bytes(ind).length + 2 + bytes(items[i]).length + (i + 1 < items.length ? 2 : 1);
        }
        bytes memory r = new bytes(n);
        uint256 at = _put(r, 0, open);
        for (uint256 i; i < items.length; ++i) {
            at = _put(r, _put(r, _put(r, at, ind), "  "), items[i]);
            at = _put(r, at, i + 1 < items.length ? ",\n" : "\n");
        }
        require(_put(r, _put(r, at, ind), close) == n, "joined length");
        return string(r);
    }

    /// `s` copied into `r` at `at`; the offset after it.
    function _put(bytes memory r, uint256 at, string memory s) private pure returns (uint256) {
        uint256 len = bytes(s).length;
        require(at + len <= r.length, "joined bound");
        assembly ("memory-safe") {
            mcopy(add(add(r, 32), at), add(s, 32), len)
        }
        return at + len;
    }

    /// The bytes of an SSTORE2-style pointer: its code after the STOP byte.
    function _data(address ptr) internal view returns (bytes memory d) {
        bytes memory code = ptr.code;
        d = new bytes(code.length - 1);
        for (uint256 i; i < d.length; ++i) {
            d[i] = code[i + 1];
        }
    }

    function _separator(address t) internal view returns (bytes32) {
        (, string memory name, string memory ver, uint256 cid, address vc, bytes32 s,) = IERC5267(t).eip712Domain();
        bytes32 th = keccak256(
            "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)"
        );
        bytes memory head = abi.encode(th, keccak256(bytes(name)), keccak256(bytes(ver)));
        return keccak256(bytes.concat(head, abi.encode(cid, vc, s)));
    }

    /// The whole file, every word read from the live tokens and the registry.
    function _render() internal view returns (string memory) {
        string[] memory ts = new string[](toks.length);
        for (uint256 i; i < toks.length; ++i) {
            ts[i] = _token(i);
        }
        bytes32[4] memory uas = [alice, bob, aud, carol];
        string[4] memory labels = [
            "alice: PQZ key statement_transfer.json rows[0] pk_f, mldsa65 filler seed 1",
            "bob: PQZ key statement_transfer.json rows[0] pk_t, mldsa65 filler seed 2",
            "aud: PQZ key statement_transfer.json rows[0] pk_a, mldsa65 filler seed 3",
            "carol: PQZ key _pk(7), mldsa65 filler seed 4"
        ];
        string[] memory us = new string[](4);
        for (uint256 i; i < 4; ++i) {
            us[i] = _ua(uas[i], labels[i], uint8(i + 1));
        }
        string[] memory top = new string[](7);
        top[0] = _kv("comment", _q(_comment()));
        top[1] = _kv("set", _q(PqzSet.NAME));
        top[2] = _kv("chainId", _n(block.chainid));
        top[3] = _kv("chainUid", _w(PQZ_UID));
        top[4] = _kv("registry", _a(address(reg)));
        top[5] = _kv("tokens", _arr(ts, "  "));
        top[6] = _kv("uas", _arr(us, "  "));
        return string.concat(_obj(top, ""), "\n");
    }

    function _comment() internal view returns (string memory s) {
        s = string.concat(
            "Generated by smartcontracts/evm/test/pqz/pool/PqzPoolEntriesFixture.t.sol (FIXTURE=1), do not edit; its fields are ",
            "entries-fixture.schema.json. Test seeds and public words only. One token per distinct (kind, verify mode, matrix, ",
            "options) combination the entry rows name (controller Q2 of 2026-12-14), salt keccak256(name): "
        );
        for (uint256 i; i < names.length; ++i) {
            s = string.concat(s, i == 0 ? "" : ", ", names[i]);
        }
        s = string.concat(s, ". UNAUDITED.");
    }

    function _token(uint256 i) internal view returns (string memory) {
        address t = toks[i];
        IPqzPool p = IPqzPool(t);
        string[] memory f = new string[](21);
        f[0] = _kv("variant", _q(names[i]));
        f[1] = _kv("kind", _n(NormalPqzToken(t).kind()));
        f[2] = _kv("address", _a(t));
        f[3] = _kv("create3Salt", _w(keccak256(bytes(names[i]))));
        f[4] = _kv("domainSeparator", _w(_separator(t)));
        f[5] = _kv("verifyMode", _n(IPqzToken(t).pqzVerifyConfig().pqzVerifyMode));
        f[6] = _kv("auditorMode", _n(uint8(NormalPqzToken(t).auditorMode())));
        IPqzToken.PqzVerifyConfig memory vc = IPqzToken(t).pqzVerifyConfig();
        f[7] = _kv("valuePsid", _w(NormalPqzToken(t).proofSystemId()));
        f[8] = _kv("verifierFee", _n(vc.verifierFee));
        f[9] = _kv("opening", vc.pqzOpening ? "true" : "false");
        f[10] = _kv("poolConfig", _config(p.poolConfig()));
        uint256[6] memory pi = p.poolConstant();
        string[] memory pw = new string[](6);
        for (uint256 j; j < 6; ++j) {
            pw[j] = _q(_n(pi[j]));
        }
        f[11] = _kv("pi", _arr(pw, "      "));
        f[12] = _kv("poolPsid", _w(p.poolPsid()));
        (, address ptr,) = p.poolSink();
        f[13] = _kv("sinkPointerDataHash", _w(keccak256(_data(ptr))));
        f[14] = _kv("withdrawForm", _n(p.poolWithdrawForm()));
        f[15] = _kv("assocStep", _n(p.poolAssocStep()));
        f[16] = _kv("auditorUA", _w(NormalPqzToken(t).auditorUA()));
        (uint32 epoch,,,,) = NormalPqzToken(t).auditorState();
        f[17] = _kv("auditorEpoch", _n(epoch));
        f[18] = _kv("shieldScale", _q(_n(NormalPqzToken(t).shieldScale())));
        f[19] = _kv("depositor", _account(t, alice));
        f[20] = _kv("holderKeys", _holderKeys(t));
        return _obj(f, "    ");
    }

    /// The scope an `OFFCHAIN` token reads its holders' keys under (PqzCore._keyOf): the token (`offchain-token`) or 0.
    function _scope(address t) internal view returns (address) {
        return IPqzToken(t).pqzVerifyConfig().pqzOwnKey ? t : address(0);
    }

    function _off(address t) internal view returns (bool) {
        return IPqzToken(t).pqzVerifyConfig().pqzVerifyMode == PqzCore.OFFCHAIN;
    }

    /// The version and pointer of the key `t` reads for `ua` (PqzCore._keyOf, CTR-PQZ-0037): the registry key on a
    /// `PRECOMPILE` token, the scoped record on an `OFFCHAIN` one (T10-7).
    function _keyOf(address t, bytes32 ua) internal view returns (uint64 kv, address ptr) {
        if (_off(t)) (kv, ptr,,) = IUARegistry(address(reg)).pqzScopedKeyOf(ua, _scope(t));
        else (kv, ptr,,) = reg.pqzKeyOf(ua);
    }

    /// `holderKeys`: empty on a `PRECOMPILE` token (`uas[]` applies); on an `OFFCHAIN` token the key it reads for each
    /// of `uas[]`, in its order (T10-7).
    function _holderKeys(address t) internal view returns (string memory) {
        if (!_off(t)) return "[]";
        bytes32[4] memory uas = [alice, bob, aud, carol];
        string[] memory ks = new string[](4);
        for (uint256 i; i < 4; ++i) {
            (uint64 kv, address ptr) = _keyOf(t, uas[i]);
            string[] memory f = new string[](4);
            f[0] = _kv("ua", _w(uas[i]));
            f[1] = _kv("scope", _a(_scope(t)));
            f[2] = _kv("pqzKey", _h(_data(ptr)));
            f[3] = _kv("pqzKeyVersion", _n(kv));
            ks[i] = _obj(f, "        ");
        }
        return _arr(ks, "      ");
    }

    function _config(IFactoryToken.PqzPoolConfig memory c) internal pure returns (string memory) {
        string[] memory d = new string[](c.denominations.length);
        for (uint256 j; j < d.length; ++j) {
            d[j] = _n(c.denominations[j]);
        }
        string[] memory f = new string[](9);
        f[0] = _kv("mode", _n(c.mode));
        f[1] = _kv("hashMatrix", _n(c.hashMatrix));
        f[2] = _kv("hashKind", _n(c.hashKind));
        f[3] = _kv("ragequitMode", _n(c.ragequitMode));
        f[4] = _kv("associationMode", _n(c.associationMode));
        f[5] = _kv("aspUA", _w(c.aspUA));
        f[6] = _kv("auditorLink", c.auditorLink ? "true" : "false");
        f[7] = _kv("denominations", _arr(d, "        "));
        f[8] = _kv("maxFee", _n(c.maxFee));
        return _obj(f, "      ");
    }

    function _account(address t, bytes32 ua) internal view returns (string memory) {
        (uint64 kv,) = _keyOf(t, ua);
        IPqzToken.AccountState memory a = IPqzToken(t).pqzAccount(ua, kv);
        string[] memory pend = new string[](a.pendingCount - a.rolled);
        for (uint64 i = a.rolled; i < a.pendingCount; ++i) {
            pend[i - a.rolled] = _h(IPqzToken(t).pqzPendingCt(ua, kv, i));
        }
        string[] memory f = new string[](9);
        f[0] = _kv("ua", _w(ua));
        f[1] = _kv("keyVersion", _n(kv));
        f[2] = _kv("sendCounter", _n(a.sendCounter));
        f[3] = _kv("pendingCount", _n(a.pendingCount));
        f[4] = _kv("rolled", _n(a.rolled));
        f[5] = _kv("floor", _n(a.floor));
        f[6] = _kv("accUnits", _n(a.accUnits));
        f[7] = _kv("acc", _h(IPqzToken(t).pqzAcc(ua, kv)));
        f[8] = _kv("pending", _arr(pend, "        "));
        return _obj(f, "      ");
    }

    function _ua(bytes32 ua, string memory label, uint8 seed) internal view returns (string memory) {
        (uint64 kv, address ptr,,) = reg.pqzKeyOf(ua);
        string[] memory f = new string[](6);
        f[0] = _kv("ua", _w(ua));
        f[1] = _kv("seedLabel", _q(label));
        f[2] = _kv("kind", _n(IUARegistry(address(reg)).kindOf(ua)));
        f[3] = _kv("signingKeyHash", _w(keccak256(_mlPk(seed))));
        f[4] = _kv("pqzKey", _h(_data(ptr)));
        f[5] = _kv("pqzKeyVersion", _n(kv));
        return _obj(f, "    ");
    }

    // ------------------------------------------------------------------ the tests

    /// `FIXTURE=1` writes the file; every run then re-derives every word from the live tokens and compares the whole file.
    function test_fixtureFile_equalsTokens() public {
        string memory want = _render();
        if (vm.envOr("FIXTURE", false)) vm.writeFile(_file(), want);
        assertEq(vm.readFile(_file()), want, "entries-fixture.json is the live tokens' (regenerate with FIXTURE=1)");
    }

    /// Every object of the file has exactly the schema's fields, each of its type.
    function test_fixtureFile_matchesSchema() public view {
        string memory j = vm.readFile(_file());
        string memory s = vm.readFile(string.concat(vm.projectRoot(), SCHEMA));
        _section(j, "", s, "top");
        uint256 nt = _len(j, ".tokens");
        assertEq(nt, toks.length, "one row per fixture token");
        for (uint256 i; i < nt; ++i) {
            uint256 fmp = _mark();
            string memory at = string.concat(".tokens[", vm.toString(i), "]");
            _section(j, at, s, "Token");
            _section(j, string.concat(at, ".poolConfig"), s, "PoolConfig");
            _section(j, string.concat(at, ".depositor"), s, "Account");
            uint256 nk = _len(j, string.concat(at, ".holderKeys"));
            assertEq(
                nk, vm.parseJsonUint(j, string.concat(at, ".verifyMode")) == 1 ? 4 : 0, "holderKeys: uas[] on OFFCHAIN"
            );
            for (uint256 k; k < nk; ++k) {
                _section(j, string.concat(at, ".holderKeys[", vm.toString(k), "]"), s, "HolderKey");
            }
            _release(fmp);
        }
        uint256 nu = _len(j, ".uas");
        for (uint256 i; i < nu; ++i) {
            _section(j, string.concat(".uas[", vm.toString(i), "]"), s, "UA");
        }
    }

    /// The schema check refuses a field dropped, an unknown one and one of another type (one row each, on the first
    /// token's object); the file as written passes (the positive control).
    function test_fixtureSchema_refusesViolations() public {
        string memory j = vm.readFile(_file());
        string memory s = vm.readFile(string.concat(vm.projectRoot(), SCHEMA));
        this.checkSection(j, ".tokens[0]", s, "Token");
        string[3] memory bad = [
            vm.replace(j, '"auditorEpoch": 0,\n', ""),
            vm.replace(j, '"auditorEpoch": 0,\n', '"auditorEpoch": 0,\n      "extra": 0,\n'),
            vm.replace(j, '"verifyMode": 0,\n', '"verifyMode": "x",\n')
        ];
        for (uint256 i; i < 3; ++i) {
            try this.checkSection(bad[i], ".tokens[0]", s, "Token") {
                revert(string.concat("violation ", vm.toString(i), " passed the schema check"));
            } catch {}
        }
    }

    function checkSection(string memory j, string memory at, string memory s, string memory sec) external view {
        _section(j, at, s, sec);
    }

    /// The length of the array of objects at `key`.
    function _len(string memory j, string memory key) internal view returns (uint256 n) {
        while (vm.keyExistsJson(j, string.concat(key, "[", vm.toString(n), "]"))) {
            ++n;
        }
    }

    /// The object at `at` has exactly the field names of the schema's section `sec` (none missing, none unknown) and each
    /// value parses as its type (`_typed`, a failure named by the field). A number written
    /// as a string, or the reverse, is the byte comparison's (`test_fixtureFile_equalsTokens`) and the stage's to refuse.
    function _section(string memory j, string memory at, string memory s, string memory sec) internal view {
        string[] memory names = abi.decode(vm.parseJson(s, string.concat(".", sec, "[*].name")), (string[]));
        string[] memory types = abi.decode(vm.parseJson(s, string.concat(".", sec, "[*].type")), (string[]));
        string[] memory keys = vm.parseJsonKeys(j, bytes(at).length == 0 ? "$" : at);
        assertEq(keys.length, names.length, string.concat(sec, ": the field count"));
        for (uint256 i; i < names.length; ++i) {
            bool found;
            for (uint256 k; k < keys.length; ++k) {
                found = found || keccak256(bytes(keys[k])) == keccak256(bytes(names[i]));
            }
            assertTrue(found, string.concat(sec, ": field ", names[i], " missing"));
            uint256 fmp = _mark();
            bool ok = _typed(j, string.concat(at, ".", names[i]), types[i]);
            _release(fmp);
            if (!ok) revert(string.concat(sec, ".", names[i], ": not of type ", types[i]));
        }
    }

    /// The free memory pointer, and its reset: each cheatcode and external call copies the whole file into fresh
    /// memory, which a loop over every field of 16 tokens would otherwise never free (the memory limit, then a
    /// failed call); nothing allocated between the two is read after.
    function _mark() internal pure returns (uint256 fmp) {
        assembly ("memory-safe") {
            fmp := mload(0x40)
        }
    }

    function _release(uint256 fmp) internal pure {
        assembly ("memory-safe") {
            mstore(0x40, fmp)
        }
    }

    /// Whether the value at `key` is of `ty` (schema types; an object type is checked by its own section). Each parse is a
    /// `try` on the cheatcode itself, no external frame of ours: one would copy the whole file per field.
    function _typed(string memory j, string memory key, string memory ty) internal view returns (bool) {
        bytes32 t = keccak256(bytes(ty));
        if (t == keccak256("string")) {
            try vm.parseJsonString(j, key) {}
            catch {
                return false;
            }
        } else if (
            t == keccak256("uint8") || t == keccak256("uint16") || t == keccak256("uint32") || t == keccak256("uint64")
        ) {
            uint256 bits =
                t == keccak256("uint8") ? 8 : t == keccak256("uint16") ? 16 : t == keccak256("uint32") ? 32 : 64;
            try vm.parseJsonUint(j, key) returns (uint256 x) {
                return x < (1 << bits);
            } catch {
                return false;
            }
        } else if (t == keccak256("uint256")) {
            try vm.parseJsonUint(j, key) {}
            catch {
                return false;
            }
        } else if (t == keccak256("bytes32")) {
            try vm.parseJsonBytes32(j, key) {}
            catch {
                return false;
            }
        } else if (t == keccak256("address")) {
            try vm.parseJsonAddress(j, key) {}
            catch {
                return false;
            }
        } else if (t == keccak256("bytes")) {
            try vm.parseJsonBytes(j, key) {}
            catch {
                return false;
            }
        } else if (t == keccak256("bool")) {
            try vm.parseJsonBool(j, key) {}
            catch {
                return false;
            }
        } else if (t == keccak256("uint64[]")) {
            try vm.parseJsonUintArray(j, key) {}
            catch {
                return false;
            }
        } else if (t == keccak256("uint256[]")) {
            try vm.parseJsonStringArray(j, key) returns (string[] memory w) {
                return w.length == 6;
            } catch {
                return false;
            }
        } else if (t == keccak256("bytes[]")) {
            try vm.parseJsonBytesArray(j, key) {}
            catch {
                return false;
            }
        } else if (t == keccak256("Token[]") || t == keccak256("UA[]")) {
            return _len(j, key) != 0;
        } else if (t == keccak256("HolderKey[]")) {
            return vm.keyExistsJson(j, key); // empty on a PRECOMPILE token; its objects by their own section
        } else if (t != keccak256("PoolConfig") && t != keccak256("Account")) {
            return false;
        }
        return true;
    }

    /// Task 9 Step 3b (mutant `entries-ignores-fixture-token`): `entries.json` (the stage `pqz-pool-vectors entries`) lists
    /// the fixture tokens in order; the header words `proofSystemId`, `chainId`, `token`, `chainUid` of each token's first
    /// pool-op row (ops 8-12, 14) are that live token's `poolPsid()`, chain id, address and chain uid, and its step-1 row
    /// (op 1) carries the token's own op-1 id `proofSystemId()` (PQP-0061), never `poolPsid()`.
    function test_fixtureRow_headerIsTokens() public view {
        string memory dir = string.concat(vm.projectRoot(), "/../vectors/pqz-pool/", PqzSet.NAME, "/");
        string memory j = vm.readFile(string.concat(dir, "entries.json"));
        for (uint256 i; i < toks.length; ++i) {
            string memory tk = string.concat(".tokens[", vm.toString(i), "]");
            assertEq(vm.parseJsonString(j, string.concat(tk, ".variant")), names[i], "the fixture's order");
            // bit 0 a step-1 row checked, bit 1 a pool-op row, bit 2 a taxed step B's: a taxed token's script has no step 1
            uint256 seen;
            uint256 all = _isTaxed(i) ? 6 : 3;
            for (uint256 k; seen != all; ++k) {
                seen |= _rowHeader(j, dir, string.concat(tk, ".rows[", vm.toString(k), "]"), toks[i], seen);
            }
        }
    }

    /// The taxed tokens come after `_variants()`'s.
    function _isTaxed(uint256 i) internal pure returns (bool) {
        return i >= _variants().length;
    }

    /// the row's header checked when it is the token's first of its class (bit 0 op 1, bit 1 a pool op); the bit
    function _rowHeader(string memory j, string memory dir, string memory row, address t, uint256 seen)
        internal
        view
        returns (uint256 bit)
    {
        uint256 op = vm.parseJsonUint(j, string.concat(row, ".op"));
        bit = op == 1 ? 1 : (op >= 8 && op <= 12) || op == 14 ? 2 : op == 17 ? 4 : 0;
        if (bit == 0 || seen & bit != 0) return 0;
        string memory file = string.concat(dir, vm.parseJsonString(j, string.concat(row, ".rowFile")));
        bytes memory st = vm.parseJsonBytes(vm.readFile(file), ".stmt");
        bytes32 id = op == 17 ? IPqzPoolTax(t).poolTaxPsid() : IPqzPool(t).poolPsid();
        _headerIs(st, t, op == 1 ? NormalPqzToken(t).proofSystemId() : id, op == 1);
    }

    function _headerIs(bytes memory st, address t, bytes32 id, bool op1) internal view {
        bytes32[5] memory w;
        for (uint256 x; x < 5; ++x) {
            bytes32 v;
            assembly ("memory-safe") { v := mload(add(st, add(32, mul(32, x)))) }
            w[x] = v;
        }
        assertEq(w[1], id, "proofSystemId");
        assertEq(uint256(w[2]), block.chainid, "chainId");
        assertEq(w[3], bytes32(uint256(uint160(t))), "token");
        bytes32 uid;
        // op 1: chainUid is header word 16; a pool op: word 4
        uint256 off = op1 ? 32 + 32 * 16 : 32 + 32 * 4;
        assembly ("memory-safe") { uid := mload(add(st, off)) }
        assertEq(uid, PQZ_UID, "chainUid");
    }

    /// an op 13 call `entries.json` records (forge reads its `0x` fields as bytes; the keys in alphabetical order)
    struct EntryCall {
        bytes input;
        uint256 len;
        string mode;
        bytes output;
        uint256 status;
        string tree;
    }

    /// Task 9 Step 3c: every op 13 call `entries.json` records loads into the stand-in beside `merkle-op.json`'s rows, and
    /// each recorded input sent to it answers its recorded bytes (status 0, `len` bytes); the control, a recorded call
    /// with its row left out, is a miss by Task 5's rule (the failed flag set).
    function test_fixtureRows_op13Loaded() public {
        PqzPoolPrecompile s = _standIn();
        _load(s, _merkleRows(PqzSet.NAME, "append-seq", "mds"), 4);
        string memory j =
            vm.readFile(string.concat(vm.projectRoot(), "/../vectors/pqz-pool/", PqzSet.NAME, "/entries.json"));
        EntryCall[] memory c = abi.decode(vm.parseJson(j, "$.tokens[*].rows[*].merkle[*]"), (EntryCall[]));
        assertGt(c.length, 0, "recorded calls");
        for (uint256 i; i < c.length; ++i) {
            s.loadRow(c[i].input, c[i].output);
        }
        for (uint256 i; i < c.length; ++i) {
            (bool ok, bytes memory r) = PqzSafety.PQZ.call(c[i].input);
            assertTrue(ok);
            assertEq(c[i].status, 0);
            assertEq(r.length, c[i].len, "len");
            assertEq(r, c[i].output, "the recorded bytes");
        }
        assertEq(uint256(vm.load(address(vm), bytes32("failed"))), 0, "no miss");
        // control: one recorded call left out is a miss
        s.unloadRow(c[0].input);
        PqzSafety.PQZ.call(c[0].input);
        assertEq(uint256(vm.load(address(vm), bytes32("failed"))), 1, "the left-out row misses");
        vm.store(address(vm), bytes32("failed"), bytes32(0)); // this test's own miss, on purpose
    }
}

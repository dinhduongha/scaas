// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IERC5267} from "@openzeppelin/contracts/interfaces/IERC5267.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {nid} from "../../helpers/Ids.sol";
import {PqzRegFixture} from "../../as/confidential/PqzRegFixture.sol";
import {PoolSinkKey} from "../../../script/pqz/PoolSinkKey.sol";
import {PQZ_UID} from "../helpers/PqzRegistryBase.sol";
import {PqzPoolPrecompile, PqzPoolPrecompileKit} from "./PqzPoolPrecompile.sol";
import {PqzSafety} from "../../../src/pqz/PqzSafety.sol";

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
contract PqzPoolEntriesFixtureTest is PqzRegFixture, PqzPoolPrecompileKit {
    string internal constant SCHEMA = "/../vectors/pqz-pool/entries-fixture.schema.json";
    uint256 internal constant MAX_SHIELDED = 1 << 60;
    uint256 internal constant FUND = 1 << 50;
    uint64 internal constant MAX_FEE = 1 << 32;

    uint8 internal constant ALL = 0;
    uint8 internal constant CHAIN = 1;
    uint8 internal constant NAMED = 2;

    /// one fixture token's combination
    struct V {
        uint8 kind; // 4 NORMAL_PQZ, 12 NORMAL_PQZ_REGULATED
        bool off; // OFFCHAIN
        uint8 matrix; // 0 mds (Cauchy), 1 p2
        uint8 assoc; // ALL, CHAIN_DERIVED, NAMED_ASP
        bool c; // ragequitMode CREATOR
        bool l; // auditorLink
        bool u; // auditorMode not NONE
    }

    address[] internal toks;
    V[] internal vs;

    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    function setUp() public virtual override {
        poolSink = PoolSinkKey.write(PQZ_UID);
        super.setUp();
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
        V[] memory list = _variants();
        for (uint256 i; i < list.length; ++i) {
            vs.push(list[i]);
            toks.push(_make(list[i]));
        }
    }

    // ------------------------------------------------------------------ the combinations (controller Q2)

    function _variants() internal pure returns (V[] memory r) {
        bool full = keccak256(bytes(PqzSet.NAME)) == keccak256("n2304-kmax4096");
        r = new V[](full ? 16 : 8);
        uint256 n;
        if (full) {
            // form 1 (ALL, no link, Cauchy, PRECOMPILE): WITHDRAW-HIDDEN C x U, WITHDRAW A0 C L0, RAGEQUIT C x U, NOTE-IN C
            r[n++] = V(4, false, 0, ALL, false, false, false);
            r[n++] = V(4, false, 0, ALL, false, false, true);
            r[n++] = V(4, false, 0, ALL, true, false, false);
            r[n++] = V(4, false, 0, ALL, true, false, true);
            // OFFCHAIN, so form 2 at A0 L0: WITHDRAW-COMMIT A0 C L0, NOTE-OUT U0 / U1
            r[n++] = V(4, true, 0, ALL, false, false, false);
            r[n++] = V(4, true, 0, ALL, true, false, true);
            // the link (L1 needs an auditor: U1): WITHDRAW / WITHDRAW-COMMIT A0 C L1, LINK
            r[n++] = V(4, false, 0, ALL, false, true, true);
            r[n++] = V(4, false, 0, ALL, true, true, true);
            // NAMED_ASP: WITHDRAW / WITHDRAW-COMMIT A1 C0 L
            r[n++] = V(4, false, 0, NAMED, false, false, true);
            r[n++] = V(4, false, 0, NAMED, false, true, true);
            // CHAIN_DERIVED (kind 12, CREATOR): WITHDRAW / WITHDRAW-COMMIT A1 C1 L, the exclusion, two association trees
            r[n++] = V(12, false, 0, CHAIN, true, false, true);
            r[n++] = V(12, false, 0, CHAIN, true, true, true);
        } else {
            n = _dearest(r, n, 0);
            // CHAIN_DERIVED at the other sets too (controller 2026-12-14, item 4): the association leaf on two tokens
            r[n++] = V(12, false, 0, CHAIN, true, false, true);
            r[n++] = V(12, false, 0, CHAIN, true, true, true);
        }
        n = _dearest(r, n, 1);
        // poolAssocStep() = 2 (controller 2026-12-14, item 4): CHAIN_DERIVED under p2 is made where the registry's
        // mldsa65 verifier answers no PRECOMPILE() (a chain without it; `_make`), the stored-node association tree
        if (full) r[n++] = V(12, false, 1, CHAIN, true, false, true);
        assert(n == r.length);
    }

    /// The dearest variant per op (L0 / L1's selection) on three tokens of `matrix`: NOTE-IN C1 and WITHDRAW-HIDDEN C1 U1
    /// (form 1 where the set merges and the matrix is Cauchy, else the named refusal); NOTE-OUT U1 and both ragequits C0
    /// (NOTE-OUT refused where the form is 1); WITHDRAW-COMMIT A1 C1 L1 and LINK.
    function _dearest(V[] memory r, uint256 n, uint8 matrix) internal pure returns (uint256) {
        r[n++] = V(4, false, matrix, ALL, true, false, true);
        r[n++] = V(4, false, matrix, ALL, false, false, true);
        r[n++] = V(4, false, matrix, NAMED, true, true, true);
        return n;
    }

    /// The stable name of a combination (its salt is the keccak of it).
    function _name(V memory v) internal pure returns (string memory) {
        string memory a = v.assoc == ALL ? "all-A0" : v.assoc == CHAIN ? "chain-A1" : "named-A1";
        string memory head = string.concat(
            "k", vm.toString(uint256(v.kind)), v.off ? "-offchain-" : "-precompile-", v.matrix == 0 ? "mds-" : "p2-", a
        );
        return string.concat(head, v.c ? "C1" : "C0", v.l ? "L1" : "L0", v.u ? "U1" : "U0");
    }

    function _make(V memory v) internal returns (address t) {
        aMode = uint8(v.u ? ZetherTypes.AuditorMode.OPTIONAL : ZetherTypes.AuditorMode.NONE);
        vMode = v.off ? PqzCore.OFFCHAIN : 0;
        vUA = v.off ? nid(address(0x0FF5EE)) : bytes32(0);
        vOwnKey = v.off;
        IFactoryToken.TokenConfig memory c = v.kind == 12 ? _regCfg() : _cfg(MAX_SHIELDED);
        c.conf.maxShielded = MAX_SHIELDED;
        IFactoryToken.PqzPoolConfig memory p;
        (p.mode, p.hashMatrix, p.ragequitMode, p.associationMode, p.auditorLink, p.maxFee) =
        (1, v.matrix, v.c ? 1 : 0, v.assoc, v.l, MAX_FEE);
        if (v.assoc == NAMED) p.aspUA = carol;
        p.denominations = new uint64[](2);
        (p.denominations[0], p.denominations[1]) = (1_000_000, 1_000_000_000);
        c.conf.pqzPool = p;
        IOpenFactory.TokenKind k =
            v.kind == 12 ? IOpenFactory.TokenKind.NORMAL_PQZ_REGULATED : IOpenFactory.TokenKind.NORMAL_PQZ;
        // CHAIN_DERIVED under p2: the token reads poolAssocStep() = 2 at creation (PqzPoolInitLib._assocStep), then
        // the verifier's own answer comes back
        bytes memory pc = abi.encodeWithSignature("PRECOMPILE()");
        bool two = v.assoc == CHAIN && v.matrix == 1;
        address mv = IUARegistry(address(reg)).verifierOf(UAKinds.MLDSA65);
        (, bytes memory real) = mv.staticcall(pc);
        if (two) vm.mockCallRevert(mv, pc, "");
        t = factory.createToken(k, 1, abi.encode(c), keccak256(bytes(_name(v))));
        if (two) vm.mockCall(mv, pc, real);
        assertEq(IPqzPool(t).poolAssocStep(), v.assoc != CHAIN ? 0 : two ? 2 : 1, _name(v));
        _holders(t);
        aMode = uint8(ZetherTypes.AuditorMode.OPTIONAL);
        (vMode, vUA, vOwnKey) = (0, bytes32(0), false);
        assertTrue(IPqzPool(t).poolOn(), _name(v));
        _fund(NormalPqzToken(t), alice, FUND);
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
    function _arr(string[] memory items, string memory ind) internal pure returns (string memory s) {
        if (items.length == 0) return "[]";
        s = "[\n";
        for (uint256 i; i < items.length; ++i) {
            s = string.concat(s, ind, "  ", items[i], i + 1 < items.length ? ",\n" : "\n");
        }
        s = string.concat(s, ind, "]");
    }

    /// `fields` joined into a JSON object
    function _obj(string[] memory fields, string memory ind) internal pure returns (string memory s) {
        s = "{\n";
        for (uint256 i; i < fields.length; ++i) {
            s = string.concat(s, ind, "  ", fields[i], i + 1 < fields.length ? ",\n" : "\n");
        }
        s = string.concat(s, ind, "}");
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
        for (uint256 i; i < vs.length; ++i) {
            s = string.concat(s, i == 0 ? "" : ", ", _name(vs[i]));
        }
        s = string.concat(s, ". UNAUDITED.");
    }

    function _token(uint256 i) internal view returns (string memory) {
        address t = toks[i];
        IPqzPool p = IPqzPool(t);
        string[] memory f = new string[](20);
        f[0] = _kv("variant", _q(_name(vs[i])));
        f[1] = _kv("kind", _n(vs[i].kind));
        f[2] = _kv("address", _a(t));
        f[3] = _kv("create3Salt", _w(keccak256(bytes(_name(vs[i])))));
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
        return _obj(f, "    ");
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
        (uint64 kv,,,) = reg.pqzKeyOf(ua);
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
            assertEq(vm.parseJsonString(j, string.concat(tk, ".variant")), _name(vs[i]), "the fixture's order");
            uint256 seen; // bit 0 a step-1 row checked, bit 1 a pool-op row
            for (uint256 k; seen != 3; ++k) {
                seen |= _rowHeader(j, dir, string.concat(tk, ".rows[", vm.toString(k), "]"), toks[i], seen);
            }
        }
    }

    /// the row's header checked when it is the token's first of its class (bit 0 op 1, bit 1 a pool op); the bit
    function _rowHeader(string memory j, string memory dir, string memory row, address t, uint256 seen)
        internal
        view
        returns (uint256 bit)
    {
        uint256 op = vm.parseJsonUint(j, string.concat(row, ".op"));
        bit = op == 1 ? 1 : (op >= 8 && op <= 12) || op == 14 ? 2 : 0;
        if (bit == 0 || seen & bit != 0) return 0;
        string memory file = string.concat(dir, vm.parseJsonString(j, string.concat(row, ".rowFile")));
        bytes memory st = vm.parseJsonBytes(vm.readFile(file), ".stmt");
        _headerIs(st, t, op == 1 ? NormalPqzToken(t).proofSystemId() : IPqzPool(t).poolPsid(), op == 1);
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

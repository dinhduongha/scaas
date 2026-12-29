// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {IConfidentialTax} from "../../../src/regulated/IRegulatedToken.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {nid} from "../../helpers/Ids.sol";
import {PqzRegFixture} from "../../as/confidential/PqzRegFixture.sol";
import {PoolSinkKey} from "../../../script/pqz/PoolSinkKey.sol";
import {PQZ_UID} from "../helpers/PqzRegistryBase.sol";
import {PqzPoolPrecompile, PqzPoolPrecompileKit} from "./PqzPoolPrecompile.sol";

/// @notice pqz-pool L2 Task 10 (from Task 9's fixture): the fixture tokens' combinations, names and maker, shared by the
///         fixture's writer (`PqzPoolEntriesFixtureTest`) and the entry suites. A token is made by `createToken` with the
///         salt `keccak256(<its stable name>)` (CREATE3), so its address, and so each entry row's header, is the same
///         whichever other fixture tokens a suite makes, in any order. UNAUDITED.
abstract contract PqzPoolEntriesBase is PqzRegFixture, PqzPoolPrecompileKit {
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

    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    /// The fixture's stack (the sink key of `PQZ_UID` stored first, op 15 answering the set's self-test); no token yet.
    /// Every suite on this fixture makes pool tokens: skipped whole at a set without a pool (`HAS_POOL` false,
    /// `n2816-kmax65536`; no pool vectors there), as PqzPoolTyped / PqzPoolVerify do.
    function setUp() public virtual override {
        vm.skip(!PqzSet.HAS_POOL);
        poolSink = PoolSinkKey.write(PQZ_UID);
        super.setUp();
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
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

    // ------------------------------------------------------------------ the taxed tokens (the pqz-tax plan, Task PC6)

    /// The value of the note `pqz-pool-vectors` spends in a two-step withdraw (`W + FEE + FEE_B + CHANGE` of
    /// `pqzh_ligero::pool::fixture`): a taxed token's first denomination, so that its script needs the public deposit alone.
    uint64 internal constant TAX_NOTE = 678_187_630_108;
    string internal taxed; // the suffix of the taxed token `_make` makes; empty for every other token

    /// The taxed tokens of the design set, after every token of `_variants()`: kind 12, one per tag of op 17 (`-TAX`,
    /// `-TAX-FEE`, `-TAX-FEE2`, auditor off and on), over both key classes, both verify modes and both matrices. The other
    /// sets have none yet.
    function _taxVariants() internal pure returns (V[] memory r, string[] memory suffix) {
        if (keccak256(bytes(PqzSet.NAME)) != keccak256("n2304-kmax4096")) return (r, suffix);
        (r, suffix) = (new V[](6), new string[](6));
        (r[0], suffix[0]) = (V(12, true, 0, ALL, false, false, false), "-TAX");
        (r[1], suffix[1]) = (V(12, false, 0, ALL, false, false, true), "-TAX");
        (r[2], suffix[2]) = (V(12, true, 1, ALL, false, false, false), "-TAX-FEE");
        (r[3], suffix[3]) = (V(12, false, 1, ALL, false, false, true), "-TAX-FEE");
        (r[4], suffix[4]) = (V(12, true, 0, ALL, false, false, false), "-TAX-FEE2");
        (r[5], suffix[5]) = (V(12, true, 1, ALL, false, false, true), "-TAX-FEE2");
    }

    /// The taxed token of `v` and `suffix`: features 23, 33 and 34, class 1 at 8 %, `minAmt` 10, the fee floors (1 %, 0), the
    /// tax account `carol`, all in force at once; the opening where the fee leg has a group of its own.
    function _makeTaxed(V memory v, string memory suffix) internal returns (address t) {
        (taxed, vOpening) = (suffix, keccak256(bytes(suffix)) == keccak256("-TAX-FEE2"));
        t = _make(v);
        (taxed, vOpening) = ("", false);
        _taxTerms(t);
    }

    /// Features 23, 33 and 34 on `c`, every grant at once.
    function _taxOn(IFactoryToken.TokenConfig memory c) internal pure {
        (c.grantDelay, c.reg.taxRecipient) = (0, nid(address(0x7A0)));
        c.features |= (uint256(1) << GovernanceBits.TAX) | (uint256(1) << GovernanceBits.RELAY_FEE_MIN)
            | (uint256(1) << GovernanceBits.TAX_ACCOUNT);
    }

    /// `_makeTaxed`'s terms on `t`, in force at once.
    function _taxTerms(address t) internal {
        vm.mockCall(address(factory), abi.encodeCall(IOpenFactory.noticePeriod, ()), abi.encode(uint64(0)));
        bytes32 c = EnvKit.codeUidOf(t);
        vm.prank(ownerA);
        NormalPqzToken(t).grantRole(GovernanceBits.RELAY_FEE_MIN, nid(issuer), c);
        vm.startPrank(issuer);
        IConfidentialTax(t).setConfTaxAccount(carol, c);
        IConfidentialTax(t).setConfTaxClass(1, 1, 80_000, 0, false, 0, c);
        IConfidentialTax(t).setConfMinAmt(10, c);
        IConfidentialTax(t).setConfFeeFloors(10_000, 0, c);
        vm.stopPrank();
    }

    /// The stable name of a combination (its salt is the keccak of it).
    function _name(V memory v) internal pure returns (string memory) {
        string memory a = v.assoc == ALL ? "all-A0" : v.assoc == CHAIN ? "chain-A1" : "named-A1";
        string memory head = string.concat(
            "k", vm.toString(uint256(v.kind)), v.off ? "-offchain-" : "-precompile-", v.matrix == 0 ? "mds-" : "p2-", a
        );
        return string.concat(head, v.c ? "C1" : "C0", v.l ? "L1" : "L0", v.u ? "U1" : "U0");
    }

    /// The verifier UA of an `OFFCHAIN` token `_make` creates (a native id whose key no test holds: its verdicts are the
    /// registry's mocked answers; Task 24's suites sign for real).
    function _offVerifier() internal virtual returns (bytes32) {
        return nid(address(0x0FF5EE));
    }

    /// The version `_make` creates `kind` at; a suite of the wrapped kinds sets their configuration here.
    function _wrapCfg(uint8, IFactoryToken.TokenConfig memory) internal virtual returns (uint64) {
        return 1;
    }

    function _make(V memory v) internal returns (address t) {
        aMode = uint8(v.u ? ZetherTypes.AuditorMode.OPTIONAL : ZetherTypes.AuditorMode.NONE);
        vMode = v.off ? PqzCore.OFFCHAIN : 0;
        vUA = v.off ? _offVerifier() : bytes32(0);
        vOwnKey = v.off;
        IFactoryToken.TokenConfig memory c = v.kind == 12 || v.kind == 13 ? _regCfg() : _cfg(MAX_SHIELDED);
        c.conf.maxShielded = MAX_SHIELDED;
        IFactoryToken.PqzPoolConfig memory p;
        (p.mode, p.hashMatrix, p.ragequitMode, p.associationMode, p.auditorLink, p.maxFee) =
        (1, v.matrix, v.c ? 1 : 0, v.assoc, v.l, MAX_FEE);
        if (v.assoc == NAMED) p.aspUA = carol;
        p.denominations = new uint64[](2);
        (p.denominations[0], p.denominations[1]) = (1_000_000, 1_000_000_000);
        if (bytes(taxed).length != 0) {
            _taxOn(c);
            (p.denominations[0], p.denominations[1]) = (TAX_NOTE, 2 * TAX_NOTE);
        }
        c.conf.pqzPool = p;
        uint64 ver = _wrapCfg(v.kind, c);
        // CHAIN_DERIVED under p2: the token reads poolAssocStep() = 2 at creation (PqzPoolInitLib._assocStep), then
        // the verifier's own answer comes back
        bytes memory pc = abi.encodeWithSignature("PRECOMPILE()");
        bool two = v.assoc == CHAIN && v.matrix == 1;
        address mv = IUARegistry(address(reg)).verifierOf(UAKinds.MLDSA65);
        (, bytes memory real) = mv.staticcall(pc);
        if (two) vm.mockCallRevert(mv, pc, "");
        t = factory.createToken(
            IOpenFactory.TokenKind(v.kind), ver, abi.encode(c), keccak256(bytes(string.concat(_name(v), taxed)))
        );
        if (two) vm.mockCall(mv, pc, real);
        assertEq(IPqzPool(t).poolAssocStep(), v.assoc != CHAIN ? 0 : two ? 2 : 1, _name(v));
        _holders(t);
        aMode = uint8(ZetherTypes.AuditorMode.OPTIONAL);
        (vMode, vUA, vOwnKey) = (0, bytes32(0), false);
        assertTrue(IPqzPool(t).poolOn(), _name(v));
        _fund(NormalPqzToken(t), alice, FUND);
    }
}

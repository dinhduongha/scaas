// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IFactoryToken} from "../../../../src/factory/IFactoryToken.sol";
import {IGovernance} from "../../../../src/governance/IGovernance.sol";
import {GovernanceBits} from "../../../../src/governance/GovernanceBits.sol";
import {MetaTxLib} from "../../../../src/common/MetaTxLib.sol";
import {ComplianceRegistry} from "../../../../src/regulated/ComplianceRegistry.sol";
import {IConfidentialTax} from "../../../../src/regulated/IRegulatedToken.sol";
import {IUARegistry} from "../../../../src/ua/IUARegistry.sol";
import {IZetherToken} from "../../../../src/zether/IZetherToken.sol";
import {NormalZetherToken} from "../../../../src/zether/NormalZetherToken.sol";
import {ZetherTypes} from "../../../../src/zether/ZetherTypes.sol";
import {IZetherPool} from "../../../../src/zether/pool/IZetherPool.sol";
import {IZetherPoolTax} from "../../../../src/zether/pool/IZetherPoolTax.sol";
import {ZetherPoolTypes} from "../../../../src/zether/pool/ZetherPoolTypes.sol";
import {EnvKit} from "../../../helpers/EnvKit.sol";
import {ZetherKeys} from "../../helpers/ZetherKeys.sol";
import {nid} from "../../../helpers/Ids.sol";
import {Holder} from "../../../as/helpers/RegFixture.sol";
import {PoolHiddenBase} from "./PoolHiddenFixture.t.sol";

/// @notice The taxed payment from the pool on tokens of kinds 10 and 11 (spec 2026-12-22-zether-pool-taxed-payment.md §4; plan
///         Tasks P6 to P9): the tokens, the parties and the rows the entry-bound proofs are made for, shared by the two fixture
///         writers below and the tests. `bob` the payee, `taxU` the default tax account, `dave` a hidden fee's payee, class 1
///         of T1 10 %. A row spends one public deposit of the owner's (`V` = 1000) into 600 to the payee, the tax and a hidden
///         fee of 5. The proofs are the pool crate's (`tax-entries.json`, `tax-gas-entries.json`). UNAUDITED.
abstract contract PoolTaxEntryBase is PoolHiddenBase {
    uint64 internal constant NET = 600;
    uint64 internal constant SANCTIONED = 1 << 16;

    /// A row: its token and note, the tax mode `m` and the fee mode `f` (`_form`), the envelopes (bit 0 the payee's, bit 1 the
    /// tax account's; bit 2: a reference without an envelope, handed over), the auditor's copies, the relayer, the class, the forgery, the row whose change it spends.
    struct TRow {
        string name;
        address t;
        uint32 index;
        uint8 m;
        uint8 f;
        uint8 env;
        bool copies;
        bytes32 relayer;
        uint8 class;
        string forge;
        string afterRow;
    }

    /// A row's call.
    struct TCall {
        address t;
        ZetherPoolTypes.ZetherPoolPayWithTax p;
        ZetherPoolTypes.ZetherPoolTaxCredit credit;
        ZetherPoolTypes.ZetherPoolTaxSigma sigma;
        bytes ranges;
        bytes envelopePayee;
        bytes envelopeTax;
        bytes splitMemo;
        ZetherPoolTypes.ZetherPoolDelivery delivery;
        ZetherPoolTypes.ZetherPoolAuditorLink link;
        bytes proof;
    }

    User internal taxU;
    User internal dave;
    ComplianceRegistry internal creg;
    address internal attester = address(0xA77E);
    TRow[] internal trows;
    /// per token: the secret of its note 0, note `i`'s is `+ i`
    mapping(address => uint256) internal rho0;
    string internal tFile;

    function _taxStack() internal {
        _scenario();
        taxU = _user(0x7A8, address(0xE5));
        dave = _user(0xDA7E, address(0xD4));
        address cadmin = address(new Holder());
        creg = new ComplianceRegistry(nid(cadmin), address(0), bytes32(uint256(0x5EC0)));
        vm.prank(cadmin);
        creg.setKycProvider(nid(attester), true, EnvKit.regUidOf(address(creg)));
    }

    /// Kind `k` with the regulated controls, features 23, 33 and 34 (their holder this contract), auditor mode `a`; `lists`: the
    /// own deny list and the registry's deny mask; `dear`: `CREATOR`, `CHAIN_DERIVED` and the auditor link (circuit 15), else
    /// circuit 8. Class 1 is T1 10 %; `n` notes of the owner's from `rho`.
    function _ttoken(uint8 k, uint8 a, bool lists, bool dear, uint256 rho, uint256 n) internal returns (address t) {
        IFactoryToken.ZetherPoolConfig memory z = _zp(1);
        if (dear) (z.ragequitMode, z.associationMode, z.auditorLink) = (1, 1, true);
        return _ttokenOf(k, a, lists, z, rho, n);
    }

    /// The same with the pool's configuration `z`, `CUSTOM` with the one denomination `V`.
    function _ttokenOf(uint8 k, uint8 a, bool lists, IFactoryToken.ZetherPoolConfig memory z, uint256 rho, uint256 n)
        internal
        returns (address t)
    {
        z.denominations = new uint64[](1);
        z.denominations[0] = V;
        IFactoryToken.TokenConfig memory c = _pcfg(k, a != 0, z);
        (c.conf.auditorMode, c.lockedFeatures, c.admin, c.grantDelay) = (a, 0, nid(address(0x0A11)), 0);
        c.features |= (REG & ~uint256(1 << GovernanceBits.DENYLIST)) | (uint256(1) << GovernanceBits.TAX)
            | (uint256(1) << 33) | (uint256(1) << 34);
        if (a != 0) c.features |= uint256(1) << 32;
        (c.roles.issuer, c.roles.compliance) = (nid(issuer), nid(compliance));
        (c.reg.termsHash, c.reg.taxRecipient) = (keccak256("terms"), bytes32(uint256(0x7A0)));
        if (lists) {
            c.features |= (uint256(1) << GovernanceBits.DENYLIST) | (uint256(1) << GovernanceBits.KYC);
            (c.reg.complianceRegistry, c.reg.deniedFlags) = (address(creg), SANCTIONED);
        }
        t = _made(k, c);
        bytes32 w = _word(t);
        vm.startPrank(address(0x0A11));
        for (uint8 b = 32; b < 35; ++b) {
            if (c.features >> b & 1 == 1) IGovernance(t).grantRole(b, nid(address(this)), w);
        }
        vm.stopPrank();
        vm.prank(issuer);
        IConfidentialTax(t).setConfTaxAccount(_id(taxU), w);
        _class(t, 1, 1, 100_000, 0, false, 0);
        rho0[t] = rho;
        for (uint256 i; i < n; ++i) {
            _deposit(t, rho + i);
        }
    }

    function _id(User memory u) internal pure returns (bytes32) {
        return ZetherTypes.UA.unwrap(u.ua);
    }

    function _word(address t) internal view returns (bytes32) {
        return EnvKit.codeUidOf(t);
    }

    function _class(address t, uint8 id, uint8 mode, uint32 lo, uint32 hi, bool capped, uint64 floor) internal {
        bytes32 w = _word(t);
        vm.prank(issuer);
        IConfidentialTax(t).setConfTaxClass(id, mode, lo, hi, capped, floor, w);
    }

    function _floors(address t, uint32 rate, uint64 floor) internal {
        IConfidentialTax(t).setConfFeeFloors(rate, floor, _word(t));
    }

    /// Class `id` in tax mode `m`: 0 T3 above a floor, 1 T2 without a maximum, 2 T1, 3 T2 within bounds, 4 T1 of 0 %; the fee
    /// floors in fee mode `f`: 0 none, 1 a floor (fee (c)), 2 a rate (fee (d)). As `ZetherTaxGas.t.sol`'s forms.
    function _form(address t, uint8 id, uint8 m, uint8 f) internal {
        if (m == 0) _class(t, id, 3, 0, 0, false, 5);
        else if (m == 1) _class(t, id, 2, 80_000, 0, false, 0);
        else if (m == 3) _class(t, id, 2, 80_000, 120_000, true, 0);
        else _class(t, id, 1, m == 2 ? 100_000 : 0, 0, false, 0);
        if (f == 1) _floors(t, 0, 5);
        else if (f == 2) _floors(t, 5000, 0);
    }

    /// The auditor key becomes `[x]G` in epoch `epoch` (notice 0: at once).
    function _auditorIs(address t, uint256 x, uint32 epoch) internal {
        NormalZetherToken z = NormalZetherToken(t);
        z.setAuditorKey(ZetherKeys.pub(x, bls), epoch, _auditorPop(z, x, epoch), _word(t));
    }

    /// The registry answers a `zether-pool` KEM record for every UA and version (what an envelope's key must have).
    function _kemRecords() internal {
        IUARegistry.KemKey memory k;
        vm.mockCall(
            address(reg),
            abi.encodeWithSelector(IUARegistry.paymentKemAt.selector),
            abi.encode(k, bytes32(uint256(1)), "")
        );
    }

    // ------------------------------------------------------------------ the rows

    function _add(string memory name, address t, uint32 index, uint8 m, uint8 f, uint8 env) internal {
        trows.push(TRow(name, t, index, m, f, env, true, MetaTxLib.pad(RELAYER), 1, "", ""));
    }

    function _last() internal view returns (TRow storage) {
        return trows[trows.length - 1];
    }

    function _dear(address t) internal view returns (bool) {
        return IZetherPool(t).poolConfig().auditorLink;
    }

    /// A row that spends a change (335) pays 100.
    function _net(TRow memory r) internal pure returns (uint64) {
        return bytes(r.afterRow).length == 0 ? NET : 100;
    }

    function _tax(TRow memory r) internal pure returns (uint64) {
        return r.m == 4 ? 0 : _net(r) / 10;
    }

    function _hiddenFee(TRow memory r) internal pure returns (uint64) {
        return r.f == 0 ? 0 : 5;
    }

    function _publicFee(TRow memory r) internal pure returns (uint64) {
        return r.relayer == 0 ? 0 : 5;
    }

    function _s(uint256 v) internal pure returns (string memory) {
        return _q(vm.toString(v));
    }

    function _j(string memory r, string memory k, string memory v) internal pure returns (string memory) {
        return string.concat(r, ", ", _kv(k, v));
    }

    /// Row `i` of the fixture on the state its form makes: the chain words, the note, the parties and their registered keys,
    /// the auditor's, the words in force, the split.
    function _tfixtureRow(uint256 i, uint256 seed) internal returns (string memory s) {
        TRow memory r = trows[i];
        uint256 snap = vm.snapshotState();
        _form(r.t, r.class, r.m, r.f);
        s = string.concat("{", _kv("name", _q(r.name)));
        s = _j(s, "seed", _s(seed));
        s = _j(s, "circuitId", _s(_dear(r.t) ? 15 : 8));
        s = _domainOf(s, r.t);
        s = _noteOf(s, r);
        s = _partiesOf(s, r);
        s = _termsOf(s, r);
        if (bytes(r.forge).length != 0) s = _j(s, "forge", _q(r.forge));
        s = string.concat(s, "}");
        vm.revertToState(snap);
    }

    function _domainOf(string memory s, address t) private view returns (string memory) {
        (, bytes32 uid) = _separator(t);
        s = _j(s, "token", _q(vm.toString(t)));
        s = _j(s, "chainUid", _q(vm.toString(uid)));
        s = _j(s, "chainId", _s(block.chainid));
        return _j(s, "poolId", _q(vm.toString(bytes32(IZetherPool(t).poolId()))));
    }

    function _noteOf(string memory s, TRow memory r) private view returns (string memory) {
        if (bytes(r.afterRow).length != 0) {
            s = _j(s, "after", _q(r.afterRow));
        } else {
            s = _j(s, "index", _s(r.index));
            s = _j(s, "v", _s(V));
            s = _j(s, "rho", _s(rho0[r.t] + r.index));
        }
        s = _j(s, "label", _q(vm.toString(_labelOf(r.t, r.index))));
        s = _j(s, "leaves", _leaves(r.t));
        if (!_dear(r.t)) return s;
        string memory l;
        for (uint256 i; i < IZetherPool(r.t).poolDepositCount(); ++i) {
            l = string.concat(l, i == 0 ? "" : ", ", _q(vm.toString(_labelOf(r.t, uint64(i)))));
        }
        return _j(_j(s, "aspLabels", string.concat("[", l, "]")), "aspIndex", _s(r.index));
    }

    function _partiesOf(string memory s, TRow memory r) private view returns (string memory) {
        bytes memory ya = NormalZetherToken(r.t).auditorKey();
        (uint32 epoch,,,,) = NormalZetherToken(r.t).auditorState();
        string memory ps = string.concat(_q(vm.toString(_id(bob))), ", ", _q(vm.toString(_id(taxU))));
        string memory ks = string.concat(_q(vm.toString(bob.y)), ", ", _q(vm.toString(taxU.y)));
        if (r.f != 0) {
            ps = string.concat(ps, ", ", _q(vm.toString(_id(dave))));
            ks = string.concat(ks, ", ", _q(vm.toString(dave.y)));
        }
        s = _j(s, "parties", string.concat("[", ps, "]"));
        s = _j(s, "keys", string.concat("[", ks, "]"));
        s = _j(s, "yA", ya.length == 0 ? "null" : _q(vm.toString(ya)));
        s = _j(s, "keyEpoch", _s(epoch));
        s = _j(s, "copies", r.copies ? "true" : "false");
        s = _j(s, "relayer", _q(vm.toString(r.relayer)));
        s = _j(s, "fee", _s(_publicFee(r)));
        s = _j(s, "validUntilBlock", _s(VUB));
        bytes32 d = _dear(r.t) ? keccak256(abi.encode(_delivery(true))) : bytes32(0);
        s = _j(s, "deliveryHash", _q(vm.toString(d)));
        s = _j(s, "kemVersionPayee", _s(r.env & 1 == 0 ? 0 : 3));
        s = _j(s, "kemVersionTax", _s(r.env & 2 == 0 ? 0 : 4));
        return r.env & 4 == 0 ? s : _j(s, "handedOver", "true");
    }

    function _termsOf(string memory s, TRow memory r) private view returns (string memory) {
        IConfidentialTax.TaxTerms memory w = IConfidentialTax(r.t).confTaxClass(r.class).terms;
        (uint64 minAmt,,,) = IConfidentialTax(r.t).confMinAmt();
        (uint32 rate, uint64 floor,,,,) = IConfidentialTax(r.t).confFeeFloors();
        if (r.f == 0) (rate, floor) = (0, 0);
        s = _j(s, "taxClass", _s(r.class));
        s = _j(s, "taxRateLo", _s(w.taxRateLo));
        s = _j(s, "taxFloor", _s(w.taxFloor));
        s = _j(s, "taxRateHi", _s(w.taxRateHi));
        s = _j(s, "taxCap", _s(w.taxCap));
        s = _j(s, "minAmt", _s(minAmt));
        s = _j(s, "feeRateLo", _s(rate));
        s = _j(s, "feeFloor", _s(floor));
        s = _j(s, "net", _s(_net(r)));
        s = _j(s, "tax", _s(_tax(r)));
        return _j(s, "relayFee", _s(_hiddenFee(r)));
    }

    /// Writes or checks the fixture file `f` of the scenario's rows.
    function _fixtureFile(string memory f, string memory flag, uint256 seed) internal {
        string memory rows;
        for (uint256 i; i < trows.length; ++i) {
            rows = string.concat(rows, i == 0 ? "" : ",\n    ", _tfixtureRow(i, seed + i));
        }
        _writeOrCheck(f, flag, rows);
    }

    function _writeOrCheck(string memory f, string memory flag, string memory rows) internal {
        string memory out = string.concat(
            "{\n  ",
            _kv(
                "comment",
                _q(
                    string.concat(
                        "Written by test/zether/pool/harness/PoolTaxEntryFixture.t.sol (",
                        flag,
                        "=1), do not edit: the state of each row. Test keys only. UNAUDITED."
                    )
                )
            ),
            ",\n  ",
            _kv("rows", string.concat("[\n    ", rows, "\n  ]")),
            "\n}\n"
        );
        if (vm.envOr(flag, false)) vm.writeFile(_path(f), out);
        else assertEq(out, vm.readFile(_path(f)), string.concat(f, " is current (", flag, "=1 rewrites it)"));
    }

    // ------------------------------------------------------------------ the proved rows

    /// Row `i` of `tFile`, in a call of its own: every read copies the file into memory, unmetered (its cost is quadratic in the
    /// file's size, and no measured call).
    function load(uint256 i) external returns (TCall memory c) {
        vm.pauseGasMetering();
        string memory j = vm.readFile(_path(tFile));
        TRow memory r = trows[i];
        assertEq(vm.parseJsonString(j, _k(i, "name")), r.name, "row order");
        assertEq(vm.parseJsonAddress(j, _k(i, "token")), r.t, "the row's token");
        c.t = r.t;
        (c.p, c.credit, c.sigma, c.link) = abi.decode(
            vm.parseJsonBytes(j, _k(i, "args")),
            (
                ZetherPoolTypes.ZetherPoolPayWithTax,
                ZetherPoolTypes.ZetherPoolTaxCredit,
                ZetherPoolTypes.ZetherPoolTaxSigma,
                ZetherPoolTypes.ZetherPoolAuditorLink
            )
        );
        c.ranges = vm.parseJsonBytes(j, _k(i, "rangeProofs"));
        c.envelopePayee = vm.parseJsonBytes(j, _k(i, "envelopePayee"));
        c.envelopeTax = vm.parseJsonBytes(j, _k(i, "envelopeTax"));
        c.splitMemo = vm.parseJsonBytes(j, _k(i, "splitMemo"));
        c.delivery = _delivery(_dear(r.t));
        c.proof = vm.parseJsonBytes(j, _k(i, "proof"));
        vm.resumeGasMetering();
    }

    function _indexOf(string memory name) internal view returns (uint256 i) {
        while (keccak256(bytes(trows[i].name)) != keccak256(bytes(name))) ++i;
    }

    /// The call of the row `name`; the token in the row's form.
    function _ready(string memory name) internal returns (TCall memory c) {
        TRow memory r = trows[_indexOf(name)];
        _form(r.t, r.class, r.m, r.f);
        c = this.load(_indexOf(name));
    }

    function _data(TCall memory c) internal pure returns (bytes memory) {
        return abi.encodeCall(
            IZetherPoolTax.mtxPoolPayWithTax,
            (c.p, c.credit, c.sigma, c.ranges, c.envelopePayee, c.envelopeTax, c.splitMemo, c.delivery, c.link, c.proof)
        );
    }

    /// The call of `c` by `RELAYER`, its revert bubbled.
    function _pay(TCall memory c) internal {
        vm.prank(RELAYER);
        (bool ok, bytes memory ret) = c.t.call(_data(c));
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
    }

    // ------------------------------------------------------------------ the scenario of `tax-fixture.json`

    /// The tokens: 10 and 11 `FULL` with both deny lists, 10 `OPTIONAL`, 10 `NONE` (circuit 8), 10 on circuit 15, the
    /// same in auditor epoch 1.
    address internal t10;
    address internal t11;
    address internal tOpt;
    address internal tNone;
    address internal tDear;
    address internal tEpoch1;

    string internal constant TFIX = "/../vectors/zether-pool/tax-fixture.json";
    string internal constant TAXES = "/../vectors/zether-pool/tax-entries.json";
    string internal constant PFIX = "/../vectors/zether-pool/tax-plain-fixture.json";
    string internal constant PLAINS = "/../vectors/zether-pool/tax-plain-entries.json";

    function _taxScenario() internal {
        _taxStack();
        t10 = _ttoken(10, 1, true, false, 0x200, 9);
        t11 = _ttoken(11, 1, true, false, 0x220, 3);
        tOpt = _ttoken(10, 2, false, false, 0x240, 2);
        tNone = _ttoken(10, 0, false, false, 0x250, 1);
        tDear = _ttoken(10, 1, false, true, 0x260, 3);
        tEpoch1 = _ttoken(10, 1, false, true, 0x270, 1);
        _auditorIs(tEpoch1, 0xB0D1E5, 1);
        tFile = TAXES;
        _add("t1", t10, 0, 2, 0, 0);
        _add("t1_c_both", t10, 1, 2, 1, 3);
        _last().relayer = 0;
        _add("t2_d_payee", t10, 2, 3, 2, 1);
        _add("t3_c_tax", t10, 3, 0, 1, 2);
        _add("relayer_is_fee_payee", t10, 4, 2, 1, 0);
        _last().relayer = _id(dave);
        _add("zero_tax", t10, 5, 4, 0, 0);
        _add("class2", t10, 6, 2, 0, 0);
        _last().class = 2;
        _add("as_plain", t10, 7, 2, 1, 0);
        _add("same_copy", t10, 8, 2, 1, 0);
        _last().forge = "sameCopy";
        _add("spends_change", t10, 0, 2, 0, 0);
        (_last().afterRow, _last().relayer) = ("t1", 0);
        _add("wrapped_t1", t11, 0, 2, 0, 0);
        _add("wrapped_t1_c_both", t11, 1, 2, 1, 3);
        _add("wrapped_t2_none", t11, 2, 1, 0, 0);
        _add("optional_with", tOpt, 0, 2, 1, 0);
        _add("optional_without", tOpt, 1, 2, 1, 0);
        _last().copies = false;
        _add("none", tNone, 0, 2, 0, 0);
        _last().copies = false;
        _add("dear", tDear, 0, 2, 1, 3);
        _add("dear_plain_link", tDear, 1, 2, 1, 0);
        _last().forge = "plainLinkDigest";
        _add("dear_t1", tDear, 2, 2, 0, 0);
        _add("dear_epoch1", tEpoch1, 0, 2, 1, 3);
    }

    /// The plain hidden withdraw of the note, the `w`, the fee and the change of `as_plain`, to `alice`, in the form of
    /// `hidden-fixture.json`'s rows (a number a JSON number).
    function _plainRow() internal view returns (string memory s) {
        TRow memory r = trows[_indexOf("as_plain")];
        (, bytes32 uid) = _separator(r.t);
        s = string.concat("{", _kv("name", _q("as_plain")), ", ", _kv("seed", "90"), ", ", _kv("circuitId", "8"));
        s = _j(s, "token", _q(vm.toString(r.t)));
        s = _j(s, "chainUid", _q(vm.toString(uid)));
        s = _j(s, "chainId", vm.toString(block.chainid));
        s = _j(s, "poolId", _q(vm.toString(bytes32(IZetherPool(r.t).poolId()))));
        s = _j(s, "index", vm.toString(r.index));
        s = _j(s, "label", _q(vm.toString(_labelOf(r.t, r.index))));
        s = _j(s, "v", vm.toString(V));
        s = _j(s, "rho", vm.toString(rho0[r.t] + r.index));
        s = _j(s, "leg", "0");
        s = _j(s, "recipient", _q(vm.toString(_id(alice))));
        s = _j(s, "amount", vm.toString(NET + _tax(r) + _hiddenFee(r)));
        s = _j(s, "relayer", _q(vm.toString(r.relayer)));
        s = _j(s, "fee", vm.toString(_publicFee(r)));
        s = _j(s, "validUntilBlock", vm.toString(VUB));
        s = _j(s, "deliveryHash", _q(vm.toString(bytes32(0))));
        s = _j(s, "yRcpt", _q(vm.toString(alice.y)));
        s = _j(s, "yA", _q(vm.toString(NormalZetherToken(r.t).auditorKey())));
        s = _j(s, "keyEpoch", "0");
        s = _j(s, "creditCopy", "true");
        s = string.concat(_j(s, "leaves", _leaves(r.t)), "}");
    }

    /// The plain row's call (`tax-plain-entries.json`), read by `PoolHiddenBase`'s row reader.
    function _plain() internal returns (HRow memory) {
        hrows = vm.readFile(_path(PLAINS));
        ZetherPoolTypes.ZetherPoolDelivery memory none;
        return _hrowAt(0, t10, false, none);
    }

    // ------------------------------------------------------------------ the scenario of `tax-gas-fixture.json`

    string internal constant GFIX = "/../vectors/zether-pool/tax-gas-fixture.json";
    string internal constant GASES = "/../vectors/zether-pool/tax-gas-entries.json";

    /// The twelve forms on the cheapest (8) and the dearest (15) of the hidden circuits, then three with envelopes on each; then
    /// the SDK's rows (`_sdkForms`) on the same notes, each row being a state of its own.
    function _gasScenario() internal {
        _taxStack();
        tFile = GASES;
        address[2] memory ts;
        for (uint256 d; d < 2; ++d) {
            address t = ts[d] = _ttoken(10, 1, false, d == 1, 0x300 + 0x40 * d, 15);
            string memory c = d == 0 ? "c8" : "c15";
            for (uint8 i; i < 12; ++i) {
                _add(string.concat(c, "_", _formName(i / 3, i % 3)), t, i, i / 3, i % 3, 0);
            }
            _add(string.concat(c, "_t1_env1"), t, 12, 2, 0, 1);
            _add(string.concat(c, "_t1_c_env1"), t, 13, 2, 1, 1);
            _add(string.concat(c, "_t2_bounds_d_env2"), t, 14, 3, 2, 3);
        }
        _sdkForms("c8", ts[0]);
        _sdkForms("c15", ts[1]);
    }

    /// The 13 pairs of legs and bounds the tax modes and the fee floors make (T1 of 0 % among them; T2 above a fee floor has the
    /// bounds of T3 or T2 above a fee rate, which cost more), each with 0, 1 and 2 envelopes and a reference
    /// (`ZetherTaxGas.t.sol`'s rows).
    function _sdkForms(string memory c, address t) internal {
        for (uint8 n; n < 3; ++n) {
            uint32 i;
            for (uint8 m; m < 5; ++m) {
                for (uint8 f; f < 3; ++f) {
                    if (f == 1 && (m == 1 || m == 3)) continue;
                    string memory name = string.concat(c, "_", _formName(m, f), "_ref", vm.toString(n));
                    _add(name, t, i++, m, f, n == 0 ? 4 : n == 1 ? 1 : 3);
                }
            }
        }
    }

    function _formName(uint8 m, uint8 f) internal pure returns (string memory) {
        string memory a = m == 0 ? "t3" : m == 1 ? "t2" : m == 2 ? "t1" : m == 3 ? "t2_bounds" : "t1_zero";
        return string.concat(a, f == 0 ? "" : f == 1 ? "_c" : "_d");
    }
}

/// @notice Writes `tax-fixture.json`, `tax-plain-fixture.json` and `tax-gas-fixture.json` with `TAX_FIXTURE=1`, else checks them.
///         Two steps, from `smartcontracts/evm` (each in `scripts/capped`): 1. `TAX_FIXTURE=1 forge test --match-path
///         test/zether/pool/harness/PoolTaxEntryFixture.t.sol`; 2. `zether-pool-vectors tax-plains write`, `taxes write` and
///         `taxes-gas write` (the proofs). UNAUDITED.
contract PoolTaxEntryFixtureTest is PoolTaxEntryBase {
    function test_writeTaxFixture() public {
        _taxScenario();
        _fixtureFile(TFIX, "TAX_FIXTURE", 1);
        _writeOrCheck(PFIX, "TAX_FIXTURE", _plainRow());
    }

    function test_writeTaxGasFixture() public {
        _gasScenario();
        _fixtureFile(GFIX, "TAX_FIXTURE", 40);
    }
}

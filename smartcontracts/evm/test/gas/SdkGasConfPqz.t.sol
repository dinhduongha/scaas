// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {NormalPqzToken} from "../../src/pqz/NormalPqzToken.sol";
import {WrappedPqzToken} from "../../src/pqz/WrappedPqzToken.sol";
import {WrappedToken} from "../../src/metatx/WrappedToken.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IERC20MetaTx} from "../../src/metatx/IERC20MetaTx.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {nid} from "../helpers/Ids.sol";
import {SdkGasPqzBase} from "./SdkGasConfidential.t.sol";
import {PqzSet} from "../../src/pqz/PqzSet.sol";
import {EnvKit} from "../helpers/EnvKit.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {IGovernance} from "../../src/governance/IGovernance.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {IPqzToken} from "../../src/pqz/IPqzToken.sol";
import {IConfidentialWrappedToken} from "../../src/confidential/IConfidentialToken.sol";
import {IPqzSigned} from "../as/confidential/PqzRegFixture.sol";
import {transferJson, burnJson, multiJson, T_TRANSFER, T_BURN, T_UNWRAP, T_LEG, T_MULTI} from "../merge/PqzPairs.t.sol";
import {n, a, h} from "../metatx/NamedEntry.t.sol";
import {typedDigest} from "../zether/ZetherTyped.t.sol";
import {noVerdict} from "../pqz/helpers/PqzVerdicts.sol";
import {GasBurner, _qm1BlobCode} from "../pqz/PqzStateGas.t.sol";
import {PqzSlots} from "../pqz/PqzState.t.sol";
import {PqzFixture} from "../pqz/helpers/PqzFixture.sol";
import {PqzOffchainBase} from "../pqz/helpers/PqzOffchainBase.sol";
import {SdkGasPqzFix} from "./SdkGasFixtures.sol";
import {PqzCore} from "../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../src/pqz/PqzCt.sol";
import {PqzNamed, T_NAMED} from "../pqz/helpers/PqzNamed.sol";

/// The enveloped (relayed) forms of the `pqz` kind's non-debit entries the SDK prepares (`entries/pqz.rs`, `zether.rs`'s
/// shields).
interface ISdkGasPqz {
    function mtxShield(MetaTxLib.UAEnvelope calldata e, bytes32 toUA, uint256 amount, IUARegistry.UASig calldata auth)
        external
        returns (bytes memory);
    function mtxWrapShield(
        MetaTxLib.Envelope calldata e,
        address underlying,
        uint256 amountIn,
        bytes32 toUA,
        bytes calldata sig
    ) external returns (bytes memory);
    function mtxRollOver(
        MetaTxLib.UAEnvelope calldata e,
        bytes32 ua,
        uint64 keyVersion,
        uint256 n,
        IUARegistry.UASig calldata auth
    ) external returns (bytes memory);
    function mtxPrepareAcc(
        MetaTxLib.UAEnvelope calldata e,
        bytes32 ua,
        uint64 keyVersion,
        uint256 half,
        IUARegistry.UASig calldata auth
    ) external returns (bytes memory);
}

/// The `pqz` kind's confidential base rows (scaas-sdk spec §13.3; PQZ only, Zether ≠ PQZ) at the build's parameter set,
/// the default `n2304-kmax4096` (`PqzSet.NAME`; no `at-set.sh` run): each entry's enveloped form on the kind's Normal
/// and Wrapped tokens, plain and regulated (`SdkGasKindBase`'s config), relayed and signed by the reference signer
/// (`signer`'s native key). Each token's state before a row: `signer` holds public units (and, on a Wrapped, the leg
/// `usd` approved); `alice` holds `BAL` shielded units (a TRIVIAL entry), the sender of the debits; `more[3]` holds one
/// pending entry of an earlier block and no `acc` (the first roll-over); `more[4]` is registered and holds nothing (the
/// first prepare of each half); `bob`, the receiver of the shields and transfers, holds nothing (a first write), as do
/// `carol`, the multi transfers' second receiver, and `0xD00D`, the unshields' recipient. `mtxPrepareAcc` counts both
/// halves (`<variant>` half 0, `<variant>_half1`). G2: the derived reference signer
/// (`SdkGasPqzBase`, on the fixture's registry made again as a deploy makes it) holds `signer`'s public units in its run.
/// I1 part 2 (owner 2026-11-19, P3: at the bound): `mtxRollOver` at 1, 2, 4, …, `ROLL_MAX` entries
/// (`test_sdkGas_pqzConfRoll…`), of `more[3]`, both halves prepared, `ROLL_MAX` pending entries old enough, each a received payment
/// (`_pCredits`), no `acc` yet.
///
/// I2 (owner 2026-11-19): the single debits (`mtxConfidentialTransferSingle`, `…SingleCompact`, `mtxUnshield`,
/// `mtxUnshieldUnwrap`, `test_sdkGas_pqzConfDebit…`) with stand-ins (`stand_in`) for what the fixture mocks: the `PQZ`
/// precompile a `GasBurner` at the set's calibrated row (`test/vectors/pqz-gas/n2304-kmax4096.json`, calibrated rows
/// 2026-11-15: the worse of `TRANSFER` and `TRANSFER0`, or `BURN`) plus 3 gas a word of the row's input (CTR-PQZ-0011), less
/// 2,900 (a cold stand-in against a warm precompile); the holder's ML-DSA-65 authorization a `GasBurner` at 151,718 (as
/// `PqzStateGas._precompiles`); the proof a filler of the row's proof length, so the calldata's handling is the real size.
///
/// P2 (owner 2026-11-19): the multi transfers (`mtxConfidentialTransfer`, `…Compact`, `test_sdkGas_pqzConfMulti…`) counted by
/// their legs at 1, 2, 4 and 8 (every count the token takes, decoys counted), auditor on, each receiver holding nothing before,
/// the same stand-ins, the `PQZ` precompile at the count's own calibrated row (`M<legs>-on`) and the proof of that row's
/// length. The price steps with the auditor's randomness groups, and one line over the four counts would refuse a transfer that
/// fits, so each entry has a line a band of the legs, keyed `<entry>_le2` (1 and 2) and `<entry>_le8` (4 and 8).
abstract contract SdkGasConfPqzBase is SdkGasPqzBase, PqzSlots, PqzOffchainBase {
    /// The SDK's gas table (`test/vectors/sdk_gas/`, `clients/scaas-sdk/gas/reference/`) is measured at the committed
    /// set, the one every generated `PqzSet.sol` names ("The committed one is <set>;", `gen_set.py`). At another set
    /// (`script/pqz/at-set.sh`) every row runs and nothing is pinned: the proof, the window (`ROLL_MAX`) and the precompile's
    /// rows are the set's own (PR #22 CI, 2026-11-20).
    function _sgCommittedSet() internal view returns (string memory) {
        string memory f = vm.readFile("src/pqz/PqzSet.sol");
        return vm.split(vm.split(f, "The committed one is ")[1], ";")[0];
    }

    function _sgPinned() internal view virtual override returns (bool) {
        return keccak256(bytes(PqzSet.NAME)) == keccak256(bytes(_sgCommittedSet()));
    }

    function setUp() public virtual override {
        super.setUp();
        sgPk = PK; // the fixture's debit builders sign by `signer`
        _proofs(1);
    }

    function _fixtureSka() internal view virtual override(PqzFixture, SdkGasPqzFix) returns (address) {
        return super._fixtureSka();
    }

    // ------------------------------------------------------------------ fixture

    /// The ledger token the Wrapped of the unwrap's row wraps (`_pLegToken`), 0 for `usd`: a leg with a UA ledger pays a derived UA, the
    /// dearer payee, where an ERC-20 pays a native address alone.
    address internal pLeg;

    /// A Wrapped of a plain Normal of the kind, funded as `_pToken`'s; `tok` is it.
    function _pLegToken(bool reg) internal returns (address t) {
        pLeg = _sgCreate(false, false, address(0), keccak256(abi.encode("sgp-leg", reg)));
        t = _sgCreate(true, reg, pLeg, keccak256(abi.encode("sgp-leg-w", reg)));
        _pKeys(t);
        _pPrep(t, true);
    }

    /// `units` public units of `t` to `to`: a mint, or a 1:1 wrap of `usd` (`pLeg` where set) on a Wrapped.
    function _pPub(address t, bool wrapped, address to, uint256 units) internal {
        if (!wrapped) return _public(NormalPqzToken(t), to, units);
        address leg = pLeg == address(0) ? address(usd) : pLeg;
        if (pLeg == address(0)) usd.mint(address(this), units);
        else _public(NormalPqzToken(pLeg), address(this), units);
        IERC20MetaTx(leg).approve(t, units);
        WrappedToken(payable(t)).wrap(leg, units);
        if (to != address(this)) WrappedToken(payable(t)).transfer(to, units);
    }

    function _pPrep(address t, bool wrapped) internal {
        (tok, w) = (NormalPqzToken(t), WrappedPqzToken(payable(t))); // the fixture's builders read `tok`
        _pPub(t, wrapped, signer, 1e10);
        if (wrapped) {
            usd.mint(signer, 1e10);
            vm.prank(signer);
            usd.approve(t, type(uint256).max);
        }
        _pPub(t, wrapped, address(this), (BAL + 20) * SCALE);
        tok.mtxShield(alice, BAL);
        tok.mtxShield(more[3], 20);
        vm.roll(block.number + 1);
    }

    function _pAttest() internal {
        address[7] memory ps = [signer, SG_PAYEE, SG_TAX_TO, SG_RELAYER, SG_FEE_TO, address(this), address(0xD00D)];
        for (uint256 i; i < ps.length; ++i) {
            _sgAttest(nid(ps[i]));
        }
        _sgAttest(UAKinds.uaOf(sgUaKind, sgUaKey)); // G2: the derived reference signer
        _sgAttest(_sgPayeeUa());
        bytes32[5] memory us = [alice, bob, carol, more[3], more[4]];
        for (uint256 i; i < us.length; ++i) {
            _sgAttest(us[i]);
        }
    }

    /// What the entries' names end with on a token of another class than `PRECOMPILE`.
    string internal pTag;

    /// The records an `OFFCHAIN` token `t` reads, of its own scope (none on a `PRECOMPILE` one).
    function _pKeys(address t) internal virtual {
        if (vMode == 0) return;
        bytes32[10] memory us = [alice, bob, carol, aud, more[2], more[3], more[4], more[5], more[6], more[7]];
        for (uint256 i; i < us.length; ++i) {
            _scoped(us[i], t, _spk(++keySeed), vOpening);
        }
        if (pRec.length == 8) _scoped(pRec[7], t, _spk(++keySeed), vOpening); // the only one of them above it has not
    }

    function _pToken(bool wrapped, bool reg) internal returns (address t, string memory v) {
        v = wrapped ? (reg ? "wrapped_reg" : "wrapped") : (reg ? "normal_reg" : "normal");
        t = _sgCreate(wrapped, reg, wrapped ? address(usd) : address(0), keccak256(abi.encode("sgp", wrapped, reg)));
        _pKeys(t);
        _pPrep(t, wrapped);
    }

    function _pRows(bool reg) internal {
        if (reg) _pAttest();
        for (uint256 i; i < 2; ++i) {
            (address t, string memory v) = _pToken(i == 1, reg);
            bytes32 from = _sgFrom();
            _both("pqz", "mtxShield", v, t, from, _pShield);
            _both("pqz", "mtxPrepareAcc", v, t, from, _pPrepare0);
            _both("pqz", "mtxPrepareAcc", string.concat(v, "_half1"), t, from, _pPrepare1);
            if (i == 1) _both("pqz", "mtxWrapShield", v, t, from, _pWrapShield);
        }
    }

    /// `k` received payments waiting at `ua` and nothing else: each entry points into its own op blob, a cold account, every
    /// coefficient `q - 1` (as `PqzStateGas._seed`). A shield's entry adds one number and reads no blob: the cheaper state.
    function _pCredits(bytes32 ua, uint256 k) internal {
        bytes memory code = _qm1BlobCode();
        for (uint256 i; i < k; ++i) {
            address b = address(uint160(0x5EED0000 + i));
            vm.etch(b, code);
            uint256 e = uint256(uint160(b)) << 96 | uint256(16) << 80 | uint256(16 + PqzCt.PKP) << 64 | block.number;
            vm.store(address(tok), _pendingSlot(ua, i), bytes32(e));
        }
        vm.store(address(tok), bytes32(_acctSlot(ua)), bytes32(k));
    }

    /// `ua` has debited before and rolled nothing since: `acc` is in its last debit's blob, which the next call of the account loads.
    /// The dearest `acc` of a roll-over: nothing to load before a first debit, state words cheaper than the blob and written in place.
    function _pDebited(bytes32 ua) internal {
        address b = address(uint160(0x5EED0000));
        uint256 at = uint256(16) << 160 | uint256(16 + PqzCt.PKP) << 176 | uint256(1) << 192;
        vm.store(address(tok), bytes32(_acctSlot(ua) + 1), bytes32(at | uint160(b)));
    }

    /// I1 part 2: `mtxRollOver` of `more[3]` at each count, on the Normal (`wrapped` false) or the Wrapped token.
    function _pRollRows(bool reg, bool wrapped) internal {
        if (reg) _pAttest();
        (address t, string memory v) = _pToken(wrapped, reg);
        _pCredits(more[3], PqzSet.ROLL_MAX);
        _pDebited(more[3]);
        assertEq(tok.pqzAccount(more[3], 0).pendingCount, PqzSet.ROLL_MAX, "ROLL_MAX entries");
        tok.mtxPrepareAcc(more[3], 0, 0);
        tok.mtxPrepareAcc(more[3], 0, 1);
        vm.roll(block.number + 64);
        // 1, 2, 4, … below ROLL_MAX, then ROLL_MAX itself (a power of two at the table's set, 64; not at every set)
        uint256 k = 1;
        while (1 << k < PqzSet.ROLL_MAX) {
            ++k;
        }
        uint256[] memory counts = new uint256[](k + 1);
        for (uint256 i; i < k; ++i) {
            counts[i] = 1 << i;
        }
        counts[k] = PqzSet.ROLL_MAX;
        if (_sgPinned()) assertEq(PqzSet.ROLL_MAX, 64, "the table's set: its rows n1 .. n64");
        // P4 (owner 2026-11-19): the chord does not hold (the rise an entry is not the same between every two counts), so the worst
        // slope's line; its excess at the largest count is pinned and stated
        sgLineLoose = true;
        _bothN("pqz", "mtxRollOver", v, t, _sgFrom(), _pRoll, counts);
    }

    /// I2: the stand-ins in place of the fixture's mocks (`vm.clearMockedCalls`: every mock, the setup's PoPs done).
    function _pStandIns(string memory op) internal virtual {
        string memory f = vm.readFile("test/vectors/pqz-gas/n2304-kmax4096.json");
        uint256 g = _pRow(f, op);
        if (keccak256(bytes(op)) == keccak256("TRANSFER")) {
            uint256 g0 = _pRow(f, "TRANSFER0");
            if (g0 > g) g = g0;
        }
        vm.clearMockedCalls();
        vm.etch(PQZ, address(new GasBurner(g - 2_900)).code);
        vm.etch(ML65, address(new GasBurner(151_718 - 2_900)).code);
        pProof = new bytes(vm.parseJsonUint(f, string.concat(".pqzl['", op, "'].proof")));
    }

    /// A calibrated row's price: `row + 3 · ⌈input / 32⌉`.
    function _pRow(string memory f, string memory op) internal pure returns (uint256) {
        string memory k = string.concat(".pqzl['", op, "']");
        return vm.parseJsonUint(f, string.concat(k, ".row")) + 3
            * ((vm.parseJsonUint(f, string.concat(k, ".input")) + 31) / 32);
    }

    bytes internal pProof;

    function _pDebitRows(bool reg, bool wrapped) internal {
        if (reg) _pAttest();
        (address t, string memory v) = _pToken(wrapped, reg);
        address tl = wrapped ? _pLegToken(reg) : t;
        (tok, w) = (NormalPqzToken(t), WrappedPqzToken(payable(t)));
        bytes32 from = _sgFrom();
        _pStandIns("TRANSFER");
        _both("pqz", string.concat("mtxConfidentialTransferSingle", pTag), v, t, from, _pSingle);
        _both("pqz", string.concat("mtxConfidentialTransferSingleCompact", pTag), v, t, from, _pSingleCompact);
        _pStandIns("BURN");
        _both("pqz", string.concat("mtxUnshield", pTag), v, t, from, _pUnshield);
        if (!wrapped) return;
        (tok, w) = (NormalPqzToken(tl), WrappedPqzToken(payable(tl)));
        _both("pqz", string.concat("mtxUnshieldUnwrap", pTag), v, tl, from, _pUnwrap);
    }

    /// The multi transfers' receivers, each holding nothing (`more[3]` holds an entry, so it is none of them).
    bytes32[] internal pRec;

    /// P2: one multi transfer of `alice` at each count of legs, with the stand-ins of the count (one entry a test: the four
    /// counts of both do not fit the test's own gas limit).
    function _pMultiRows(bool compact, bool reg, bool wrapped) internal {
        pRec = [bob, carol, more[2], more[4], more[5], more[6], more[7], _pqzUA(_pk(90), 90)];
        if (reg) {
            _pAttest();
            for (uint256 i; i < pRec.length; ++i) {
                _sgAttest(pRec[i]);
            }
        }
        (address t, string memory v) = _pToken(wrapped, reg);
        string memory entry =
            string.concat(compact ? "mtxConfidentialTransferCompact" : "mtxConfidentialTransfer", pTag, "_le");
        _pMultiBand(compact, string.concat(entry, "2"), v, t, 1);
        _pMultiBand(compact, string.concat(entry, "8"), v, t, 4);
    }

    /// The counts `lo` and `2 lo`, and the line through them.
    function _pMultiBand(bool compact, string memory entry, string memory v, address t, uint256 lo) internal {
        bytes32 from = _sgFrom();
        uint256[] memory counts = new uint256[](2);
        string[] memory tags = new string[](2);
        for (uint256 i; i < 2; ++i) {
            counts[i] = lo << i;
            tags[i] = string.concat("n", vm.toString(counts[i]), "_");
        }
        for (uint256 i; i < 2; ++i) {
            _pStandIns(string.concat("M", vm.toString(counts[i]), "-on"));
            (sgCount, sgPoint, sgCountTag) = (counts[i], i, tags[i]);
            _both("pqz", entry, v, t, from, compact ? _pMultiCompact : _pMultiFull);
        }
        (sgCount, sgPoint, sgCountTag) = (0, 0, "");
        if (_sgPinned()) _sgLine("pqz", entry, v, counts, tags); // no line at another build than the table's
    }

    // ------------------------------------------------------------------ a debit in each state of its account

    /// The entries a debit folds; the fixture's own is the one shield that funds `alice`.
    uint256 internal pWin = 1;
    /// The key version `alice` debits at.
    uint64 internal pKv;
    /// A listed auditor named under the check `pCheck` in place of the shared one (0).
    bytes32 internal pListed;
    uint8 internal pCheck;
    /// `_sgCreate` makes a token with an auditor list.
    bool internal pList;

    function _pEnd() internal view returns (uint64) {
        return uint64(tok.pqzAccount(alice, pKv).rolled + pWin);
    }

    function _pNamed(bytes32 shared) internal view returns (bytes32) {
        return pListed == 0 ? shared : pListed;
    }

    function _pNamedJson(bytes32 who) internal view returns (string memory) {
        return string.concat('"auditorUA":', h(who), ',"auditorKeyVersion":0,"auditorCheck":', n(pCheck), ",");
    }

    function _sgCfg(bool reg_) internal view override returns (IFactoryToken.TokenConfig memory c) {
        c = super._sgCfg(reg_);
        if (!pList) return c;
        c.features |= uint256(1) << GovernanceBits.AUDITOR;
        (c.admin, c.lockedFeatures, c.grantDelay) = (nid(address(this)), 0, 0);
    }

    /// What the SDK adds to a debit's own row (`op::gas::debit_sum`), each state measured whole, `pqz_<entry>_state_<state>`: `n0`,
    /// `n1`, `n16` a first debit over so many received payments; `blob` a later one, `acc` in the blob of the last; `words` one
    /// with `acc` in state words, no hint. The SDK's test holds its quote of each at or above these.
    function _pStates(
        string memory entry,
        string memory op,
        function(address, uint256) internal view returns (bytes memory) build
    ) internal {
        string[5] memory names = ["n0", "n1", "n16", "blob", "words"];
        for (uint256 i; i < names.length; ++i) {
            uint256 s = vm.snapshotState();
            _pCredits(alice, 17);
            pWin = i == 1 ? 1 : i == 2 ? 16 : 0;
            if (i == 3) {
                _pDebited(alice);
            } else if (i == 4) {
                tok.mtxPrepareAcc(alice, 0, 0);
                tok.mtxPrepareAcc(alice, 0, 1);
                vm.roll(block.number + 64);
                tok.mtxRollOver(alice, 0, 1);
            }
            _pState(entry, names[i], op, build);
            vm.revertToState(s);
        }
    }

    function _pState(
        string memory entry,
        string memory state,
        string memory op,
        function(address, uint256) internal view returns (bytes memory) build
    ) internal {
        _pStandIns(op);
        _measure(string.concat("pqz_", entry, pTag, "_state_", state), address(tok), build(address(tok), 0));
    }

    /// The largest count of legs of the table, 8.
    function _pEight() internal {
        pRec = [bob, carol, more[2], more[4], more[5], more[6], more[7], _pqzUA(_pk(90), 90)];
        (sgCount, sgCountTag) = (8, "n8_");
    }

    /// Each debit on a token of another setting, the state its rows never had: `log` a token that logs each proof (`proofStore` 1),
    /// `hash` the inline entries on a token whose every transfer is compact (`disclosureMode` 1), `version` a first debit at key version 1
    /// (the second word of its record).
    function _pSettings(string memory state) internal {
        _pEight();
        _pToken(false, false);
        if (pKv != 0) {
            _proofs(1);
            bytes memory pop = hex"aa";
            reg.setPqzKey(alice, pKv, _pk(91), keccak256(pop), _pqAuth());
            reg.storePqzPop(alice, pKv, pop);
            _pPub(address(tok), false, address(this), SCALE);
            tok.mtxShield(alice, 1);
            vm.roll(block.number + 1);
            assertEq(tok.pqzAccount(alice, pKv).pendingCount, 1, "the entry is of the new version");
        }
        uint256 s = vm.snapshotState();
        _pState("mtxConfidentialTransferSingle", state, "TRANSFER", _pSingle);
        vm.revertToState(s);
        _pState("mtxConfidentialTransfer", state, "M8-on", _pMultiFull);
        vm.revertToState(s);
        if (dMode == 1) return;
        _pState("mtxConfidentialTransferSingleCompact", state, "TRANSFER", _pSingleCompact);
        vm.revertToState(s);
        _pState("mtxConfidentialTransferCompact", state, "M8-on", _pMultiCompact);
        vm.revertToState(s);
        _pState("mtxUnshield", state, "BURN", _pUnshield);
    }

    /// `_sgPaidLegs`: the count's own price of the precompile, and the fee.
    function _sgPaidPrep(uint256 legs, uint256 fee) internal virtual override {
        _pStandIns(string.concat("M", vm.toString(legs), "-on"));
        decoy = fee;
    }

    function _pPaidLegs(bool compact, bool wrapped) internal {
        pRec = [bob, carol, more[2], more[4], more[5], more[6], more[7], _pqzUA(_pk(90), 90)];
        (address t, string memory v) = _pToken(wrapped, false);
        string memory entry =
            string.concat(compact ? "mtxConfidentialTransferCompact" : "mtxConfidentialTransfer", pTag, "_le");
        for (uint256 i; i < 2; ++i) {
            PaidRow memory r = PaidRow({
                kind: "pqz",
                entry: string.concat(entry, i == 0 ? "2" : "8"),
                variant: v,
                c: t,
                from: _sgFrom(),
                top: i == 0 ? 2 : 8,
                low: i == 0 ? 1 : 4
            });
            _sgPaidLegs(r, compact ? _pMultiCompact : _pMultiFull);
        }
    }

    // ------------------------------------------------------------------ the entries' calldata

    function _pShield(address c, uint256 nonce) internal view returns (bytes memory) {
        uint256 amt = _amt(10);
        bytes32 d = _sgNamed(c, "UAShield(bytes32 from,bytes32 toUA,uint256 amount,", abi.encode(bob, amt), nonce);
        return abi.encodeCall(ISdkGasPqz.mtxShield, (_sgE(nonce), bob, amt, _sgUaSig(d)));
    }

    function _pWrapShield(address c, uint256 nonce) internal view returns (bytes memory) {
        uint256 amt = 10 * SCALE;
        bytes32 d = _sgNamed(
            c,
            "WrapShield(address from,address underlying,uint256 amountIn,bytes32 toUA,",
            abi.encode(address(usd), amt, bob),
            nonce
        );
        return abi.encodeCall(ISdkGasPqz.mtxWrapShield, (_sgAddrE(nonce), address(usd), amt, bob, _sgSign(sgPk, d)));
    }

    function _pRoll(address c, uint256 nonce) internal view returns (bytes memory) {
        uint256 n = _sgN(1);
        bytes32 d = _sgNamed(
            c, "UARollOver(bytes32 from,bytes32 ua,uint64 keyVersion,uint256 n,", abi.encode(more[3], 0, n), nonce
        );
        return abi.encodeCall(ISdkGasPqz.mtxRollOver, (_sgE(nonce), more[3], 0, n, _sgUaSig(d)));
    }

    function _pOpening(uint256 seed) internal pure returns (IPqzToken.PqzOpening memory o) {
        (o.mlkemCt, o.x25519Eph, o.sealedSeed) =
        (_blob(seed, PqzCore.MLKEM_CT), keccak256(abi.encode("eph", seed)), _blob(seed + 1, PqzCore.SEALED_SEED));
    }

    /// The verdict a debit of statement `st` carries on an `OFFCHAIN` token: its verifier's, one native signature, over the proof sent
    /// or, where none is, over another's hash.
    function _pV(bytes memory st) internal view returns (IPqzToken.PqzSignedVerdict memory) {
        return _sign(tok, VKEY, _verdict(tok, st, pProof.length == 0 ? bytes("the proof the verifier had") : pProof));
    }

    function _pSingleV(MetaTxLib.UAEnvelope memory u, IPqzToken.PqzTransferArgs memory x, bytes32 named)
        internal
        view
        returns (IPqzToken.PqzSignedVerdict memory)
    {
        if (vMode == 0) return noVerdict();
        return _pV(tok.transferSingleStatement(x, named, 0, pCheck, _uaBindingOf(tok, u)));
    }

    function _pMultiV(MetaTxLib.UAEnvelope memory u, IPqzToken.PqzMultiArgs memory x, bytes32 named)
        internal
        view
        returns (IPqzToken.PqzSignedVerdict memory)
    {
        if (vMode == 0) return noVerdict();
        return _pV(tok.transferStatement(x, named, 0, pCheck, _uaBindingOf(tok, u)));
    }

    function _pBurnV(MetaTxLib.UAEnvelope memory u, IPqzToken.PqzBurnArgs memory b, IPqzToken.Payout memory p)
        internal
        view
        returns (IPqzToken.PqzSignedVerdict memory)
    {
        if (vMode == 0) return noVerdict();
        return _pV(tok.burnStatement(b, p.amount, p.recipient, _uaBindingOf(tok, u)));
    }

    function _pUnwrapV(
        MetaTxLib.UAEnvelope memory u,
        IPqzToken.PqzBurnArgs memory b,
        IConfidentialWrappedToken.Unwrap memory x
    ) internal view returns (IPqzToken.PqzSignedVerdict memory) {
        if (vMode == 0) return noVerdict();
        return _pV(w.unshieldUnwrapStatement(b, x, _uaBindingOf(tok, u)));
    }

    /// `alice`'s single transfer of the fixture to `bob`, bound to the envelope, signed by the reference signer.
    function _pSingleOf(bool compact, uint256 nonce) internal view returns (bytes memory) {
        MetaTxLib.UAEnvelope memory u = _sgE(nonce);
        IPqzToken.PqzTransferArgs memory x = _single(compact || dMode == 1, bob, 0, 0, compact ? 83 : 82);
        if (vOpening) {
            (x.uFrom, x.openingTo, x.openingAuditor) = (_blob(68, PqzCt.PK), _pOpening(61), _pOpening(64));
        }
        (x.p, x.keyVersion) = (_pEnd(), pKv);
        bytes32 named = _pNamed(PqzNamed.aud(address(tok), x));
        IUARegistry.UASig memory s = _sgUaSig(
            typedDigest(
                address(tok),
                compact ? "UAPqzTransferSingleCompact" : "UAPqzTransferSingle",
                _argFields(true, "PqzTransferArgs", T_NAMED),
                string.concat(",", T_TRANSFER),
                _msgOf(u, _argMsg(transferJson(x), _pNamedJson(named), pProof, ""))
            )
        );
        return compact
            ? abi.encodeCall(
                IPqzSigned.mtxConfidentialTransferSingleCompact,
                (u, x, named, 0, pCheck, pProof, _pqAuth(), "", s, _pSingleV(u, x, named))
            )
            : abi.encodeCall(
                IPqzSigned.mtxConfidentialTransferSingle,
                (u, x, named, 0, pCheck, pProof, _pqAuth(), "", s, _pSingleV(u, x, named))
            );
    }

    function _pSingle(address, uint256 nonce) internal view returns (bytes memory) {
        return _pSingleOf(false, nonce);
    }

    function _pSingleCompact(address, uint256 nonce) internal view returns (bytes memory) {
        return _pSingleOf(true, nonce);
    }

    /// `alice`'s transfer to `_sgN(1)` receivers, each holding nothing.
    function _pMultiOf(bool compact, uint256 nonce) internal view returns (bytes memory) {
        MetaTxLib.UAEnvelope memory u = _sgE(nonce);
        bytes32[] memory rec = new bytes32[](_sgN(1));
        for (uint256 i; i < rec.length; ++i) {
            rec[i] = pRec[i];
        }
        IPqzToken.PqzMultiArgs memory x = _multi(compact || dMode == 1, rec, 0, 0, compact ? 87 : 86);
        (x.p, x.keyVersion) = (_pEnd(), pKv);
        bytes32 named = _pNamed(PqzNamed.aud(address(tok), x));
        IUARegistry.UASig memory s = _sgUaSig(
            typedDigest(
                address(tok),
                compact ? "UAPqzTransferCompact" : "UAPqzTransfer",
                _argFields(true, "PqzMultiArgs", T_NAMED),
                string.concat(",", T_LEG, ",", T_MULTI),
                _msgOf(u, _argMsg(multiJson(x), _pNamedJson(named), pProof, ""))
            )
        );
        return compact
            ? abi.encodeCall(
                IPqzSigned.mtxConfidentialTransferCompact,
                (u, x, named, 0, pCheck, pProof, _pqAuth(), "", s, _pMultiV(u, x, named))
            )
            : abi.encodeCall(
                IPqzSigned.mtxConfidentialTransfer,
                (u, x, named, 0, pCheck, pProof, _pqAuth(), "", s, _pMultiV(u, x, named))
            );
    }

    function _pMultiFull(address, uint256 nonce) internal view returns (bytes memory) {
        return _pMultiOf(false, nonce);
    }

    function _pMultiCompact(address, uint256 nonce) internal view returns (bytes memory) {
        return _pMultiOf(true, nonce);
    }

    /// `alice`'s unshield of 5 to a derived UA, the dearer payee: its ledger entry and the ledger's pool, two first credits where a
    /// native address is one.
    function _pUnshield(address, uint256 nonce) internal view returns (bytes memory) {
        MetaTxLib.UAEnvelope memory u = _sgE(nonce);
        IPqzToken.PqzBurnArgs memory b = _burnArgs(0, 0, 84);
        (b.p, b.keyVersion) = (_pEnd(), pKv);
        IPqzToken.Payout memory p = IPqzToken.Payout(_amt(5), _sgPayeeUa());
        string memory pj = string.concat('"amount":', n(p.amount), ',"recipient":', h(p.recipient), ",");
        IUARegistry.UASig memory s = _sgUaSig(
            typedDigest(
                address(tok),
                "UAPqzUnshield",
                _argFields(
                    true, "PqzBurnArgs", '{"name":"amount","type":"uint256"},{"name":"recipient","type":"bytes32"},'
                ),
                string.concat(",", T_BURN),
                _msgOf(u, _argMsg(burnJson(b), pj, pProof, ""))
            )
        );
        return abi.encodeCall(IPqzSigned.mtxUnshield, (u, b, p, pProof, _pqAuth(), "", s, _pBurnV(u, b, p)));
    }

    /// `alice`'s unshield-unwrap of 5 to a derived UA through the ledger leg `pLeg` (`minOut` 0: a regulated variant's tax lowers the payout).
    function _pUnwrap(address, uint256 nonce) internal view returns (bytes memory) {
        MetaTxLib.UAEnvelope memory u = _sgE(nonce);
        IPqzToken.PqzBurnArgs memory b = _burnArgs(0, 0, 85);
        (b.p, b.keyVersion) = (_pEnd(), pKv);
        IConfidentialWrappedToken.Unwrap memory x = IConfidentialWrappedToken.Unwrap(pLeg, _sgPayeeUa(), _amt(5), 0);
        string memory xj = string.concat(
            '"unwrap":{"underlying":',
            a(x.underlying),
            ',"recipient":',
            h(x.recipient),
            ',"amount":',
            n(x.amount),
            ',"minOut":',
            n(x.minOut),
            "},"
        );
        IUARegistry.UASig memory s = _sgUaSig(
            typedDigest(
                address(tok),
                "UAPqzUnshieldUnwrap",
                _argFields(true, "PqzBurnArgs", '{"name":"unwrap","type":"Unwrap"},'),
                string.concat(",", T_BURN, ",", T_UNWRAP),
                _msgOf(u, _argMsg(burnJson(b), xj, pProof, ""))
            )
        );
        return abi.encodeCall(IPqzSigned.mtxUnshieldUnwrap, (u, b, x, pProof, _pqAuth(), "", s, _pUnwrapV(u, b, x)));
    }

    function _pPrepare(address c, uint256 nonce, uint256 half) internal view returns (bytes memory) {
        bytes32 d = _sgNamed(
            c,
            "UAPrepareAcc(bytes32 from,bytes32 ua,uint64 keyVersion,uint256 half,",
            abi.encode(more[4], 0, half),
            nonce
        );
        return abi.encodeCall(ISdkGasPqz.mtxPrepareAcc, (_sgE(nonce), more[4], 0, half, _sgUaSig(d)));
    }

    function _pPrepare0(address c, uint256 nonce) internal view returns (bytes memory) {
        return _pPrepare(c, nonce, 0);
    }

    function _pPrepare1(address c, uint256 nonce) internal view returns (bytes memory) {
        return _pPrepare(c, nonce, 1);
    }
}

/// The runs of `SdkGasConfPqzBase` (`inputs.json` `runs`).
contract SdkGasConfPqzTest is SdkGasConfPqzBase {
    /// The pins hold at the committed set and only there.
    function test_sdkGas_pqzPinnedAtTheCommittedSet() public view {
        bool committed = keccak256(bytes(PqzSet.NAME)) == keccak256("n2304-kmax4096");
        assertEq(keccak256(bytes(_sgCommittedSet())), keccak256("n2304-kmax4096"), "gen_set.py's committed set");
        assertEq(_sgPinned(), committed, "pinned at the committed set only");
    }

    function test_sdkGas_pqzConfRoll() public {
        _pRollRows(false, false);
    }

    function test_sdkGas_pqzConfRollWrapped() public {
        _pRollRows(false, true);
    }

    function test_sdkGas_pqzConfRollRegulated() public {
        _pRollRows(true, false);
    }

    function test_sdkGas_pqzConfRollRegulatedWrapped() public {
        _pRollRows(true, true);
    }

    function test_sdkGas_pqzConfDebit() public {
        _pDebitRows(false, false);
    }

    function test_sdkGas_pqzConfDebitWrapped() public {
        _pDebitRows(false, true);
    }

    function test_sdkGas_pqzConfDebitRegulated() public {
        _pDebitRows(true, false);
    }

    function test_sdkGas_pqzConfDebitRegulatedWrapped() public {
        _pDebitRows(true, true);
    }

    function test_sdkGas_pqzConfMulti() public {
        _pMultiRows(false, false, false);
    }

    function test_sdkGas_pqzConfMultiWrapped() public {
        _pMultiRows(false, false, true);
    }

    function test_sdkGas_pqzConfMultiRegulated() public {
        _pMultiRows(false, true, false);
    }

    function test_sdkGas_pqzConfMultiRegulatedWrapped() public {
        _pMultiRows(false, true, true);
    }

    function test_sdkGas_pqzConfMultiCompact() public {
        _pMultiRows(true, false, false);
    }

    function test_sdkGas_pqzConfMultiCompactWrapped() public {
        _pMultiRows(true, false, true);
    }

    function test_sdkGas_pqzConfMultiCompactRegulated() public {
        _pMultiRows(true, true, false);
    }

    function test_sdkGas_pqzConfMultiCompactRegulatedWrapped() public {
        _pMultiRows(true, true, true);
    }

    function test_sdkGas_pqzDebitStates() public {
        _pToken(false, false);
        _pStates("mtxConfidentialTransferSingle", "TRANSFER", _pSingle);
        _pStates("mtxConfidentialTransferSingleCompact", "TRANSFER", _pSingleCompact);
        _pStates("mtxUnshield", "BURN", _pUnshield);
    }

    function test_sdkGas_pqzDebitStatesUnwrap() public {
        _pLegToken(false);
        _pStates("mtxUnshieldUnwrap", "BURN", _pUnwrap);
    }

    function test_sdkGas_pqzDebitStatesMulti() public {
        _pEight();
        _pToken(false, false);
        _pStates("mtxConfidentialTransfer", "M8-on", _pMultiFull);
    }

    function test_sdkGas_pqzDebitStatesMultiCompact() public {
        _pEight();
        _pToken(false, false);
        _pStates("mtxConfidentialTransferCompact", "M8-on", _pMultiCompact);
    }

    /// The four transfers on a token with an auditor list, naming a listed auditor under the recipients' check (ABS-0008's two words),
    /// over one shield, the state of their rows.
    function test_sdkGas_pqzDebitStatesListed() public {
        _pEight();
        pList = true;
        _pToken(false, false);
        bytes32 u = EnvKit.codeUidOf(address(tok));
        IGovernance(address(tok)).grantRole(GovernanceBits.AUDITOR, nid(address(this)), u);
        pListed = _pqzUA(_pk(91), 91);
        tok.enrolAuditorUA(pListed, _pqAuth(), u);
        tok.setGroupAuditor(7, pListed, u);
        for (uint256 i; i < pRec.length; ++i) {
            tok.setUaAuditorGroup(pRec[i], 7, u);
        }
        pCheck = 2;
        uint256 s = vm.snapshotState();
        _pState("mtxConfidentialTransferSingle", "listed", "TRANSFER", _pSingle);
        vm.revertToState(s);
        _pState("mtxConfidentialTransferSingleCompact", "listed", "TRANSFER", _pSingleCompact);
        vm.revertToState(s);
        _pState("mtxConfidentialTransfer", "listed", "M8-on", _pMultiFull);
        vm.revertToState(s);
        _pState("mtxConfidentialTransferCompact", "listed", "M8-on", _pMultiCompact);
    }

    function test_sdkGas_pqzDebitStatesLog() public {
        pStore = 1;
        _pSettings("log");
    }

    function test_sdkGas_pqzDebitStatesHash() public {
        dMode = 1;
        _pSettings("hash");
    }

    function test_sdkGas_pqzDebitStatesVersion() public {
        pKv = 1;
        _pSettings("version");
    }

    function test_sdkGas_pqzPaidLegs() public {
        _pPaidLegs(false, false);
    }

    function test_sdkGas_pqzPaidLegsWrapped() public {
        _pPaidLegs(false, true);
    }

    function test_sdkGas_pqzPaidLegsCompact() public {
        _pPaidLegs(true, false);
    }

    function test_sdkGas_pqzPaidLegsCompactWrapped() public {
        _pPaidLegs(true, true);
    }

    function test_sdkGas_pqzConf() public {
        _pRows(false);
    }

    function test_sdkGas_pqzConfRegulated() public {
        _pRows(true);
    }
}

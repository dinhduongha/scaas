// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Test.sol";
import {PqzTaxFixture} from "../as/confidential/PqzTaxFixture.sol";
import {PqzRegFixture} from "../as/confidential/PqzRegFixture.sol";
import {PqzFixture} from "../pqz/helpers/PqzFixture.sol";
import {noVerdict} from "../pqz/helpers/PqzVerdicts.sol";
import {GasBurner, RowBurner} from "../pqz/PqzStateGas.t.sol";
import {PqzPoolTaxFixture} from "../pqz/pool/PqzPoolTaxFixture.sol";
import {SdkGasPqzTaxRows} from "./SdkGasConfPqzTax.t.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {IPqzToken} from "../../src/pqz/IPqzToken.sol";
import {PqzCore} from "../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../src/pqz/PqzSet.sol";
import {IPqzPoolTax} from "../../src/pqz/pool/IPqzPoolTax.sol";
import {PqzPoolStore} from "../../src/pqz/pool/PqzPoolStore.sol";
import {PqzPoolDigest, PqzPoolLink, PqzPoolLinkOpen, PqzPoolWithdrawStepA} from "../../src/pqz/pool/PqzPoolTypes.sol";

/// The taxed step B from a PQZ pool (`mtxPoolPayWithTax`, PQP-0118's figures by PPX-0040's forms): the rows the SDK sums, one a form
/// `S<opening>F<hidden fee>A<auditor's copy>` and one a part, at the committed set, on `PqzPoolTaxFixture`'s token of kind 12 or 13
/// with a pool. The entry is permissionless: nobody signs it, so no holder's check is in a row or beside one.
///
/// Stand-ins as `PqzPoolTaxGasTest`'s: the `PQZ` precompile a `RowBurner` at op 17's row of the tree's own schedule and the input
/// charge, the proof a filler of op 17's greatest length for the form there. Every form stands on its calldata floor (EIP-7976), so
/// the rows are measured by the meter, held to the transaction's own figure once with a dearer precompile (`_meterControl`).
///
/// A form's row is the larger of the pool's two hash matrices and, audited, of a token with the auditor link and one without; the
/// step A's `feeB`, where no fee is hidden, is paid out in it. An opening token (`OFFCHAIN`) makes no precompile call and checks its
/// verifier's verdict instead: its rows hold the check of one native signature, the reference; what a verifier of another kind adds is
/// that kind's own verify row, added by the reader. An `OFFCHAIN` token without openings has rows of its own, as has one whose record
/// keeps the proof's hash alone and the call no proof; none costs more than the form's row (held here).
/// Every slot the landing can create is created in the row: each party's first credit (the token is new), the spend log's next word
/// (32 events to a word, so a landing in 32 opens one) and, where the obligation left it 0, the word that marks it consumed (held by
/// `test_sdkGas_pqzPoolTaxLandsOnNewSlots`). The auditor's word of an entry is the part `epoch`: an epoch moves by bit 32 alone.
/// A part's row is what the part adds, the largest over the forms: `envelope`, `reference`, `epoch` the auditor's record of a token
/// with an auditor list. A `proofStore` of 1 adds nothing here (held): the token logs the proof of a debit alone. UNAUDITED.
abstract contract SdkGasPoolPqzTaxBase is PqzPoolTaxFixture, SdkGasPqzTaxRows {
    uint256 internal constant PROBE = 6_000_000;
    uint256 internal constant S_SPEND_KEY = 132; // `PqzPoolStore.Layout.spendKey`, then `spendEvent`

    bytes32[] internal seen; // `_used`'s

    /// A token and what a measured call has besides its form.
    struct Case {
        bool off; // an `OFFCHAIN` token
        uint8 carry; // its `pqzProofCarry`
        uint8 matrix;
        bool link;
        bool list;
        uint8 store;
        uint8 envelopes;
        bool withRef;
    }

    function setUp() public virtual override(PqzPoolTaxFixture, SdkGasPqzTaxRows) {
        super.setUp();
    }

    function _stack() internal virtual override(PqzFixture, PqzPoolTaxFixture) {
        super._stack();
    }

    function _fixtureSka() internal view virtual override(PqzFixture, SdkGasPqzTaxRows) returns (address) {
        return super._fixtureSka();
    }

    function _denylist() internal pure virtual override(PqzRegFixture, SdkGasPqzTaxRows) returns (bool) {
        return super._denylist();
    }

    function _taxCfg()
        internal
        view
        virtual
        override(PqzTaxFixture, PqzPoolTaxFixture)
        returns (IFactoryToken.TokenConfig memory)
    {
        return super._taxCfg();
    }

    function _entry() internal pure virtual override returns (string memory) {
        return "pqz_mtxPoolPayWithTax_";
    }

    function _mocks() internal virtual override {
        super._mocks();
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
        _mockOp(9, 1);
        _mockOp(14, 1);
        _mockOp(17, 1);
        PqzPoolDigest memory d = _c(0xD);
        vm.mockCall(PQZ, abi.encodePacked(uint8(13)), abi.encode(d, d));
    }

    function _proofLen(Form memory x) internal pure virtual returns (uint256) {
        return x.f ? (x.s ? 249_448 : 208_408) : 207_688;
    }

    /// The case's token and its obligation `2`, the link landed where the token has one; the call's bytes, and the stand-ins in
    /// place of the mocks. `extra`: added to the proof's price.
    function _ready(Form memory x, Case memory k, uint256 extra) internal returns (bytes memory cd) {
        _mocks();
        (pMatrix, pLink, audBit, pStore, pCarry) = (k.matrix, k.link, k.list, k.store, k.carry);
        if (!x.a) aMode = 0;
        if (k.off) _useOffchain(x.s, "gas-pool");
        else _fresh("gas-pool");
        _obligation(x.f);
        if (k.link) _links(k.off);
        _fullLog();
        bytes memory proof = k.carry == PqzCore.CARRY_HASH ? bytes("") : new bytes(_proofLen(x));
        uint256 price;
        (cd, price) = _call(x, k, proof);
        vm.clearMockedCalls();
        if (k.envelopes != 0) _kem(bob, 3, keccak256("kem0")); // the registry's records only
        if (k.envelopes == 2) _kem(carol, 4, keccak256("kem1"));
        // an `OFFCHAIN` token never calls it
        vm.etch(PQZ, k.off ? bytes(hex"fe") : address(new RowBurner(price + extra)).code);
        vm.etch(ML65, address(new GasBurner(151_718 - 2_900)).code);
    }

    /// The case's call and, where the token asks the precompile, the price of its proof's check.
    function _call(Form memory x, Case memory k, bytes memory proof)
        internal
        virtual
        returns (bytes memory cd, uint256 price)
    {
        Pay memory p = _pp(x.s, x.f, x.a, 2);
        if (k.withRef) p.o.sealedRef = _blob(77, 80);
        if (k.envelopes != 0) _envs(p, true, k.envelopes == 2);
        bytes memory st = _ptax().poolPayWithTaxStatement(p.b, p.o);
        bytes32 psid = _ptax().poolTaxPsid();
        cd = abi.encodeCall(IPqzPoolTax.mtxPoolPayWithTax, (p.b, p.o, proof, _verdictP(k, st, proof, psid)));
        price = k.off ? 0 : _schedulePrice(17, psid, st.length);
    }

    function _verdictP(Case memory k, bytes memory st, bytes memory proof, bytes32 psid)
        internal
        view
        returns (IPqzToken.PqzSignedVerdict memory)
    {
        if (!k.off) return noVerdict();
        IPqzToken.PqzVerdict memory y =
            _verdict(tok, st, proof.length == 0 ? bytes("the proof the verifier had") : proof);
        y.proofSystemId = psid;
        return _sign(tok, VKEY, y);
    }

    /// Obligation 2. A hidden fee leg and `feeB` exclude each other; without `feeB` its memo is 0 too, so the word they share with the
    /// mark `consumed` is still 0.
    function _obligation(bool hiddenFee) internal virtual {
        PqzPoolWithdrawStepA memory a = _sa(2, hiddenFee ? 0 : FEEB);
        if (hiddenFee) a.wMemo = 0;
        _pool().mtxPoolWithdrawStepA(a, PROOF, _verdictAt(_pool().poolStepAStatement(a), _pool().poolPsid()));
    }

    /// The spend log at 32 entries: the next event opens a word.
    function _fullLog() internal {
        vm.store(address(tok), bytes32(uint256(PqzPoolStore.SLOT) + S_SPEND_KEY), bytes32(uint256(32)));
        vm.store(address(tok), bytes32(uint256(PqzPoolStore.SLOT) + S_SPEND_KEY + 1), bytes32(uint256(32)));
        (, uint64 n) = _pool().poolSpends(0, 0);
        assertEq(n, 32, "the log's length");
    }

    /// `_landLink` of obligation 2, with its verdict on an `OFFCHAIN` token.
    function _links(bool off) internal {
        if (!off) return _landLink(2);
        PqzPoolLink memory l = PqzPoolLink(_packed(_blob(1, PqzCt.PK)), _packed(_blob(2, PqzCt.V)));
        PqzPoolLinkOpen memory o;
        (o.chainUid, o.token, o.nullifier) = (_uid(), address(tok), _nf(2));
        (o.linkHash, o.validUntilBlock) = (keccak256(abi.encode(l)), uint64(block.number + 1));
        _pool().mtxPoolLink(o, l, PROOF, _verdictAt(_pool().poolLinkStatement(o, l), _pool().poolPsid()));
    }

    /// The execution gas of the case's call by the meter; everything else as before it, this contract's memory too.
    function _exec(Form memory x, Case memory k) internal returns (Gas memory g) {
        uint256 free;
        assembly ("memory-safe") { free := mload(0x40) }
        uint256 s = vm.snapshotState();
        (uint256 regular, uint256 state) = _metered(_ready(x, k, 0));
        vm.revertToState(s);
        // nothing above `free` is referenced again: every figure is on the stack
        assembly ("memory-safe") { mstore(0x40, free) }
        (g.regular, g.state) = (regular, state);
    }

    /// The case with each link state and, where the precompile is called, each matrix its token may have: the largest.
    function _worst(Form memory x, Case memory k) internal returns (Gas memory g) {
        for (uint8 i; i < 4; ++i) {
            (k.matrix, k.link) = (i & 1, i & 2 != 0);
            if ((k.link && !x.a) || (k.off && k.matrix != 0)) continue;
            Gas memory one = _exec(x, k);
            _raise(g, one.regular, one.state);
        }
        (k.matrix, k.link) = (0, false);
    }

    function _forms(bool s) internal {
        Case memory k;
        k.off = s;
        for (uint256 i; i < 4; ++i) {
            Form memory x = Form(s, i & 2 != 0, i & 1 != 0);
            Gas memory g = _worst(x, k);
            _pinGas(string.concat(_entry(), "fresh_", _name(x), _variant()), g.regular, g.state);
            // the same form of a token whose verifier is off the chain, its record with the proof in the call and with its hash alone
            Case memory o;
            o.off = true;
            for (uint8 c = s ? 1 : 0; c < 2; ++c) {
                o.carry = c;
                Gas memory off = _worst(x, o);
                assertLe(off.regular, g.regular, "a verdict costs no more than the proof's check");
                assertLe(off.state, g.state, "a verdict writes nothing more");
                string memory tag = c == 0 ? "offchain" : "offchainhash";
                _pinGas(string.concat(_entry(), "fresh_", _name(x), tag, _variant()), off.regular, off.state);
            }
        }
    }

    function test_sdkGas_pqzPoolTaxForms() public {
        uint256 s = vm.snapshotState();
        Case memory k;
        bytes memory cd = _ready(Form(false, true, true), k, PROBE);
        _meterControl(address(tok), cd);
        vm.revertToState(s);
        _forms(false);
    }

    function test_sdkGas_pqzPoolTaxFormsOpening() public {
        _forms(true);
    }

    function test_sdkGas_pqzPoolTaxParts() public {
        Gas memory env;
        Gas memory ref_;
        for (uint256 i; i < 8; ++i) {
            Form memory x = Form(i & 4 != 0, i & 2 != 0, i & 1 != 0);
            Case memory k;
            k.off = x.s;
            Gas memory none = _exec(x, k);
            if (x.s) {
                k.withRef = true;
                _adds(ref_, _exec(x, k), none);
                k.withRef = false;
            } else {
                Gas memory before = none;
                for (uint8 e = 1; e < 3; ++e) {
                    k.envelopes = e;
                    Gas memory now_ = _exec(x, k);
                    _adds(env, now_, before);
                    before = now_;
                }
                k.envelopes = 0;
            }
            k.store = 1;
            Gas memory logs = _exec(x, k);
            assertEq(logs.regular + logs.state, none.regular + none.state, "no log of a pool's proof");
        }
        _part("envelope", env);
        _part("reference", ref_);
    }

    /// No slot the landing writes in the token was in use but those that always are: the two lengths of the spend log,
    /// `totalShielded` (written with a `feeB` of 0 too) and, where step A kept a `feeB`, the obligation's word and the pool's balance.
    function test_sdkGas_pqzPoolTaxLandsOnNewSlots() public {
        for (uint256 i; i < 8; ++i) {
            Form memory x = Form(i & 4 != 0, i & 2 != 0, i & 1 != 0);
            Case memory k;
            (k.off, k.list) = (x.s, x.a);
            uint256 s = vm.snapshotState();
            bytes memory cd = _ready(x, k, 0);
            vm.startStateDiffRecording();
            (bool ok,) = address(tok).call(cd);
            Vm.AccountAccess[] memory r = vm.stopAndReturnStateDiff();
            assertTrue(ok, "the landing");
            assertEq(_used(r), x.f ? 3 : 5, string.concat(_name(x), ": slots in use before it"));
            vm.revertToState(s);
        }
    }

    /// The token's slots `r` writes that held a value before the call, each once.
    function _used(Vm.AccountAccess[] memory r) internal returns (uint256 n) {
        delete seen;
        for (uint256 i; i < r.length; ++i) {
            for (uint256 j; j < r[i].storageAccesses.length; ++j) {
                Vm.StorageAccess memory a = r[i].storageAccesses[j];
                if (!a.isWrite || a.account != address(tok) || a.reverted || _known(a.slot)) continue;
                seen.push(a.slot);
                if (a.previousValue != 0) {
                    ++n;
                    emit log_named_bytes32("in use", a.slot);
                }
            }
        }
    }

    function _known(bytes32 slot) internal view returns (bool) {
        for (uint256 i; i < seen.length; ++i) {
            if (seen[i] == slot) return true;
        }
        return false;
    }

    /// The audited forms on a token with an auditor list against one without.
    function test_sdkGas_pqzPoolTaxPartAuditorList() public {
        Gas memory top;
        for (uint256 i; i < 4; ++i) {
            Form memory x = Form(i & 2 != 0, i & 1 != 0, true);
            Case memory k;
            k.off = x.s;
            Gas memory off = _exec(x, k);
            k.list = true;
            _adds(top, _exec(x, k), off);
        }
        _part("epoch", top);
    }

    function _adds(Gas memory top, Gas memory with_, Gas memory without) internal pure {
        _raise(top, _over(with_.regular, without.regular), _over(with_.state, without.state));
    }
}

contract SdkGasPoolPqzTaxTest is SdkGasPoolPqzTaxBase {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }
}

contract SdkGasPoolPqzTaxWrappedTest is SdkGasPoolPqzTaxBase {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }
}

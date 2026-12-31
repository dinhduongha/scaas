// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {noVerdict} from "./PqzVerdicts.sol";
import {PqzRegistryBase, PQZ_UID, PQZL_ID} from "./PqzRegistryBase.sol";
import {PqzCtHarness} from "./PqzCtHarness.sol";
import {PqzArgs} from "./PqzArgs.sol";
import {OpenFactory} from "../../../src/factory/OpenFactory.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {GovernanceLib} from "../../../src/governance/GovernanceLib.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {TokenStore} from "../../../src/metatx/TokenStore.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {WrappedPqzToken} from "../../../src/pqz/WrappedPqzToken.sol";
import {MockERC20} from "../../helpers/Mocks.sol";
import {PqzLayer} from "../../../src/pqz/PqzLayer.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {UARegistry} from "../../../src/ua/UARegistry.sol";
import {UACall} from "../../ua/UACall.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {Catalogue, pqzEnv} from "../../helpers/Catalogue.sol";
import {nid} from "../../helpers/Ids.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {PqzNamed} from "./PqzNamed.sol";

using PqzNamed for NormalPqzToken;
using PqzNamed for IPqzToken;

/// @notice The PQZ token stack of chain 22779 in forge (P6g plan D6): the gen-1 registry (`PqzRegistryBase`), `OpenFactory`
///         with the PQZ gate on, `NormalPqzToken` clones. The `PQZ` precompile answers 1 for ops 1, 2, 4, 5 unless
///         a test changes it; everything else is real. The test is the client: it mirrors each account's `acc` and
///         entries (arbitrary canonical bytes; the proofs are mocked; the token reads both from its own state, plan 5h) and the alice / bob / auditor keys of
///         `statement_transfer.json`, so a transfer can rebuild the vector's statement body.
abstract contract PqzFixture is PqzRegistryBase, PqzArgs {
    OpenFactory internal factory;
    NormalPqzToken internal normalImpl;
    NormalPqzToken internal tok;
    PqzCtHarness internal ct;
    address internal registrar = address(0xF00D);
    uint256 internal constant SCALE = 10_000;
    uint256 internal constant FEE = 3;
    bytes internal txStmt; // statement_transfer.json row 0 (R_TX)

    bytes32 internal alice;
    bytes32 internal bob;
    bytes32 internal carol;
    bytes32 internal aud;

    uint8 internal dMode; // BUNDLE
    uint8 internal aMode = uint8(ZetherTypes.AuditorMode.OPTIONAL);
    bytes16 internal salt = bytes16(uint128(0x5A17));
    uint256 internal minted;
    uint256 internal minDecoy; // the token's `minDecoyFee` (op 7)
    uint256 internal decoy; // the sender's per-leg `decoyFee` in an op 7 payload
    // group 3f (PQZ verifier mode spec §3): the next token's `pqzVerifyMode`, verifier UA and fixed flag (PRECOMPILE: 0)
    uint8 internal vMode;
    bytes32 internal vUA;
    bool internal vFixed;
    // group 3h (pqz-proof-path spec §4.1): the next token's `proofStore` (0 `NONE` by default, 1 `LOG`)
    uint8 internal pStore;
    // round 3t (CTR-PQZ-0036): the next token's `verifierFee` and `verifierFeeMax` (`OFFCHAIN` only; 0 by default)
    uint64 internal vFee;
    uint64 internal vFeeMax;
    // the three-key model (CTR-PQZ-0037): the next token's `pqzOwnKey` and `pqzOpening` (`OFFCHAIN` only)
    bool internal vOwnKey;
    bool internal vOpening;
    /// CTR-PQZ-0082: the next token's `pqzProofCarry` (`OFFCHAIN` only; 0 `PROOF` by default, 1 `HASH`)
    uint8 internal pCarry;
    /// @dev The factory's `noticePeriod()` of the next `_stack()` (0 unless a test sets it: the auditor's delay, CTR-PQZ-0043).
    uint64 internal notice;

    /// the client's view of each account: `acc` and every entry ever appended (TRIVIAL amounts in `triv`)
    mapping(bytes32 => bytes) internal accOf;
    mapping(bytes32 => bytes[]) internal pend;
    mapping(bytes32 => mapping(uint256 => uint256)) internal triv;
    mapping(bytes32 => mapping(uint256 => uint256)) internal trivBlk; // the block a TRIVIAL entry was appended in
    mapping(bytes32 => uint256) internal feeIn; // fees paid to a UA's public balance, in shielded units

    /// The chain's `SmartKeyAccount` implementation the fixture's releases name (0 = none, this fixture's own setting); the SDK
    /// gas harness (`test/gas/SdkGasDeploy.sol`, G4) names the one a real deploy names.
    function _fixtureSka() internal view virtual returns (address) {}

    /// The pool's sink key pointer the stack's PQZ releases name (`deps[ENV_PQZ_POOL_SINK]`; 0 unless a pool fixture
    /// stores the key before `_stack()`: such an env's pool tokens revert `PoolSinkKeyMismatch`, pool-off ones read nothing).
    address internal poolSink;

    /// The release env of the PQZ kinds on this stack (`deps`: the `PqzKeyVerifier`, the pool's sink key pointer).
    function _penv() internal view returns (IFactoryToken.Env memory e) {
        e = pqzEnv(address(factory), PQZ_UID, address(reg), address(pqv), poolSink);
        e.smartKeyAccountImpl = _fixtureSka();
    }

    function _stack() internal virtual {
        _registryStack();
        ct = new PqzCtHarness();
        factory = _newFactory();
        // plan 5g-Z2: the PQZL release, its verifier the env's (CTR-ZTH-0020)
        normalImpl = NormalPqzToken(
            Catalogue.release(factory, IOpenFactory.TokenKind.NORMAL_PQZ, 1, _penv(), type(NormalPqzToken).creationCode)
        );
        vm.startPrank(registrar);
        factory.setTokenKindEnabled(IOpenFactory.TokenKind.NORMAL_PQZ, true, EnvKit.uidOf(address(factory)));
        factory.setTokenKindEnabled(IOpenFactory.TokenKind.WRAPPED_PQZ, true, EnvKit.uidOf(address(factory)));
        vm.stopPrank();
        for (uint8 op = 1; op <= 5; ++op) {
            if (op != 3) _mockOp(op, 1);
        }
        txStmt = _vecHex("statement_transfer.json", ".rows[0].stmt");
        vm.mockCall(PQZ, abi.encodePacked(uint8(3)), abi.encode(uint256(1))); // PoPs of the fixture's keys
        alice = _pqzUA(_slice(txStmt, 640, PqzCt.PK), 1); // R_TX: header ‖ pk_f ‖ pk_t ‖ pk_a ‖ T ‖ out
        bob = _pqzUA(_slice(txStmt, 640 + PqzCt.PK, PqzCt.PK), 2);
        aud = _pqzUA(_slice(txStmt, 640 + 2 * PqzCt.PK, PqzCt.PK), 3);
        carol = _pqzUA(_pk(7), 4);
    }

    /// The stack's factory; a test whose tokens take a `GovernanceRouter` makes the router first and passes it.
    function _newFactory() internal virtual returns (OpenFactory) {
        return EnvKit.factory(registrar, PQZ_UID, notice);
    }

    function _cfg(uint256 maxShielded) internal view virtual returns (IFactoryToken.TokenConfig memory c) {
        c.name = "PQZ USD";
        c.symbol = "pqUSD";
        c.decimals = 6;
        c.features = (1 << GovernanceBits.PAYABLE) | (1 << GovernanceBits.MINTABLE) | (1 << GovernanceBits.BURNABLE);
        c.roles.minter = nid(address(this));
        c.lockedFeatures = 1 << GovernanceBits.MINTABLE; // no owner: the minter survives creation on a locked bit (B-06, GD-14)
        bool withAud = aMode != uint8(ZetherTypes.AuditorMode.NONE);
        c.conf = IFactoryToken.ConfidentialConfig({
            auditorKey: withAud ? abi.encode(aud) : bytes(""),
            shieldScale: SCALE,
            maxShielded: maxShielded,
            confidentialFee: FEE,
            disclosureMode: dMode,
            auditorMode: aMode,
            minDecoyFee: minDecoy,
            pqzVerifyMode: vMode,
            pqzVerifierUA: vUA,
            pqzVerifierFixed: vFixed,
            proofStore: pStore,
            verifierFee: vFee,
            verifierFeeMax: vFeeMax,
            pqzOwnKey: vOwnKey || (vMode == PqzCore.OFFCHAIN && !vOpening),
            pqzOpening: vOpening,
            pqzProofCarry: pCarry,
            pqzPool: IFactoryToken.PqzPoolConfig(0, 0, 0, 0, 0, bytes32(0), false, new uint64[](0), 0),
            zetherPool: IFactoryToken.ZetherPoolConfig(0, new uint64[](0), 0, false, 0, bytes32(0), 0)
        });
    }

    /// A `NORMAL_PQZ` token of the fixture's factory with the next token's settings. `OFFCHAIN` without either flag set:
    /// class `offchain-token` without the opening (CTR-PQZ-0037: the registry-key form cannot be created), and the four
    /// holders' records of its scope registered (scope 0 once for `offchain-shared`).
    function _newToken(bytes32 s) internal returns (NormalPqzToken t) {
        if (vMode == PqzCore.OFFCHAIN && !vOwnKey && vOpening) _shared(); // the auditor's record is read at init
        t = NormalPqzToken(
            factory.createToken(IOpenFactory.TokenKind.NORMAL_PQZ, 1, abi.encode(_cfg(uint256(1) << 40)), s)
        );
        _holders(address(t));
    }

    bool internal sharedDone; // the four holders' `offchain-shared` records (scope 0) registered

    /// The records `t`'s holders need by its class (none for `registry`).
    function _holders(address t) internal {
        if (t.code.length == 0) return; // an expected refusal of the creation returned no token
        IPqzToken.PqzVerifyConfig memory c = IPqzToken(t).pqzVerifyConfig();
        if (c.pqzVerifyMode != PqzCore.OFFCHAIN) return;
        if (c.pqzOwnKey) _scopedAll(t, c.pqzOpening);
        else _shared();
    }

    /// The four holders' `offchain-shared` records (scope 0, with the opening KEM key), once.
    function _shared() internal {
        if (sharedDone) return;
        sharedDone = true;
        _scopedAll(address(0), true);
    }

    function _releaseWrapped() internal {
        Catalogue.release(factory, IOpenFactory.TokenKind.WRAPPED_PQZ, 1, _penv(), type(WrappedPqzToken).creationCode);
    }

    /// An `WRAPPED_PQZ` token with one 1:1 `MockERC20` leg (after `_releaseWrapped`).
    function _newWrapped(bytes32 s) internal returns (WrappedPqzToken) {
        IFactoryToken.TokenConfig memory c = _cfg(uint256(1) << 40);
        c.features = (1 << GovernanceBits.PAYABLE);
        c.lockedFeatures = 0; // the fixture locks MINTABLE for its minter (B-06); this token has neither
        c.roles.minter = 0;
        c.legs = new IFactoryToken.Leg[](1);
        c.legs[0] = IFactoryToken.Leg(address(new MockERC20("USD", "USD", 6)), 1, 1);
        WrappedPqzToken w =
            WrappedPqzToken(payable(factory.createToken(IOpenFactory.TokenKind.WRAPPED_PQZ, 1, abi.encode(c), s)));
        _holders(address(w));
        return w;
    }

    // ------------------------------------------------------------------ ciphertexts

    /// A canonical `PK`-byte key: zero but coefficient 0 = `seed`.
    function _pk(uint8 seed) internal pure returns (bytes memory k) {
        k = new bytes(PqzCt.PK);
        k[7] = bytes1(seed);
    }

    /// `n` canonical bytes from `seed` (every 64-bit lane < 2^40 < q at every set).
    function _blob(uint256 seed, uint256 n) internal pure returns (bytes memory b) {
        b = new bytes(n);
        for (uint256 i; i < n; i += 32) {
            uint256 w = uint256(keccak256(abi.encode(seed, i)))
                & 0x000000ffffffffff000000ffffffffff000000ffffffffff000000ffffffffff;
            assembly ("memory-safe") { mstore(add(add(b, 32), i), w) }
        }
    }

    /// `out = u ‖ v_t ‖ v_f ‖ [v_a]`.
    function _out(uint256 seed, bool withAud) internal pure returns (bytes memory) {
        return _blob(seed, withAud ? PqzCore.OUT_ON : PqzCore.OUT_OFF);
    }

    function _payload(
        uint256 p,
        uint256 shieldIn,
        bytes32 from,
        bytes32 to,
        bytes32 ben,
        bytes memory out,
        bytes memory memo
    ) internal view returns (bytes memory) {
        return bytes.concat(abi.encode(p, block.number + 100, shieldIn, from, to, ben), salt, out, memo);
    }

    /// Op 7: `p ‖ validUntilBlock ‖ shieldIn ‖ fromUA ‖ beneficiaryUA ‖ M ‖ decoyFee ‖ salt(16) ‖ UA_0 … UA_{M−1} ‖ out ‖
    /// [memo]` (`decoyFee` the sender's per-leg fee, owner 2026-10-20).
    function _mpayload(
        uint256 p,
        uint256 shieldIn,
        bytes32 from,
        bytes32 ben,
        bytes32[] memory rec,
        bytes memory out,
        bytes memory memo
    ) internal view returns (bytes memory) {
        bytes memory r;
        for (uint256 j; j < rec.length; ++j) {
            r = bytes.concat(r, rec[j]);
        }
        return
            bytes.concat(abi.encode(p, block.number + 100, shieldIn, from, ben, rec.length, decoy), salt, r, out, memo);
    }

    /// The op blob's `R` of a single transfer for `out = u ‖ v_t ‖ v_f ‖ [v_a]` (P46: every `u`, `v` packed):
    /// `salt ‖ P(u ‖ v_t) ‖ [P(v_a)] ‖ toUA`; the blob is `R ‖ P(v_f)`.
    function _rOf(bytes memory out, bytes32 to) internal view returns (bytes memory) {
        bytes memory va = out.length == PqzCore.OUT_ON ? _packed(_cut(out, PqzCore.OUT_OFF, PqzCt.V)) : bytes("");
        return bytes.concat(salt, _packed(_cut(out, 0, PqzCt.CT)), va, to);
    }

    function _memo() internal view returns (bytes memory) {
        return bytes.concat(salt, _slice(_blob(0x3e30, 64), 0, PqzCore.SEALED));
    }

    // ------------------------------------------------------------------ the client

    uint256 internal constant ROLL_AGE = 5; // PqzCore.ROLL_AGE (owner 2026-10-20)

    /// The client's `acc`: the last debit's `(u, v_f)` plus every entry rolled since (D4).
    function _acc(bytes32 ua) internal view returns (bytes memory a) {
        a = accOf[ua];
        if (a.length == 0) a = new bytes(PqzCt.CT);
    }

    /// `Trivial(digits(amount))` as a ciphertext (u = 0).
    function _trivCt(uint256 amount) internal view returns (bytes memory) {
        return ct.sum(new bytes(PqzCt.CT), new bytes[](0), new bytes[](0), amount);
    }

    /// The client's mirror of a TRIVIAL entry (D18), the merge rule computed here, not read from the token: merge into
    /// the tail when it is TRIVIAL, of this block and at an index `≥ max(floor, rolled)`, else append; the token must
    /// agree. `pend` holds "" and `triv` the amount (16.5 KB of test storage per entry would cost ≈ 11 M gas).
    function _mirrorTrivial(NormalPqzToken t, bytes32 ua, uint256 amount) internal {
        IPqzToken.AccountState memory a = t.pqzAccount(ua, 0);
        uint256 n = pend[ua].length;
        uint256 lo = a.floor > a.rolled ? a.floor : a.rolled;
        if (n != 0 && pend[ua][n - 1].length == 0 && trivBlk[ua][n - 1] == block.number && n - 1 >= lo) {
            triv[ua][n - 1] += amount;
        } else {
            pend[ua].push("");
            (triv[ua][n], trivBlk[ua][n]) = (amount, block.number);
        }
        assertEq(a.pendingCount, pend[ua].length, "mirror: merge / append");
    }

    /// Entry `i` as a ciphertext (a TRIVIAL one rebuilt from its amount).
    function _entCt(bytes32 ua, uint256 i) internal view returns (bytes memory) {
        bytes memory c = pend[ua][i];
        return c.length != 0 ? c : _trivCt(triv[ua][i]);
    }

    /// Entries `[lo, hi)` as ciphertexts.
    function _range(bytes32 ua, uint256 lo, uint256 hi) internal view returns (bytes[] memory xs) {
        xs = new bytes[](hi - lo);
        for (uint256 i; i < xs.length; ++i) {
            xs[i] = _entCt(ua, lo + i);
        }
    }

    /// `base + Σ entries [lo, hi) + Trivial(digits(plain))`, each TRIVIAL entry its own `Trivial(digits(amount))`.
    function _sumRange(bytes memory base, bytes32 ua, uint256 lo, uint256 hi, uint256 plain)
        internal
        view
        returns (bytes memory)
    {
        uint256 nc;
        for (uint256 i = lo; i < hi; ++i) {
            if (pend[ua][i].length != 0) ++nc;
        }
        bytes[] memory cs = new bytes[](nc);
        uint256[] memory am = new uint256[](hi - lo - nc + 1);
        (uint256 k, uint256 m) = (0, 0);
        for (uint256 i = lo; i < hi; ++i) {
            if (pend[ua][i].length != 0) cs[k++] = pend[ua][i];
            else am[m++] = triv[ua][i];
        }
        am[m] = plain;
        return ct.sumMixed(base, cs, am);
    }

    function _public(NormalPqzToken t, address to, uint256 units) internal virtual {
        NormalPqzToken(address(t)).mint(to, units, EnvKit.codeUidOf(address(t)));
        minted += units;
    }

    /// Shield `amount` from the test's public balance (a TRIVIAL entry, D18).
    function _fund(NormalPqzToken t, bytes32 ua, uint256 amount) internal {
        _public(t, address(this), amount * SCALE);
        t.mtxShield(ua, amount);
        _mirrorTrivial(t, ua, amount);
    }

    /// A direct transfer at `p = pendingCount` (the client's rule), `shieldIn = 0`, no hint; the client's mirror.
    function _transfer(NormalPqzToken t, bytes32 from, bytes32 to, bytes32 ben, uint256 seed, bool withAud)
        internal
        returns (bytes32 ref, bytes memory out)
    {
        out = _out(seed, withAud);
        bytes memory pl = _payloadFor(t, from, to, ben, out);
        ref = t.mtxConfidentialTransferSingle(_ts(pl), hex"c0de", _pqAuth(), "", noVerdict());
        _afterDebit(from, _cut(out, 0, PqzCt.PK), _cut(out, PqzCt.CT, PqzCt.V));
        pend[to].push(_cut(out, 0, PqzCt.CT));
        if (ben != 0) feeIn[ben] += t.confidentialFee(); // txFee: the beneficiary's public balance (D19)
    }

    function _payloadFor(NormalPqzToken t, bytes32 from, bytes32 to, bytes32 ben, bytes memory out)
        internal
        view
        returns (bytes memory)
    {
        bytes memory memo = t.disclosureMode() == ZetherTypes.DisclosureMode.COMPACT ? _memo() : bytes("");
        return _payload(t.pqzAccount(from, 0).pendingCount, 0, from, to, ben, out, memo);
    }

    /// The client's `acc` after any debit: `u ‖ v_f` (D4: a debit below `rolled` un-rolls, it keeps nothing).
    function _afterDebit(bytes32 from, bytes memory u, bytes memory vF) internal {
        accOf[from] = bytes.concat(u, vF);
    }

    /// Both halves of the account's `acc` words (D8), once.
    function _prepare(NormalPqzToken t, bytes32 ua) internal {
        uint8 f = t.pqzAccount(ua, 0).flags;
        if (f & 2 == 0) t.mtxPrepareAcc(ua, 0, 0);
        if (f & 4 == 0) t.mtxPrepareAcc(ua, 0, 1);
    }

    /// Anyone's rollover of up to `n` entries after `ROLL_AGE` blocks; the client's mirror adds what was rolled.
    function _roll(NormalPqzToken t, bytes32 ua, uint256 n) internal {
        _prepare(t, ua);
        vm.roll(block.number + ROLL_AGE);
        uint256 r = t.pqzAccount(ua, 0).rolled;
        t.mtxRollOver(ua, 0, n);
        accOf[ua] = _sumRange(_acc(ua), ua, r, t.pqzAccount(ua, 0).rolled, 0);
    }

    /// D19: shields, unshields and fees move public units to / from `SHIELD_POOL`; nothing is minted or burnt.
    function _assertConservation(NormalPqzToken t) internal view {
        assertEq(t.totalSupply(), minted, "totalSupply = created");
        assertEq(t.balanceOf(MetaTxLib.SHIELD_POOL), t.totalShielded() * SCALE, "pool = totalShielded * scale");
    }

    /// A direct transfer's `envelopeBinding` word (review W-A).
    function _direct(ZetherTypes.TransferMode m) internal pure returns (bytes32) {
        return keccak256(abi.encode(PqzCore.TAG_DIRECT_MODE, uint8(m)));
    }

    /// A relayed transfer's binding word: the envelope's with the mode folded in (plan 5h D15, review L1).
    function _relayed(bytes32 envelope, ZetherTypes.TransferMode m) internal pure returns (bytes32) {
        return keccak256(abi.encode(envelope, uint8(m)));
    }

    /// @dev `executeMetaTransaction`'s binding (CTR-PQZ-0021: `SCAAS-PQZ-ENVELOPE-V1` over the address `MetaTransaction`), as
    ///      a client computes it: the token has no view of it since ua-mtx-merge T5 (R36; its `envelopeBinding` is the UA
    ///      one of the merged entries).
    function _addrBinding(NormalPqzToken t, MetaTxLib.MetaTransaction memory m) internal view returns (bytes32) {
        (address r, address f) = MetaTxLib.canon(m);
        return keccak256(
            bytes.concat(
                abi.encode(
                    keccak256("SCAAS-PQZ-ENVELOPE-V1"), block.chainid, t.chainUid(), address(t), m.from, m.batch
                ),
                abi.encode(m.nonce, m.validUntil, m.mode, r, m.fee, f)
            )
        );
    }

    // ------------------------------------------------------------------ the three-key model (CTR-PQZ-0037, CTR-UA-0043)

    /// the next scoped version of `(ua, scope)` the fixture registers
    mapping(bytes32 => mapping(address => uint64)) internal scopedNext;

    /// A scoped PQZ record of `ua` at its next version on the fixture's registry: `pk`, the filler proof `0xaa` stored too
    /// (op 3 mocked, so it is proven), the opening KEM key when `kem` (scheme 1, filler bytes); the holder's filler ML-DSA
    /// signature (mocked) over the record.
    function _scoped(bytes32 ua, address scope, bytes memory pk, bool kem) internal returns (uint64 v) {
        return _scopedOn(reg, ua, scope, pk, kem, true);
    }

    /// `_scoped` on registry `r`, its proof stored only when `pop`.
    function _scopedOn(UARegistry r, bytes32 ua, address scope, bytes memory pk, bool kem, bool pop)
        internal
        returns (uint64 v)
    {
        v = scopedNext[ua][scope]++;
        IUARegistry.KemKey memory k;
        if (kem) {
            k = UACall.admitted(_blob(uint256(ua) ^ v, 1568), keccak256(abi.encode(ua, scope, v)));
        }
        r.setPqzScopedKey(ua, scope, v, pk, keccak256(hex"aa"), k, type(uint64).max, _pqAuth());
        if (pop) r.storePqzScopedPop(ua, scope, v, hex"aa");
    }

    /// A key of the scoped space: `PK` canonical bytes, coefficient 1 = `seed` (never a fixture's registry key).
    function _spk(uint256 seed) internal pure returns (bytes memory k) {
        k = new bytes(PqzCt.PK);
        (k[14], k[15]) = (bytes1(uint8(seed >> 8)), bytes1(uint8(seed)));
    }

    uint256 internal keySeed; // distinct key bytes for every record the fixture registers (UAKeyInUse spans every scope)

    /// The fixture's four holders' scoped records for `scope`, each with fresh key bytes, the opening KEM key when `kem`.
    function _scopedAll(address scope, bool kem) internal {
        _scoped(alice, scope, _spk(++keySeed), kem);
        _scoped(bob, scope, _spk(++keySeed), kem);
        _scoped(carol, scope, _spk(++keySeed), kem);
        _scoped(aud, scope, _spk(++keySeed), kem);
    }

    function _cut(bytes memory b, uint256 off, uint256 len) internal pure returns (bytes memory) {
        return _slice(b, off, len);
    }
}

// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {OpenFactory} from "../../../src/factory/OpenFactory.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {GovernanceLib} from "../../../src/governance/GovernanceLib.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {TokenStore} from "../../../src/metatx/TokenStore.sol";
import {UARegistry} from "../../../src/ua/UARegistry.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {SchnorrBn254Verifier, ZetherSchnorrBls12381Verifier} from "../../../src/ua/verifiers/PairingVerifiers.sol";
import {NormalZetherToken} from "../../../src/zether/NormalZetherToken.sol";
import {ZetherLayer} from "../../../src/zether/ZetherLayer.sol";
import {ZetherDisclosure} from "../../../src/zether/ZetherDisclosure.sol";
import {ZetherStatements} from "../../../src/zether/ZetherStatements.sol";
import {ITransferDisclosure} from "../../../src/zether/ITransferDisclosure.sol";
import {ZetherTranscript} from "../../../src/zether/ZetherTranscript.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {IZetherTaxToken} from "../../../src/zether/IZetherTaxToken.sol";
import {IZetherVerifier, IZetherBurnVerifier} from "../../../src/zether/IZetherVerifier.sol";
import {ZetherVerifiers} from "./ZetherVerifiers.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {ZetherProver} from "./ZetherProver.sol";
import {ZetherKeys} from "./ZetherKeys.sol";
import {Catalogue, zetherEnv} from "../../helpers/Catalogue.sol";
import {ZetherVerifierBase} from "../../../src/zether/ZetherVerifier.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {UACall} from "../../ua/UACall.sol";
import {IConfidentialToken} from "../../../src/confidential/IConfidentialToken.sol";
import {nid} from "../../helpers/Ids.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";

bytes32 constant ZUID = 0x24e43dcbfc9624b23bf89409acd104d6e5671e2c41d8c192373d65519321c464;

/// @notice The real stack (BLS12-381, the only classical Zether curve since UA-6, CTR-ZTH-0032): `OpenFactory` with the
///         Zether gate on, the UA registry (`zether-bls12381` and `schnorr-bn254` for a SIGNING UA, on their real
///         verifiers), the verifiers, `ZetherDisclosure`,
///         `ZetherStatements` and `NormalZetherToken` clones. The test wallet keeps `x` and the plaintext balances
///         to build witnesses and decrypt; the prover is the test-only `ZetherProver`. Public units come from `mint`
///         (the fixture is the minter); `_public` is overridden where they come from a wrap.
abstract contract ZetherFixture is Test {
    struct User {
        uint256 x;
        bytes y;
        ZetherTypes.UA ua;
        address evm;
    }

    OpenFactory internal factory;
    NormalZetherToken internal normalImpl;
    UARegistry internal reg;
    IZetherVerifier internal ver;
    IZetherBurnVerifier internal burnVer;
    NormalZetherToken internal tok;
    ZetherDisclosure internal dis;
    ZetherStatements internal stm;
    ZetherProver internal prover;
    bool internal constant bls = true;
    /// @dev CTR-ZTH-0042: the sender leaves the auditor out (every `C_aud = O`) on a token with an auditor.
    bool internal audOut;
    /// @dev The sender puts the auditor key in (every `C_aud ≠ O`) even on a token without one.
    bool internal audForce;
    /// @dev The modes of the next token (`ZetherTypes`): disclosure `BUNDLE` (the default); with a key, auditor
    ///      `OPTIONAL` (the opt-out tests), set to `FULL` where a test needs it.
    uint8 internal dMode;
    /// @dev The sender's salt (CTR-ZTH-0030) of every transfer the fixture builds; the memo of a commit-reveal transfer
    ///      starts with it, the rest is filler here (the token never reads it, CTR-ZTH-0050).
    bytes16 internal salt = bytes16(uint128(0x5A17));
    /// @dev The per-leg `decoyFee` every multi-recipient payload the fixture builds carries (owner 2026-10-20), and the
    ///      `minDecoyFee` of the tokens it creates.
    uint256 internal decoyFee;
    uint256 internal minDecoy;
    /// @dev The `validUntilBlock` every payload the fixture builds carries (review C0-9, `TransferExpired`).
    uint256 internal vub = type(uint64).max;
    uint8 internal aMode = uint8(ZetherTypes.AuditorMode.OPTIONAL);
    /// @dev The factory's `noticePeriod()` of the next `_stack()` (0 unless a test sets it: the auditor's delay, CTR-ZTH-0095).
    uint64 internal notice;
    /// @dev Public units the fixture created per token (`mint` or wrap): `totalSupply + totalShielded·SCALE` stays equal.
    mapping(address => uint256) internal minted;

    address internal registrar = address(0xF00D);
    address internal relayer = address(0xBEEF);
    uint256 internal constant SCALE = 10_000; // a 6-decimal unit kept to 2 decimals (CTR-ZTH-0004)
    uint256 internal constant FEE = 2;
    /// @dev Independent of `MetaTxLib.SHIELD_POOL` on purpose (D19).
    address internal constant SHIELD_POOL_ = address(uint160(uint256(keccak256("scaas.shield.pool.v1"))));
    uint256 internal constant X_AUD = 0xA0D17;
    /// @dev ABS-0001: the auditor a payment with a copy names, the shared one unless a test names another; kept as a word, so a
    ///      call built after `vm.expectRevert` or `vm.prank` reads nothing.
    bytes32 internal audUA;
    /// @dev The flag a payment carries (ABS-0015), and the key its copy is under when it is not the shared auditor's.
    uint8 internal audCheck;
    bytes internal audKey;

    User internal alice;
    User internal bob;
    User internal carol; // receives the inner fee (a relayer)

    function _deploy(bool auditor) internal virtual {
        _stack();
        tok = _newToken(auditor, "zusd");
        _users();
    }

    function _stack() internal {
        // the curve's verifiers and disclosure, then the factory's env of the Zether kinds (plan 5g-Z2, CTR-ZTH-0020)
        (ver, burnVer) = ZetherVerifiers.deploy();
        dis = new ZetherDisclosure();
        factory = EnvKit.factory(registrar, ZUID, notice);
        stm = new ZetherStatements();
        reg = _uaRegistry();
        prover = new ZetherProver();
        audUA = _uaOfKey(X_AUD);
        normalImpl = NormalZetherToken(
            Catalogue.release(
                factory, IOpenFactory.TokenKind.NORMAL_ZETHER, 1, _zenv(), type(NormalZetherToken).creationCode
            )
        );
        vm.startPrank(registrar);
        factory.setTokenKindEnabled(IOpenFactory.TokenKind.NORMAL_ZETHER, true, EnvKit.uidOf(address(factory)));
        factory.setTokenKindEnabled(IOpenFactory.TokenKind.WRAPPED_ZETHER, true, EnvKit.uidOf(address(factory)));
        vm.stopPrank();
    }

    /// The chain's `SmartKeyAccount` implementation the fixture's releases name (0 = none, this fixture's own setting); the SDK
    /// gas harness (`test/gas/SdkGasDeploy.sol`, G4) names the one a real deploy names.
    function _fixtureSka() internal view virtual returns (address) {}

    /// The release env of this stack's curve (`deps`: transfer, burn, inner-product verifier, disclosure).
    function _zenv() internal view returns (IFactoryToken.Env memory e) {
        e = zetherEnv(
            address(factory),
            ZUID,
            address(reg),
            address(ver),
            address(burnVer),
            address(ZetherVerifierBase(address(ver)).innerProduct()),
            address(dis)
        );
        e.smartKeyAccountImpl = _fixtureSka();
    }

    /// Gen 1 with `zether-bls12381` and `schnorr-bn254` (caps as accounts.md §1.15), budget 12 M, no msig.
    function _uaRegistry() internal returns (UARegistry) {
        UARegistry.KindConfig[] memory c = new UARegistry.KindConfig[](2);
        c[0] = UARegistry.KindConfig(
            UAKinds.ZETHER_BLS12381, address(new ZetherSchnorrBls12381Verifier()), 70_000, false, 0
        );
        c[1] = UARegistry.KindConfig(UAKinds.SCHNORR_BN254, address(new SchnorrBn254Verifier()), 50_000, false, 0);
        return new UARegistry(ZUID, address(0), false, 12_000_000, 1 << 24, address(0), false, c);
    }

    function _users() internal {
        alice = _user(0xA11CE, address(0xA1));
        bob = _user(0xB0B, address(0xB2));
        carol = _user(0xCA201, address(0xC3));
    }

    /// @dev `PAYABLE | MINTABLE | BURNABLE`, the fixture is the minter, scale `SCALE`, inner fee `FEE`.
    function _cfg(bool auditor, uint256 maxShielded) internal view returns (IFactoryToken.TokenConfig memory c) {
        c.name = "Zether USD";
        c.symbol = "zUSD";
        c.decimals = 6;
        c.features = (1 << GovernanceBits.PAYABLE) | (1 << GovernanceBits.MINTABLE) | (1 << GovernanceBits.BURNABLE);
        c.roles.minter = nid(address(this));
        c.lockedFeatures = 1 << GovernanceBits.MINTABLE; // no owner: the minter survives creation on a locked bit (B-06, GD-14)
        c.conf = IFactoryToken.ConfidentialConfig({
            auditorKey: auditor ? ZetherKeys.pub(X_AUD, bls) : bytes(""),
            shieldScale: SCALE,
            maxShielded: maxShielded,
            confidentialFee: FEE,
            disclosureMode: dMode,
            auditorMode: auditor ? aMode : 0,
            minDecoyFee: minDecoy,
            pqzVerifyMode: 0,
            pqzVerifierUA: bytes32(0),
            pqzVerifierFixed: false,
            proofStore: 0,
            verifierFee: 0,
            verifierFeeMax: 0,
            pqzOwnKey: false,
            pqzOpening: false,
            pqzProofCarry: 0,
            pqzPool: IFactoryToken.PqzPoolConfig(0, 0, 0, 0, 0, bytes32(0), false, new uint64[](0), 0),
            zetherPool: IFactoryToken.ZetherPoolConfig(0, new uint64[](0), 0, false, 0, bytes32(0), 0)
        });
    }

    function _newToken(bool auditor, bytes32 salt) internal virtual returns (NormalZetherToken) {
        return _newToken(auditor, salt, uint256(1) << 40);
    }

    function _newToken(bool auditor, bytes32 salt, uint256 maxShielded) internal virtual returns (NormalZetherToken) {
        return NormalZetherToken(
            factory.createToken(IOpenFactory.TokenKind.NORMAL_ZETHER, 1, abi.encode(_cfg(auditor, maxShielded)), salt)
        );
    }

    /// Registers `Y = [x]G` as `zether-bls12381` (the Zether key is the UA: no `authRef` since UA-6), relayed by
    /// `evm` (the record does not depend on the caller, CTR-UA-0007).
    function _user(uint256 x, address evm) internal returns (User memory u) {
        u.x = x;
        u.y = ZetherKeys.pub(x, bls);
        u.evm = evm;
        bytes memory pop = ZetherKeys.schnorr(x, _popMsg(u.y), bls);
        vm.prank(evm);
        u.ua = ZetherTypes.UA.wrap(UACall.register(reg, _zkind(), u.y, UACall.attrs("", 0, ""), pop, ""));
    }

    function _zkind() internal pure returns (uint16) {
        return UAKinds.ZETHER_BLS12381;
    }

    /// the portable `uaMessage(kind, POP_V2, registrationDigest(UA(Y), kind, 0, zero KEM record, 0))` (UA-8, typed-signing TS-D3), what the Zether key signs to register (CTR-UA-0007).
    function _popMsg(bytes memory y) internal view returns (bytes32) {
        bytes32 ua = ZetherTypes.UA.unwrap(ZetherTypes.toUA(y));
        return reg.uaMessage(
            _zkind(),
            UAKinds.PURPOSE_POP_V2,
            UAKinds.registrationDigest(ua, _zkind(), 0, UAKinds.kemRecordHash(ua, 0, ""), 0)
        );
    }

    /// An owner op (roll-over, mode; `requireAuthorized` under `zether-owner`, UA-6 U9): `UASig{signature}`, the Schnorr by
    /// `x` over the zether-owner ua_msg.
    function _ownerAuth(User memory u, bytes32 digest) internal view returns (IUARegistry.UASig memory s) {
        s.signature = ZetherKeys.schnorr(u.x, reg.uaMessage(_zkind(), UAKinds.PURPOSE_ZETHER_OWNER, digest), bls);
    }

    /// The typed `ZetherRollOver` of `ua` under `t`'s domain (TS-D19).
    function _rollOverDigest(NormalZetherToken t, ZetherTypes.UA ua, uint64 accSeq, uint64 expected, uint64 until)
        internal
        view
        returns (bytes32)
    {
        return _typed(
            t,
            keccak256(
                abi.encode(
                    keccak256(
                        "ZetherRollOver(bytes32 ua,uint64 accSeq,uint64 expectedPendingSeq,uint64 validUntilBlock)"
                    ),
                    ua,
                    accSeq,
                    expected,
                    until
                )
            )
        );
    }

    /// The typed `ZetherSetRollOverMode` of `ua` under `t`'s domain (TS-D19).
    function _setModeDigest(NormalZetherToken t, ZetherTypes.UA ua, uint8 mode, uint64 modeNonce, uint64 until)
        internal
        view
        returns (bytes32)
    {
        return _typed(
            t,
            keccak256(
                abi.encode(
                    keccak256("ZetherSetRollOverMode(bytes32 ua,uint8 mode,uint64 modeNonce,uint64 validUntilBlock)"),
                    ua,
                    mode,
                    modeNonce,
                    until
                )
            )
        );
    }

    /// @dev Bit 32 (CTR-ZTH-0095): the Schnorr proof of possession `R ‖ be32(z)` of `x` over `t`'s typed `AuditorConsent` of
    ///      `[x]G`'s UA for `epoch` and `t`'s word (set-auditor spec §5.2; the test nonce is deterministic).
    function _auditorPop(NormalZetherToken t, uint256 x, uint32 epoch) internal view returns (bytes memory) {
        bytes memory y = ZetherKeys.pub(x, bls);
        bytes32 d = _typed(
            t,
            keccak256(
                abi.encode(
                    keccak256("AuditorConsent(address token,bytes32 auditor,uint32 epoch,bytes32 chainUid)"),
                    address(t),
                    ZetherTypes.UA.unwrap(ZetherTypes.toUA(y)),
                    epoch,
                    EnvKit.codeUidOf(address(t))
                )
            )
        );
        return _popOver(x, d);
    }

    /// @dev ABS-0006: the same proof over `t`'s typed `AuditorListConsent` of `[x]G`'s UA.
    function _listPop(NormalZetherToken t, uint256 x) internal view returns (bytes memory) {
        return _popOver(x, _listDigest(t, _uaOfKey(x), address(t), EnvKit.codeUidOf(address(t))));
    }

    /// @dev `keyVersion` 0: on Zether the UA is the key (ABS-0006).
    function _listDigest(NormalZetherToken t, bytes32 auditor, address token, bytes32 uid)
        internal
        view
        returns (bytes32)
    {
        return _listDigest(t, auditor, token, 0, uid);
    }

    function _listDigest(NormalZetherToken t, bytes32 auditor, address token, uint64 keyVersion, bytes32 uid)
        internal
        view
        returns (bytes32)
    {
        return _typed(
            t,
            keccak256(
                abi.encode(
                    keccak256("AuditorListConsent(address token,bytes32 auditor,uint64 keyVersion,bytes32 chainUid)"),
                    token,
                    auditor,
                    keyVersion,
                    uid
                )
            )
        );
    }

    function _popOver(uint256 x, bytes32 d) internal view returns (bytes memory) {
        uint256 n = ver.groupOrder();
        uint256 k = uint256(keccak256(abi.encode("pop-k", x, d))) % n;
        bytes memory r = ver.g1MulBase(k);
        uint256 c = ZetherTranscript.hashToScalar(
            keccak256(abi.encodePacked("SCAAS-ZETHER-AUDITOR-POP-V1", d, ver.g1MulBase(1), ZetherKeys.pub(x, bls), r)),
            n
        );
        return bytes.concat(r, bytes32(addmod(k, mulmod(c, x, n), n)));
    }

    /// @dev The next payments name `[x]G`'s auditor, their copy under its key, with the flag `check`.
    function _nameAuditor(uint256 x, uint8 check) internal {
        (audKey, audUA, audCheck) = (ZetherKeys.pub(x, bls), _uaOfKey(x), check);
    }

    function _typed(NormalZetherToken t, bytes32 structHash) internal view returns (bytes32) {
        (, string memory name, string memory version, uint256 chainId, address vc, bytes32 s,) = t.eip712Domain();
        return keccak256(
            abi.encodePacked(
                hex"1901",
                keccak256(
                    abi.encode(
                        keccak256(
                            "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)"
                        ),
                        keccak256(bytes(name)),
                        keccak256(bytes(version)),
                        chainId,
                        vc,
                        s
                    )
                ),
                structHash
            )
        );
    }

    // ------------------------------------------------------------------ operations

    /// @dev `units` public units to `to`.
    function _public(NormalZetherToken t, address to, uint256 units) internal virtual {
        NormalZetherToken(address(t)).mint(to, units, EnvKit.codeUidOf(address(t)));
        minted[address(t)] += units;
    }

    /// @dev `amount` shielded units into `u`'s pending, paid from the fixture's public balance (CTR-ZTH-0035).
    function _fund(NormalZetherToken t, User memory u, uint256 amount) internal {
        _public(t, address(this), amount * SCALE);
        t.mtxShield(ZetherTypes.UA.unwrap(u.ua), amount);
    }

    /// @dev Non-zero: the `s` of the next `_proveTransfer` (review C0-4: a late `s` against a weak challenge).
    uint256 internal forceS;

    struct Tx {
        bytes payload;
        bytes proof;
        uint256 s;
    }

    /// @dev Payload and proof of `from → to`, value `v`, from the acc balance `b`; `binding` 0 = a direct call.
    function _proveTransfer(
        NormalZetherToken t,
        User memory from,
        User memory to,
        uint256 v,
        uint256 b,
        ZetherTypes.UA ben,
        bytes32 binding
    ) internal view returns (Tx memory r) {
        IZetherToken.AccountState memory st = t.accountState(from.ua);
        r.s = forceS != 0
            ? forceS
            : uint256(keccak256(abi.encode(from.x, st.sendCounter, v, address(t)))) % ver.groupOrder();
        r.payload = _payload(t, from, to, v, r.s, st);
        ZetherProver.TransferWitness memory w =
            _witness(from.x, v, r.s, b - v - (ZetherTypes.UA.unwrap(ben) == 0 ? 0 : t.confidentialFee()));
        r.proof = _proveT(
            stm.transferStatementSingle(
                address(t), _zSingle(r.payload, ben), _namedAud(_zSingle(r.payload, ben)), audCheck, binding
            ),
            w
        );
    }

    function _witness(uint256 x, uint256 v, uint256 s, uint256 bPrime)
        internal
        pure
        returns (ZetherProver.TransferWitness memory)
    {
        return ZetherProver.TransferWitness(x, v, s, bPrime, 0x1234 + v, 0x5678 + bPrime, keccak256(abi.encode(s)));
    }

    function _proveT(bytes memory statement, ZetherProver.TransferWitness memory w)
        internal
        view
        returns (bytes memory)
    {
        return prover.proveTransfer(ver, statement, w);
    }

    function _payload(
        NormalZetherToken t,
        User memory from,
        User memory to,
        uint256 v,
        uint256 s,
        IZetherToken.AccountState memory st
    ) internal view returns (bytes memory) {
        return bytes.concat(_head(st), salt, from.y, to.y, _cts(t, from.y, to.y, v, s));
    }

    /// @dev `be32(accSeq) ‖ be32(sendCounter) ‖ be32(validUntilBlock)`: how every payload starts (zether.md §10).
    function _head(IZetherToken.AccountState memory st) internal view returns (bytes memory) {
        return abi.encode(uint256(st.accSeq), uint256(st.sendCounter), vub);
    }

    function _cts(NormalZetherToken t, bytes memory yf, bytes memory yt, uint256 v, uint256 s)
        internal
        view
        returns (bytes memory)
    {
        bytes memory aud = _aud(t);
        (bytes memory cOut, bytes memory dOut, bytes memory cDeb, bytes memory cAud) =
            prover.ciphertexts(ver, yf, yt, aud, v, s);
        return bytes.concat(cOut, dOut, cDeb, cAud);
    }

    /// @dev A memo of `m` legs (CTR-ZTH-0050): the salt, then `1 + 40·m` filler bytes.
    function _memo(uint256 m) internal view returns (bytes memory memo) {
        memo = bytes.concat(salt, new bytes(1 + 40 * m));
        for (uint256 i = 16; i < memo.length; ++i) {
            memo[i] = bytes1(uint8(i));
        }
    }

    /// @dev The `Y_a` the sender encrypts to: the token's key, `O` without one or when left out, the test key if forced.
    function _aud(NormalZetherToken t) internal view returns (bytes memory aud) {
        aud = audForce ? ZetherKeys.pub(X_AUD, bls) : audKey.length != 0 ? audKey : t.auditorKey();
        if (aud.length == 0 || audOut) aud = ver.identity();
    }

    /// @dev `from → to[j]`, value `vs[j]` (decoys 0), one shared `s`, from the acc balance `b`.
    function _proveMulti(
        NormalZetherToken t,
        User memory from,
        User[] memory to,
        uint256[] memory vs,
        uint256 b,
        ZetherTypes.UA ben,
        ZetherTypes.TransferMode mode
    ) internal view returns (Tx memory r) {
        return _proveMulti(t, from, to, vs, b, ben, mode, bytes32(0));
    }

    function _proveMulti(
        NormalZetherToken t,
        User memory from,
        User[] memory to,
        uint256[] memory vs,
        uint256 b,
        ZetherTypes.UA ben,
        ZetherTypes.TransferMode mode,
        bytes32 binding
    ) internal view returns (Tx memory r) {
        IZetherToken.AccountState memory st = t.accountState(from.ua);
        r.s = uint256(keccak256(abi.encode(from.x, st.sendCounter, vs, address(t), "multi"))) % ver.groupOrder();
        r.payload = _multiPayload(t, from, to, vs, r.s, st);
        if (mode == ZetherTypes.TransferMode.HASH) r.payload = bytes.concat(r.payload, _memo(to.length));
        if (ZetherTypes.UA.unwrap(ben) != 0) b -= t.confidentialFee();
        b -= to.length * decoyFee;
        r.proof = prover.proveTransferMulti(
            ver,
            stm.transferStatement(
                address(t), _zMulti(r.payload, ben), mode, _namedAud(_zMulti(r.payload, ben)), audCheck, binding
            ),
            _multiWitness(from.x, r.s, vs, b)
        );
    }

    /// @dev `bAfterFee` = the balance less the inner fee; `b' = bAfterFee − Σv`.
    function _multiWitness(uint256 x, uint256 s, uint256[] memory vs, uint256 bAfterFee)
        internal
        view
        returns (ZetherProver.MultiWitness memory w)
    {
        uint256[] memory gv = new uint256[](vs.length);
        uint256[] memory t = new uint256[](vs.length);
        uint256 bPrime = bAfterFee;
        for (uint256 j; j < vs.length; ++j) {
            gv[j] = 0x1234 + 7 * j + vs[j];
            t[j] = _tAud(s, j);
            bPrime -= vs[j];
        }
        w = ZetherProver.MultiWitness(x, s, vs, t, bPrime, gv, 0x5678 + bPrime, keccak256(abi.encode(s)));
    }

    /// @dev The test sender's auditor randomness of leg `j` (review C0-1): independent of `s` and of the other legs (the
    ///      real prover derives it from the seed, `derive_t`; the contract never sees how).
    function _tAud(uint256 s, uint256 j) internal view returns (uint256) {
        return uint256(keccak256(abi.encode("aud-t", s, j))) % ver.groupOrder();
    }

    /// @dev `be32(accSeq) ‖ be32(sendCounter) ‖ be32(validUntilBlock) ‖ salt(16) ‖ be32(M) ‖ be32(decoyFee) ‖ Y_f ‖ D_out ‖
    ///      C_deb ‖ (Y_tj ‖ C_out_j ‖ C_aud_j ‖ D_aud_j)_j`; `_proveMulti` appends the memo on commit-reveal.
    function _multiPayload(
        NormalZetherToken t,
        User memory from,
        User[] memory to,
        uint256[] memory vs,
        uint256 s,
        IZetherToken.AccountState memory st
    ) internal view returns (bytes memory payload) {
        bytes memory aud = _aud(t);
        bytes memory legs;
        uint256 total;
        for (uint256 j; j < to.length; ++j) {
            (bytes memory cOut,,,) = prover.ciphertexts(ver, from.y, to[j].y, aud, vs[j], s);
            (bytes memory cAud, bytes memory dAud) = prover.audCopy(ver, aud, vs[j], _tAud(s, j));
            legs = bytes.concat(legs, to[j].y, cOut, cAud, dAud);
            total += vs[j];
        }
        (, bytes memory dOut, bytes memory cDeb,) = prover.ciphertexts(ver, from.y, from.y, aud, total, s);
        payload = bytes.concat(_head(st), salt, abi.encode(to.length, decoyFee), from.y, dOut, cDeb, legs);
    }

    /// @dev Payload and proof of an unshield of `amount` to `recipient` from the acc balance `b`.
    function _proveUnshield(
        NormalZetherToken t,
        User memory from,
        uint256 amount,
        uint256 b,
        address recipient,
        ZetherTypes.UA ben,
        bytes32 binding
    ) internal view returns (bytes memory payload, bytes memory proof) {
        return _proveUnshieldTo(t, from, amount, b, bytes32(uint256(uint160(recipient))), ben, binding);
    }

    /// @dev As `_proveUnshield`, to a recipient id: a padded address or a derived UA (CTR-ZTH-0051, the same word).
    function _proveUnshieldTo(
        NormalZetherToken t,
        User memory from,
        uint256 amount,
        uint256 b,
        bytes32 recipient,
        ZetherTypes.UA ben,
        bytes32 binding
    ) internal view returns (bytes memory payload, bytes memory proof) {
        payload = _unshieldPayload(t, from);
        bytes memory statement = stm.unshieldStatement(address(t), _zBurn(payload, ben), amount, recipient, binding);
        proof = _proveU(from, statement, amount, b, ben, t);
    }

    function _proveU(
        User memory from,
        bytes memory statement,
        uint256 amount,
        uint256 b,
        ZetherTypes.UA ben,
        NormalZetherToken t
    ) internal view returns (bytes memory) {
        b = b - amount - (ZetherTypes.UA.unwrap(ben) == 0 ? 0 : t.confidentialFee()); // from here: b'
        return prover.proveBurn(
            ver, statement, ZetherProver.BurnWitness(from.x, b, 0x9abc + b, keccak256(abi.encode(b, amount)))
        );
    }

    function _unshieldPayload(NormalZetherToken t, User memory from) internal view returns (bytes memory) {
        IZetherToken.AccountState memory st = t.accountState(from.ua);
        return bytes.concat(_head(st), from.y);
    }

    /// @dev The calldata of the Zether-layer op `sel` on `tok` for an envelope with binding `b`: shield 3 to bob, else
    ///      10 from alice's acc balance `bal` (to bob, or unshielded to 0xB0C). Used to relay every listed selector once.
    function _zetherOpCall(bytes4 sel, uint256 bal, bytes32 b) internal view returns (bytes memory) {
        if (sel == IConfidentialToken.mtxShield.selector) {
            return abi.encodeCall(IConfidentialToken.mtxShield, (ZetherTypes.UA.unwrap(bob.ua), 3));
        }
        if (sel == IZetherToken.mtxRollOver.selector) {
            return abi.encodeCall(IZetherToken.mtxRollOver, (ZetherTypes.UA.unwrap(alice.ua), 1));
        }
        if (sel == IZetherToken.mtxRollOverBatch.selector) {
            ZetherTypes.UA[] memory one = new ZetherTypes.UA[](1);
            one[0] = alice.ua;
            return abi.encodeCall(IZetherToken.mtxRollOverBatch, (one));
        }
        if (sel == IZetherToken.mtxUnshield.selector) {
            (bytes memory pl, bytes memory pr) = _proveUnshield(tok, alice, 10, bal, address(0xB0C), _none(), b);
            return abi.encodeCall(
                IZetherToken.mtxUnshield, (_zBurn(pl, _none()), 10, bytes32(uint256(uint160(address(0xB0C)))), pr)
            );
        }
        if (sel == IZetherToken.mtxConfidentialTransferSingle.selector) {
            Tx memory t = _proveTransfer(tok, alice, bob, 10, bal, _none(), b);
            return abi.encodeCall(
                IZetherToken.mtxConfidentialTransferSingle,
                (_zSingle(t.payload, _none()), _namedAud(_zSingle(t.payload, _none())), audCheck, t.proof)
            );
        }
        ZetherTypes.TransferMode mode = sel == IZetherToken.mtxConfidentialTransferCompact.selector
            ? ZetherTypes.TransferMode.HASH
            : _defaultForm(tok);
        require(
            sel == IZetherToken.mtxConfidentialTransfer.selector
                || sel == IZetherToken.mtxConfidentialTransferCompact.selector,
            "not a Zether op"
        );
        return _multiCall(sel, mode, bal, b);
    }

    /// @dev The stored form of `mtxConfidentialTransfer` on `t` (CTR-ZTH-0038): BUNDLE, or HASH on a `COMMIT` token.
    function _defaultForm(NormalZetherToken t) internal view returns (ZetherTypes.TransferMode) {
        return t.disclosureMode() == ZetherTypes.DisclosureMode.COMPACT
            ? ZetherTypes.TransferMode.HASH
            : ZetherTypes.TransferMode.BUNDLE;
    }

    function _multiCall(bytes4 sel, ZetherTypes.TransferMode mode, uint256 bal, bytes32 b)
        internal
        view
        returns (bytes memory)
    {
        User[] memory to = new User[](1);
        to[0] = bob;
        uint256[] memory vs = new uint256[](1);
        vs[0] = 10;
        Tx memory u = _proveMulti(tok, alice, to, vs, bal, _none(), mode, b);
        return abi.encodeWithSelector(
            sel, _zMulti(u.payload, _none()), _namedAud(_zMulti(u.payload, _none())), audCheck, u.proof
        );
    }

    function _direct(NormalZetherToken t, Tx memory r, ZetherTypes.UA ben) internal returns (bytes32) {
        return t.mtxConfidentialTransferSingle(
            _zSingle(r.payload, ben), _namedAud(_zSingle(r.payload, ben)), audCheck, r.proof
        );
    }

    // ------------------------------------------------------------------ the auditor a payment names (ABS-0001)

    function _uaOfKey(uint256 x) internal view returns (bytes32) {
        return ZetherTypes.UA.unwrap(ZetherTypes.toUA(ZetherKeys.pub(x, bls)));
    }

    /// @dev `audUA` when the payment has the auditor's copy, 0 when it leaves it out.
    function _namedAud(IZetherToken.G1 memory cAud) private view returns (bytes32) {
        return cAud.x0 | cAud.x1 | cAud.y0 | cAud.y1 == 0 ? bytes32(0) : audUA;
    }

    function _namedAud(IZetherToken.ZetherSingle memory t) internal view returns (bytes32) {
        return _namedAud(t.cAud);
    }

    function _namedAud(IZetherToken.ZetherMulti memory t) internal view returns (bytes32) {
        return t.legs.length == 0 ? bytes32(0) : _namedAud(t.legs[0].cAud);
    }

    function _namedAud(IZetherTaxToken.ZetherTaxPay memory t) internal view returns (bytes32) {
        return _namedAud(t.net.cAud);
    }

    /// @dev The statement this ABI builds for a prover's row made before the auditor list: a direct payment naming `auditorUA`
    ///      under flag 0 has ABS-0011's tagged binding at header word 6, where such a row has 0; no other byte moves.
    function _taggedRow(bytes memory row, bytes32 auditorUA) internal pure returns (bytes memory st) {
        st = bytes.concat(row);
        if (auditorUA == 0 || _zWord(st, 5 * 32) != keccak256("ZTX_V1_DIRECT")) return st;
        assertEq(_zWord(st, 6 * 32), bytes32(0), "a direct row's binding word");
        bytes32 b = keccak256(abi.encode(keccak256("SCAAS-ZETHER-AUDITOR-V1"), auditorUA, uint8(0)));
        assembly ("memory-safe") { mstore(add(st, 224), b) }
    }

    // ------------------------------------------------------------------ the explicit parameters of a packed payload (TS-D17)

    function _zWord(bytes memory b, uint256 at) internal pure returns (bytes32 w) {
        assembly ("memory-safe") { w := mload(add(add(b, 32), at)) }
    }

    function _zPoint(bytes memory b, uint256 at) internal pure returns (IZetherToken.G1 memory) {
        return IZetherToken.G1(_zWord(b, at), _zWord(b, at + 32), _zWord(b, at + 64), _zWord(b, at + 96));
    }

    /// @dev `be32(accSeq) ‖ be32(sendCounter) ‖ be32(validUntilBlock) ‖ salt(16) ‖ Y_f ‖ Y_t ‖ C_out ‖ D_out ‖ C_deb ‖ C_aud`.
    function _zSingle(bytes memory p, ZetherTypes.UA ben) internal pure returns (IZetherToken.ZetherSingle memory) {
        return IZetherToken.ZetherSingle(
            uint64(uint256(_zWord(p, 0))),
            uint64(uint256(_zWord(p, 32))),
            uint256(_zWord(p, 64)),
            bytes16(_zWord(p, 96)),
            ZetherTypes.UA.unwrap(ben),
            _zPoint(p, 112),
            _zPoint(p, 240),
            _zPoint(p, 368),
            _zPoint(p, 496),
            _zPoint(p, 624),
            _zPoint(p, 752)
        );
    }

    /// @dev `… ‖ salt(16) ‖ be32(M) ‖ be32(decoyFee) ‖ Y_f ‖ D_out ‖ C_deb ‖ (Y_tj ‖ C_out_j ‖ C_aud_j ‖ D_aud_j)_j [‖ salt ‖ sealed]`.
    function _zMulti(bytes memory p, ZetherTypes.UA ben) internal pure returns (IZetherToken.ZetherMulti memory t) {
        (t.accSeq, t.sendCounter, t.validUntilBlock) =
        (uint64(uint256(_zWord(p, 0))), uint64(uint256(_zWord(p, 32))), uint256(_zWord(p, 64)));
        (t.salt, t.beneficiaryUA, t.decoyFee) =
        (bytes16(_zWord(p, 96)), ZetherTypes.UA.unwrap(ben), uint256(_zWord(p, 144)));
        (t.yFrom, t.dOut, t.cDeb) = (_zPoint(p, 176), _zPoint(p, 304), _zPoint(p, 432));
        uint256 m = uint256(_zWord(p, 112));
        t.legs = new IZetherToken.ZetherLeg[](m);
        for (uint256 j; j < m; ++j) {
            uint256 o = 560 + 512 * j;
            t.legs[j] =
                IZetherToken.ZetherLeg(_zPoint(p, o), _zPoint(p, o + 128), _zPoint(p, o + 256), _zPoint(p, o + 384));
        }
        uint256 end = 560 + 512 * m;
        if (p.length > end + 16) {
            t.sealedMemo = new bytes(p.length - end - 16);
            for (uint256 i; i < t.sealedMemo.length; ++i) {
                t.sealedMemo[i] = p[end + 16 + i];
            }
        }
    }

    /// @dev `be32(accSeq) ‖ be32(sendCounter) ‖ be32(validUntilBlock) ‖ Y_f`.
    function _zBurn(bytes memory p, ZetherTypes.UA ben) internal pure returns (IZetherToken.ZetherBurn memory) {
        return IZetherToken.ZetherBurn(
            uint64(uint256(_zWord(p, 0))),
            uint64(uint256(_zWord(p, 32))),
            uint256(_zWord(p, 64)),
            ZetherTypes.UA.unwrap(ben),
            _zPoint(p, 96)
        );
    }

    // ------------------------------------------------------------------ disclosure (ZetherDisclosure)

    /// @dev `verifyTransferAmount` through `ZetherDisclosure`: one outside call, so `vm.expectRevert` catches it.
    function _vta(
        NormalZetherToken t,
        bytes32 ref,
        uint256 j,
        uint256 amount,
        ITransferDisclosure.OpeningKind kind,
        bytes memory opening
    ) internal view returns (bool) {
        return dis.verifyTransferAmount(address(t), ref, j, amount, kind, opening);
    }

    /// @dev Chaum-Pedersen `log_G(K) == log_B(M − [amount]G)` with key `x` on base `base` (`D_out` for RECEIVER_X and
    ///      the single format's AUDITOR, `D_aud_j` for a multi leg's AUDITOR, `Y_tj` for SENDER_CP), leg `j` of `ref`; the
    ///      challenge carries `chainUid` (CTR-ZTH-0036).
    function _cpOpening(
        NormalZetherToken t,
        uint256 x,
        bytes32 ref,
        uint256 j,
        uint256 amount,
        ITransferDisclosure.OpeningKind kind,
        bytes memory base
    ) internal view returns (bytes memory) {
        uint256 k = uint256(keccak256(abi.encode("cp", x, ref, j, amount, kind))) % ver.groupOrder();
        bytes memory a1 = ver.g1MulBase(k);
        bytes memory a2 = ver.g1Mul(base, k);
        uint256 e = _cpChallenge(
            bytes.concat(
                abi.encodePacked("SCAAS-ZETHER-DISCLOSE-V2", block.chainid, t.chainUid(), address(t)),
                abi.encodePacked(ref, j, amount, uint8(kind))
            ),
            x,
            amount,
            base,
            a1,
            a2
        );
        return abi.encode(a1, a2, addmod(k, mulmod(e, x, ver.groupOrder()), ver.groupOrder()));
    }

    /// @dev Strong Fiat-Shamir (review C0-4): `H(pre ‖ G ‖ K ‖ B ‖ M ‖ A1 ‖ A2)`; `K = [x]G` for every kind and, for an
    ///      honest opening, `M = [amount]G + [x]B`.
    function _cpChallenge(
        bytes memory pre,
        uint256 x,
        uint256 amount,
        bytes memory base,
        bytes memory a1,
        bytes memory a2
    ) internal view returns (uint256) {
        pre = bytes.concat(pre, ver.g1MulBase(1), ver.g1MulBase(x), base);
        pre = bytes.concat(pre, ver.g1Add(ver.g1MulBase(amount), ver.g1Mul(base, x)));
        return ZetherTranscript.hashToScalar(keccak256(bytes.concat(pre, a1, a2)), ver.groupOrder());
    }

    /// @dev `executeMetaTransaction`'s binding (CTR-ZTH-0006: `SCAAS-ZETHER-ENVELOPE-V1` over the address `MetaTransaction`),
    ///      as a client computes it: the token has no view of it since ua-mtx-merge T4 (R35; its `envelopeBinding` is
    ///      the UA one of the merged entries).
    function _addrBinding(NormalZetherToken t, MetaTxLib.MetaTransaction memory m) internal view returns (bytes32) {
        (address r, address f) = MetaTxLib.canon(m);
        return keccak256(
            bytes.concat(
                abi.encode(
                    keccak256("SCAAS-ZETHER-ENVELOPE-V1"), block.chainid, t.chainUid(), address(t), m.from, m.batch
                ),
                abi.encode(m.nonce, m.validUntil, m.mode, r, m.fee, f)
            )
        );
    }

    /// PFS-0008: credit `seq` of `u` is no shield's.
    function _noShield(address t, ZetherTypes.UA u, uint64 seq) internal view {
        (bytes32 from, uint64 v, uint64 blk) = NormalZetherToken(t).shieldAt(u, seq);
        assertEq(uint256(from) | v | blk, 0, "no shield's record");
    }

    function _none() internal pure returns (ZetherTypes.UA) {
        return ZetherTypes.UA.wrap(bytes32(0));
    }

    /// @dev `entryRef` (CTR-ZTH-0036) of `from`'s debit number `counter`.
    function _ref(NormalZetherToken t, User memory from, uint256 counter) internal view returns (bytes32) {
        return keccak256(
            abi.encode(keccak256("SCAAS-ZETHER-ENTRY-V1"), block.chainid, t.chainUid(), address(t), from.ua, counter)
        );
    }

    // ------------------------------------------------------------------ test-side decryption

    /// @dev `[b]G = C − [x]D`, `b` found in `[0, max]` by a linear scan (small test numbers).
    function _decrypt(bytes memory c, bytes memory d, uint256 x, uint256 max) internal view returns (uint256) {
        bytes memory m = ver.g1Sub(c, ver.g1Mul(d, x));
        bytes memory g = ver.g1MulBase(1);
        bytes memory acc = ver.identity();
        for (uint256 b; b <= max; ++b) {
            if (keccak256(acc) == keccak256(m)) return b;
            acc = ver.g1Add(acc, g);
        }
        revert("decrypt: out of range");
    }

    /// @dev check_balance: `[b]G == C − [x]D`, one point comparison, any balance.
    function _holds(NormalZetherToken t, User memory u, uint256 b, bool acc) internal view returns (bool) {
        IZetherToken.AccountState memory s = t.accountState(u.ua);
        (bytes memory c, bytes memory d) = acc ? (s.accC, s.accD) : (s.pendingC, s.pendingD);
        return keccak256(ver.g1Sub(c, ver.g1Mul(d, u.x))) == keccak256(ver.g1MulBase(b));
    }

    function _balances(NormalZetherToken t, User memory u, uint256 max)
        internal
        view
        returns (uint256 acc, uint256 pend)
    {
        IZetherToken.AccountState memory s = t.accountState(u.ua);
        acc = _decrypt(s.accC, s.accD, u.x, max);
        pend = _decrypt(s.pendingC, s.pendingD, u.x, max);
    }

    /// @dev Conservation: Σ plaintext balances (acc + pending, each decrypted with its owner's key) == totalShielded,
    ///      and the public units the fixture created == `totalSupply + totalShielded·SCALE` (shield burns them, unshield
    ///      mints them back).
    function _assertConservation(NormalZetherToken t, uint256 max) internal view virtual {
        User[3] memory us = [alice, bob, carol];
        uint256 sum;
        for (uint256 i; i < 3; ++i) {
            (uint256 a, uint256 p) = _balances(t, us[i], max);
            sum += a + p;
        }
        assertEq(sum, t.totalShielded(), "sum of plaintext balances == totalShielded");
        assertEq(t.totalSupply(), minted[address(t)], "totalSupply == created (D19: no burn)");
        assertEq(
            t.balanceOf(SHIELD_POOL_), t.totalShielded() * SCALE, "balanceOf(SHIELD_POOL) == totalShielded x scale"
        );
    }
}

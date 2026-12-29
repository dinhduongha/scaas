// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IOpenFactory} from "../../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../../src/factory/IFactoryToken.sol";
import {GovernanceBits} from "../../../../src/governance/GovernanceBits.sol";
import {GovernanceRouter} from "../../../../src/governance/GovernanceRouter.sol";
import {MetaTxLib} from "../../../../src/common/MetaTxLib.sol";
import {IUARegistry} from "../../../../src/ua/IUARegistry.sol";
import {NormalZetherToken} from "../../../../src/zether/NormalZetherToken.sol";
import {WrappedZetherToken} from "../../../../src/zether/WrappedZetherToken.sol";
import {NormalZetherRegulatedToken} from "../../../../src/regulated/NormalZetherRegulatedToken.sol";
import {WrappedZetherRegulatedToken} from "../../../../src/regulated/WrappedZetherRegulatedToken.sol";
import {ZetherDisclosure} from "../../../../src/zether/ZetherDisclosure.sol";
import {ZetherTypes} from "../../../../src/zether/ZetherTypes.sol";
import {ZetherStatements} from "../../../../src/zether/ZetherStatements.sol";
import {Catalogue, regArgs} from "../../../helpers/Catalogue.sol";
import {EnvKit} from "../../../helpers/EnvKit.sol";
import {MockERC20} from "../../../helpers/Mocks.sol";
import {nid} from "../../../helpers/Ids.sol";
import {ZetherFixture, ZUID} from "../../helpers/ZetherFixture.sol";
import {ZetherVerifiers} from "../../helpers/ZetherVerifiers.sol";
import {ZetherProver} from "../../helpers/ZetherProver.sol";
import {PoolKeySetTwin, PoolProbeTwin, PoolVerifierTwin} from "./PoolVerifierTwin.sol";

/// FORGE-ONLY: a precompile whose every call fails (a probe's must-succeed call that fails at any gas).
contract FailingPrecompile {
    fallback() external {
        revert();
    }
}

/// FORGE-ONLY (zether-pool L2 Task 14): the Zether stack with a `GovernanceRouter` the factory names (`mtxCreateToken`),
/// and releases of the four Zether kinds over the five-dependency env, the fifth a pool verifier set over the test keys:
/// `SET_NONE` four dependencies (the shared env), `SET_OK` the set on the chain's precompiles, `SET_FALSE` a set whose
/// probe answers `false` (G1ADD an empty account), `SET_FAILS` one whose probe call fails (G1ADD reverts),
/// `SET_STARVED` one whose `probeGas()` no call can supply, `SET_BAD_KEY` one whose pinned digest of circuit 18 is not
/// its key's. Release `version` of a kind is `set + 1` (kind 2's version 1 is `_stack`'s shared release). UNAUDITED.
abstract contract PoolFixture is ZetherFixture {
    uint8 internal constant SET_NONE = 0;
    uint8 internal constant SET_OK = 1;
    uint8 internal constant SET_FALSE = 2;
    uint8 internal constant SET_FAILS = 3;
    uint8 internal constant SET_STARVED = 4;
    uint8 internal constant SET_BAD_KEY = 5;

    GovernanceRouter internal router;
    MockERC20 internal leg;
    address[6] internal sets;
    mapping(uint8 => mapping(uint8 => bool)) internal released;
    uint256 internal signerKey = 0x51617E;
    bytes32 internal signer;

    /// `_stack` with a router the factory names (EnvKit's `nextCreate`, as `GovRouterCreate.t.sol`), kinds 10 and 11
    /// enabled, the users registered.
    function _poolStack() internal {
        (ver, burnVer) = ZetherVerifiers.deploy();
        dis = new ZetherDisclosure();
        reg = _uaRegistry();
        router = new GovernanceRouter(ZUID, address(reg), address(0), false, EnvKit.nextCreate(2));
        factory = EnvKit.factory(registrar, ZUID, notice, address(router));
        stm = new ZetherStatements();
        prover = new ZetherProver();
        normalImpl = NormalZetherToken(
            Catalogue.release(
                factory, IOpenFactory.TokenKind.NORMAL_ZETHER, 1, _zenv(), type(NormalZetherToken).creationCode
            )
        );
        released[2][SET_NONE] = true;
        vm.startPrank(registrar);
        for (uint8 k = 2; k <= 11; k += k == 3 ? 7 : 1) {
            factory.setTokenKindEnabled(IOpenFactory.TokenKind(k), true, EnvKit.uidOf(address(factory)));
        }
        vm.stopPrank();
        leg = new MockERC20("USD", "USD", 6);
        signer = nid(vm.addr(signerKey));
        _users();
    }

    /// The pool verifier set `s` (deployed once).
    function _set(uint8 s) internal returns (address a) {
        a = sets[s];
        if (a != address(0) || s == SET_NONE) return a;
        if (s == SET_OK) a = address(new PoolVerifierTwin(address(0x0b), address(0x0c), address(0x0f)));
        if (s == SET_FALSE) a = address(new PoolVerifierTwin(address(0xE0E0), address(0x0c), address(0x0f)));
        if (s == SET_FAILS) {
            a = address(new PoolVerifierTwin(address(new FailingPrecompile()), address(0x0c), address(0x0f)));
        }
        if (s == SET_STARVED) a = address(new PoolProbeTwin(address(0x0b), address(0x0c), address(0x0f), 1 << 40));
        if (s == SET_BAD_KEY) {
            PoolKeySetTwin t = new PoolKeySetTwin();
            t.pin(18, keccak256("not the key"));
            a = address(t);
        }
        sets[s] = a;
    }

    /// The release env over set `s`: `_zenv()`, with `s` as the fifth dependency unless `SET_NONE`.
    function _penv(uint8 s) internal returns (IFactoryToken.Env memory e) {
        e = _zenv();
        if (s == SET_NONE) return e;
        address[] memory d = new address[](5);
        for (uint256 i; i < 4; ++i) {
            d[i] = e.deps[i];
        }
        d[4] = _set(s);
        e.deps = d;
    }

    /// Release `s + 1` of kind `k` over set `s` (once).
    function _release(uint8 k, uint8 s) internal returns (uint64 version) {
        version = s + 1;
        if (released[k][s]) return version;
        released[k][s] = true;
        bytes memory code = k == 2
            ? type(NormalZetherToken).creationCode
            : k == 3
                ? type(WrappedZetherToken).creationCode
                : k == 10
                    ? type(NormalZetherRegulatedToken).creationCode
                    : type(WrappedZetherRegulatedToken).creationCode;
        Catalogue.release(factory, IOpenFactory.TokenKind(k), version, _penv(s), code, k >= 8 ? regArgs() : bytes(""));
    }

    /// The token config of kind `k` (`_cfg`; one leg `leg` on the wrapped kinds) with pool field `z`.
    function _pcfg(uint8 k, bool auditor, IFactoryToken.ZetherPoolConfig memory z)
        internal
        view
        returns (IFactoryToken.TokenConfig memory c)
    {
        c = _cfg(auditor, uint256(1) << 40);
        if (k == 3 || k == 11) {
            c.features = 1 << GovernanceBits.PAYABLE;
            (c.lockedFeatures, c.roles.minter) = (0, 0);
            c.legs = new IFactoryToken.Leg[](1);
            c.legs[0] = IFactoryToken.Leg(address(leg), 1, 1);
        }
        c.conf.zetherPool = z;
    }

    function _zp(uint8 mode) internal pure returns (IFactoryToken.ZetherPoolConfig memory z) {
        z.mode = mode;
    }

    /// The digest `signer` signs for `mtxCreateToken` (`GovRouterCreate.t.sol`'s), fee 0.
    function _createDigest(MetaTxLib.UAEnvelope memory e, uint8 k, uint64 version, bytes memory initArgs, bytes32 salt)
        internal
        view
        returns (bytes32)
    {
        bytes32 th = keccak256(
            "UACreateToken(bytes32 from,address target,uint8 kind,uint64 version,bytes32 initHash,bytes32 salt,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
        );
        bytes32 h = keccak256(
            bytes.concat(
                abi.encode(th, e.from, address(factory)),
                abi.encode(k, version, keccak256(initArgs), salt),
                abi.encode(e.batch, e.nonce, e.validUntil, e.mode, address(0), e.fee, address(0))
            )
        );
        (, string memory name, string memory v, uint256 chainId, address verifying, bytes32 dsalt,) =
            router.eip712Domain();
        bytes32 domain = keccak256(
            abi.encode(
                keccak256(
                    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)"
                ),
                keccak256(bytes(name)),
                keccak256(bytes(v)),
                chainId,
                verifying,
                dsalt
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domain, h));
    }

    /// The signed call of `mtxCreateToken` for kind `k`, release `version`, as the relayer sends it.
    function _relayedCall(uint8 k, uint64 version, bytes memory initArgs, bytes32 salt)
        internal
        view
        returns (bytes memory)
    {
        MetaTxLib.UAEnvelope memory e = MetaTxLib.UAEnvelope(
            signer, 0, router.mtxNonce(signer, 0), block.timestamp + 1 hours, 0, address(0), 0, address(0)
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerKey, _createDigest(e, k, version, initArgs, salt));
        IUARegistry.UASig memory a;
        a.signature = abi.encodePacked(r, s, v);
        return abi.encodeCall(
            router.mtxCreateToken, (e, address(factory), IOpenFactory.TokenKind(k), version, initArgs, salt, a)
        );
    }

    // ------------------------------------------------------------------ ABS-0009: the shared auditor alone

    uint256 private constant ZETHER_NS = 0xd1eef6cbeb7b383e0a92b3cb723053d5c39c76707d89da6b14ff91b83198ce00;
    uint32 private constant ASSIGNED_GROUP = 7;
    /// A list auditor that is nobody's shared one.
    bytes32 internal constant LISTED = bytes32(uint256(0xAD17));

    /// Every UA of `uas` has `LISTED` for its own auditor and for its group's, and `LISTED` is in force. Written to the slots:
    /// the rows' tokens are bound by their proofs, most without bit 32.
    function _assignAll(address t, bytes32[] memory uas) internal {
        vm.store(t, _zslot(LISTED, 20), bytes32(uint256(1))); // enabled, eta 0
        vm.store(t, _zslot(bytes32(uint256(ASSIGNED_GROUP)), 23), LISTED);
        for (uint256 i; i < uas.length; ++i) {
            vm.store(t, _zslot(uas[i], 21), LISTED);
            vm.store(t, _zslot(uas[i], 22), bytes32(uint256(ASSIGNED_GROUP)));
        }
        for (uint256 i; i < uas.length; ++i) {
            (uint8 level, bytes32 a) = NormalZetherToken(t).auditorOf(uas[i]);
            assertTrue(level == 2 && a == LISTED, "the control: the assignment stands");
        }
    }

    /// Since `vm.record()` no word of the list (`LISTED`'s and the shared auditor's) or of an assignment of `uas` was read.
    function _noListRead(address t, bytes32[] memory uas) internal {
        (bytes32[] memory reads,) = vm.accesses(t);
        assertGt(reads.length, 0, "recorded");
        bytes memory key = NormalZetherToken(t).auditorKey();
        bytes32 shared = key.length == 0 ? bytes32(0) : ZetherTypes.UA.unwrap(ZetherTypes.toUA(key));
        for (uint256 i; i < reads.length; ++i) {
            bool hit = reads[i] == _zslot(LISTED, 20) || reads[i] == _zslot(shared, 20)
                || reads[i] == _zslot(bytes32(uint256(ASSIGNED_GROUP)), 23);
            for (uint256 j; j < uas.length; ++j) {
                hit = hit || reads[i] == _zslot(uas[j], 21) || reads[i] == _zslot(uas[j], 22);
            }
            assertFalse(hit, "a list or assignment word read");
        }
    }

    function _zslot(bytes32 key, uint256 field) private pure returns (bytes32) {
        return keccak256(abi.encode(key, ZETHER_NS + field));
    }
}

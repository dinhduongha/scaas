// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {IUAPopVerifier} from "../../src/ua/IUAVerifier.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {UARegistry} from "../../src/ua/UARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {PqzSafety} from "../../src/pqz/PqzSafety.sol";
import {UACall} from "./UACall.sol";

/// Stand-in verifier: the "signature" over (keyData, message) is `keccak256(abi.encode(keyData, message))`, so the
/// registry's message construction (kind tag, purpose, PoP digest, member digest) is what the tests exercise.
/// Modes for T-AUTH-4: 1 revert, 2 short return (31 bytes), 3 long return (64 bytes), 4 returns 2, 5 runs out of gas.
/// `burn` gas is spent before answering (gas measurements, starvation).
contract MockVerifier is IUAPopVerifier {
    uint8 public immutable mode;
    uint256 public immutable burn;

    constructor(uint8 mode_, uint256 burn_) {
        (mode, burn) = (mode_, burn_);
    }

    function verify(bytes calldata keyData, bytes32 message, bytes calldata sig) public view returns (bool) {
        uint256 start = gasleft();
        while (start - gasleft() < burn) {}
        uint8 m = mode;
        if (m == 1) revert("mock");
        if (m == 2) {
            assembly {
                mstore(0, 1)
                return(0, 31)
            }
        }
        if (m == 3) {
            assembly {
                mstore(0, 1)
                mstore(32, 0)
                return(0, 64)
            }
        }
        if (m == 4) {
            assembly {
                mstore(0, 2)
                return(0, 32)
            }
        }
        if (m == 5) {
            assembly {
                for {} 1 {} {}
            }
        }
        return sig.length == 32 && bytes32(sig) == keccak256(abi.encode(keyData, message));
    }

    function verifyPop(bytes calldata keyData, bytes32 message, bytes calldata sig) external view returns (bool) {
        return verify(keyData, message, sig);
    }
}

/// ERC-1271 wallet. Modes: 0 ECDSA by `owner` over the hash, 1 wrong magic, 2 revert, 3 out of gas, 4 ERC-7739-style:
/// rebuilds the hash from the registry's `eip712Domain()` (incl. salt) and the `UAAuth` struct carried in the
/// signature before checking the owner's ECDSA over it.
contract MockWallet {
    address public immutable owner;
    uint8 public immutable mode;
    uint256 public immutable burn;
    address public immutable registry;

    constructor(address owner_, uint8 mode_, uint256 burn_, address registry_) {
        (owner, mode, burn, registry) = (owner_, mode_, burn_, registry_);
    }

    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4) {
        uint256 start = gasleft();
        while (start - gasleft() < burn) {}
        uint8 m = mode;
        if (m == 1) return 0xdeadbeef;
        if (m == 2) revert("wallet");
        if (m == 3) {
            assembly {
                for {} 1 {} {}
            }
        }
        if (m == 4) {
            (bytes32 purpose, bytes32 digest, bytes memory ecdsa) = abi.decode(sig, (bytes32, bytes32, bytes));
            (, string memory name, string memory version, uint256 chainId, address vc, bytes32 salt,) =
                IUARegistry(registry).eip712Domain();
            bytes32 ds = keccak256(
                abi.encode(
                    UAKinds.DOMAIN_TYPEHASH, keccak256(bytes(name)), keccak256(bytes(version)), chainId, vc, salt
                )
            );
            bytes32 rebuilt = UAKinds.uaAuthDigest(ds, bytes32(uint256(uint160(address(this)))), purpose, digest);
            return rebuilt == hash && ECDSA.recover(rebuilt, ecdsa) == owner ? bytes4(0x1626ba7e) : bytes4(0xffffffff);
        }
        (address rec, ECDSA.RecoverError err,) = ECDSA.tryRecover(hash, sig);
        return err == ECDSA.RecoverError.NoError && rec == owner ? bytes4(0x1626ba7e) : bytes4(0xffffffff);
    }
}

/// gen-1 stand-in that claims one keyHash (T-REG-4 `UAKeyInUse` across generations, which a real gen 1 cannot reach
/// once the constructor's group rule holds).
contract MockPredecessor {
    bytes32 public immutable chainUid;
    bytes32 public immutable claimedKeyHash;
    bytes32 public immutable claimedOwner;

    constructor(bytes32 chainUid_, bytes32 kh, bytes32 owner_) {
        (chainUid, claimedKeyHash, claimedOwner) = (chainUid_, kh, owner_);
    }

    function generation() external pure returns (uint8) {
        return 1;
    }

    function predecessor() external pure returns (address) {}

    /// The line's view (spec 2026-11-19-registry-verify-only-kinds §11.1): this stand-in enables no kind.
    function kindHome(uint16) external pure returns (address) {}

    /// The rest of the line's views a successor probes (§11.3, W3): this stand-in holds nothing.
    function holderOf(bytes32) external view virtual returns (address, uint16, address) {}
    function verifierOf(uint16) external pure returns (address) {}
    function verifyOnly(uint16) external pure returns (bool) {}
    function pqzHomeOf(bytes32) external pure returns (address) {}
    function expandedKeyOf(bytes32) external pure returns (address[3] memory) {}

    function txGasCap() external pure returns (uint64) {
        return 1 << 24;
    }

    function hederaNative() external pure returns (bool) {
        return false;
    }

    function kindEnabled(uint16) external pure returns (bool) {
        return false;
    }

    function kindOf(bytes32) external pure returns (uint16) {
        return 0;
    }

    function keyOwner(bytes32 kh) external view returns (bytes32) {
        return kh == claimedKeyHash ? claimedOwner : bytes32(0);
    }

    /// A UA-8 view: gen 2's constructor probes it (review n3).
    function checkedOf(bytes32) external pure returns (uint8, uint8, uint8) {}

    /// Gen 2's constructor probes it too: the `InnerSig` ABI.
    function memberSigHashOf(bytes32, uint256) external pure returns (bytes32) {}

    /// And CTR-UA-0044's current-structure words.
    function msigStateOf(bytes32) external pure returns (uint64, uint256, uint256) {}

    /// And CTR-UA-0074's structure by version.
    function msigAt(bytes32, uint64) external pure returns (IUARegistry.MsigStructure memory s, uint256) {}

    /// And CTR-UA-0078's two list lengths.
    function pqzRotationCount() external pure returns (uint256) {}
    function pqzScopedRotationCount(address) external pure returns (uint256) {}
}

abstract contract UARegistryBase is Test {
    uint64 internal constant BUDGET = 12_000_000;
    address internal constant REG_A = 0x5Ca0000000000000000000000000000000000001;
    bytes32 internal constant DIGEST = keccak256("scaas.ua.test.digest");

    /// What `_deploy` deploys; a suite may point it at another artifact for one run of a scenario.
    string internal registryArtifact = "UARegistry.sol:UARegistry";
    /// The `txGasCap` (owner X1) `_deploy` builds with: a chain under EIP-7825 unless a test sets another.
    uint64 internal txCap = 1 << 24;
    bytes32 internal chainUidA;
    MockVerifier internal mock;
    UARegistry internal reg;
    bytes[8] internal keys; // kinds.json valid[0..7] = kinds 0x0100..0x0107
    uint16[8] internal KINDS = [0x0100, 0x0101, 0x0102, 0x0103, 0x0104, 0x0105, 0x0106, 0x0107];

    struct Member {
        uint16 kind;
        bytes32 id;
        uint16 weight;
    }

    /// Owner 2026-11-03: the bytes of the `msig` `ua`'s slot `index` on `from`, from its `UAMemberSig` among `logs` (what the node keeps and
    /// serves), checked against `from`'s `memberSigHashOf`. A failed check when no such event is there.
    function _acceptedSig(Vm.Log[] memory logs, UARegistry from, bytes32 ua, uint16 index)
        internal
        view
        returns (bytes memory sig)
    {
        bool found;
        for (uint256 i; i < logs.length; ++i) {
            Vm.Log memory l = logs[i];
            if (l.emitter != address(from) || l.topics[0] != IUARegistry.UAMemberSig.selector || l.topics[1] != ua) {
                continue;
            }
            (uint16 at,, bytes memory b) = abi.decode(l.data, (uint16, bytes32, bytes));
            if (at == index) (sig, found) = (b, true);
        }
        assertTrue(found, "a member signature event");
        assertEq(keccak256(sig), from.memberSigHashOf(ua, index), "the event's bytes hash to the kept hash");
    }

    /// Owner 2026-11-03: the `pop` of the `msig` `ua` on `from` rebuilt from its `PURPOSE_POP_V2` `UAMemberSig` among `logs`, in `index`
    /// order, each slot checked against `memberSigHashOf` and the whole against `popOf` (its 32-byte hash). What a copy registers.
    function _popFromLogs(Vm.Log[] memory logs, UARegistry from, bytes32 ua) internal view returns (bytes memory pop) {
        IUARegistry.MsigMember[] memory m = from.msigOf(ua).members;
        IUARegistry.MemberSig[] memory s = new IUARegistry.MemberSig[](m.length);
        uint256 n;
        for (uint256 i; i < logs.length; ++i) {
            Vm.Log memory l = logs[i];
            if (l.emitter != address(from) || l.topics[0] != IUARegistry.UAMemberSig.selector || l.topics[1] != ua) {
                continue;
            }
            (uint16 at, bytes32 purpose, bytes memory b) = abi.decode(l.data, (uint16, bytes32, bytes));
            if (purpose != UAKinds.PURPOSE_POP_V2) continue;
            assertTrue(n == 0 || at > s[n - 1].index, "in index order");
            assertEq(l.topics[2], m[at].id, "the member topic: the slot's id");
            assertEq(keccak256(b), from.memberSigHashOf(ua, at), "slot hash");
            s[n++] = m[at].kind == UAKinds.MSIG
                ? IUARegistry.MemberSig(at, abi.decode(b, (IUARegistry.InnerSig[])), "")
                : IUARegistry.MemberSig(at, new IUARegistry.InnerSig[](0), b);
        }
        IUARegistry.MemberSig[] memory t = new IUARegistry.MemberSig[](n);
        for (uint256 i; i < n; ++i) {
            t[i] = s[i];
        }
        pop = n == 0 ? bytes("") : abi.encode(t);
        assertEq(n == 0 ? bytes("") : abi.encodePacked(keccak256(pop)), from.popOf(ua), "popOf: the whole pop's hash");
    }

    /// The chain's `SmartKeyAccount` implementation the fixture's token envs and router name (0 = none, this fixture's own
    /// setting); the SDK gas harness (`test/gas/SdkGasDeploy.sol`, G4) names the one a real deploy names.
    function _fixtureSka() internal view virtual returns (address) {}

    function setUp() public virtual {
        // `UA_REGISTRY_ARTIFACT=UARegistryPreSplit.sol:UARegistryPreSplit` runs a suite's `_deploy`s on the pre-split source
        registryArtifact = vm.envOr("UA_REGISTRY_ARTIFACT", registryArtifact);
        chainUidA = vm.parseJsonBytes32(_structures(), ".contexts.A.chainUid");
        string memory j = _kindsJson();
        for (uint256 i; i < 8; ++i) {
            keys[i] = vm.parseJsonBytes(j, string.concat(".valid[", vm.toString(i), "].keyData"));
        }
        vm.chainId(31337);
        mock = new MockVerifier(0, 0);
        _pqzIdOf(address(mock));
        reg = _deploy(REG_A, chainUidA, address(0), false, BUDGET, address(0), true, _cfgs(address(mock)));
    }

    /// CTR-UA-0043 (core-l0 CPZ-5): a `0x0142` stand-in answers `PROOF_SYSTEM_ID()` with the build's PQZL id, as the registry's
    /// constructor requires (a mocked call: the stand-in's code, and so its gas, is unchanged). Read through `PqzSafety`: the
    /// answer equals the id the registry compares at every set, so a test is not made set-sensitive by this alone.
    function _pqzIdOf(address v) internal returns (address) {
        vm.mockCall(v, abi.encodeWithSignature("PROOF_SYSTEM_ID()"), abi.encode(PqzSafety.PQZL_ID));
        return v;
    }

    // ----- vectors -----

    function _kindsJson() internal view returns (string memory) {
        return vm.readFile("../vectors/ua/kinds.json");
    }

    function _structures() internal view returns (string memory) {
        return vm.readFile("../vectors/ua/structures.json");
    }

    /// kinds.json `valid[i]` holds the kinds 0x0100..0x0107 in order.
    function _key(uint16 kind) internal view returns (bytes memory) {
        return keys[kind - 0x0100];
    }

    // ----- deployment -----

    /// The gen-1 default caps (controller ruling 2026-10-12; ed25519, UA-2b: the measured worst 170,286 frame gas
    /// + ~23 %, `UAGas.t.sol` `test_T_GAS_ed25519`; mock verifiers stay far below them).
    function _cap(uint16 kind) internal pure returns (uint64) {
        if (kind == 0x0100 || kind == 0x0101) return 400_000;
        if (kind == 0x0102) return 210_000;
        if (kind == 0x0105) return 70_000;
        if (kind == 0x0106) return 200_000;
        if (kind == 0x0107) return 345_000;
        return 50_000;
    }

    function _cfgs(address v) internal view returns (UARegistry.KindConfig[] memory c) {
        c = new UARegistry.KindConfig[](KINDS.length);
        for (uint256 i; i < KINDS.length; ++i) {
            c[i] = UARegistry.KindConfig(KINDS[i], v, _cap(KINDS[i]), false, 0);
        }
    }

    function _deploy(
        address where,
        bytes32 uid,
        address pred,
        bool hedera,
        uint64 budget,
        address ska,
        bool msig,
        UARegistry.KindConfig[] memory cfgs
    ) internal returns (UARegistry) {
        deployCodeTo(registryArtifact, abi.encode(uid, pred, hedera, budget, txCap, ska, msig, cfgs), where);
        return UARegistry(where);
    }

    // ----- signatures -----

    function _sig(bytes memory keyData, bytes32 message) internal pure returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encode(keyData, message)));
    }

    /// No attributes (UA-8 `UAAttrs`: empty / 0 = absent).
    function _none() internal pure returns (IUARegistry.UAAttrs memory) {}

    /// The UA-8 registration digest (portable, no chain context; typed-signing TS-D1): typed `UARegistration{
    /// UAPortableRecord{ua, kind, pqzKeyHash, kem}, pqzPopHash}` of `a` (the zero KEM record without one).
    function _regDigest(bytes32 ua, uint16 kind, IUARegistry.UAAttrs memory a) internal pure returns (bytes32) {
        bytes32 h = a.pqzKey.length == 0 ? bytes32(0) : UAKinds.keyHashOf(UAKinds.PQZ_MLWE, a.pqzKey);
        bytes32 k = a.kemPkHash != 0
            ? UAKinds.kemRecordHash(ua, 0, a.kem.scheme, a.kemPkHash)
            : UAKinds.kemRecordHash(ua, 0, UAKinds.kemPk(a.kem));
        return UAKinds.registrationDigest(ua, kind, h, k, a.pqzPopHash);
    }

    /// The registration digest of a UA without attributes (`_regDigest(ua, kind, _none())`).
    function _regDigest(bytes32 ua, uint16 kind) internal pure returns (bytes32) {
        return _regDigest(ua, kind, _none());
    }

    /// The stand-in PoP of `keyData` (no attributes) on any registry: the same bytes everywhere (UA-8 P1).
    function _pop(UARegistry r, uint16 kind, bytes memory keyData) internal pure returns (bytes memory) {
        return _pop(r, kind, keyData, _none());
    }

    function _pop(UARegistry r, uint16 kind, bytes memory keyData, IUARegistry.UAAttrs memory a)
        internal
        pure
        returns (bytes memory)
    {
        bytes32 ua = UAKinds.uaOf(kind, keyData);
        r; // the PoP has no registry context (UA-8 P1); the parameter keeps the call sites
        return _sig(keyData, UAKinds.uaMessage(kind, UAKinds.PURPOSE_POP_V2, _regDigest(ua, kind, a)));
    }

    function _register(UARegistry r, uint16 kind, bytes memory keyData) internal returns (bytes32) {
        return UACall.register(r, kind, keyData, _none(), _pop(r, kind, keyData), "");
    }

    /// The UA-8 `register` with every argument.
    function _register(
        UARegistry r,
        uint16 kind,
        bytes memory keyData,
        IUARegistry.UAAttrs memory attrs,
        bytes memory pop,
        bytes memory pqzPop
    ) internal returns (bytes32) {
        return UACall.register(r, kind, keyData, attrs, pop, pqzPop);
    }

    /// The PoP is computed first: `vm.expectRevert` applies to the next external call.
    function _registerReverts(UARegistry r, uint16 kind, bytes memory keyData, bytes memory err) internal {
        bytes memory pop = _pop(r, kind, keyData);
        vm.expectRevert(err);
        UACall.register(r, kind, keyData, _none(), pop, "");
    }

    function _auth(UARegistry r, uint16 kind, bytes memory keyData, bytes32 purpose, bytes32 digest)
        internal
        view
        returns (bytes memory)
    {
        return abi.encode(keyData, _sig(keyData, r.uaMessage(kind, purpose, digest)));
    }

    /// `requireAuthorized` with a pre-R1 `bytes auth` (`UACall.auth`); a frame of its own (stack room for the callers).
    function _req(UARegistry r, bytes32 ua, bytes32 purpose, bytes32 digest, bytes memory auth) internal view {
        r.requireAuthorized(ua, purpose, digest, UACall.auth(ua, auth));
    }

    /// The calldata of `_req`'s call.
    function _reqCall(bytes32 ua, bytes32 purpose, bytes32 digest, bytes memory auth)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodeCall(IUARegistry.requireAuthorized, (ua, purpose, digest, UACall.auth(ua, auth)));
    }

    function _pad(address a) internal pure returns (bytes32) {
        return bytes32(uint256(uint160(a)));
    }

    function _ecdsa(uint256 pk, bytes32 h) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r_, bytes32 s) = vm.sign(pk, h);
        return abi.encodePacked(r_, s, v);
    }

    function _nativeSig(UARegistry r, uint256 pk, bytes32 purpose, bytes32 digest)
        internal
        view
        returns (bytes memory)
    {
        return _ecdsa(pk, r.uaAuthDigest(_pad(vm.addr(pk)), purpose, digest));
    }

    // ----- msig -----

    /// `u16 threshold ‖ u16 count ‖ count × (u16 kind ‖ bytes32 id ‖ u16 weight)`, members sorted by id here.
    function _msigKey(uint16 threshold, Member[] memory m) internal pure returns (bytes memory d) {
        for (uint256 i = 1; i < m.length; ++i) {
            for (uint256 j = i; j > 0 && m[j - 1].id > m[j].id; --j) {
                (m[j - 1], m[j]) = (m[j], m[j - 1]);
            }
        }
        d = abi.encodePacked(threshold, uint16(m.length));
        for (uint256 i; i < m.length; ++i) {
            d = abi.encodePacked(d, m[i].kind, m[i].id, m[i].weight);
        }
    }

    /// Index of member `id` in msig key data `d`.
    function _indexOf(bytes memory d, bytes32 id) internal pure returns (uint16) {
        uint256 count = uint16(bytes2(abi.encodePacked(d[2], d[3])));
        for (uint256 i; i < count; ++i) {
            bytes32 w;
            assembly ("memory-safe") {
                w := mload(add(add(d, 34), add(4, mul(36, i))))
            }
            if (w == id) return uint16(i);
        }
        revert("member");
    }

    function _memberDigest(bytes32 ua, bytes32 purpose, bytes32 digest) internal pure returns (bytes32) {
        return UAKinds.memberDigest(ua, UAKinds.uaMessage(UAKinds.MSIG, purpose, digest));
    }

    function _msigAuth(bytes memory d, IUARegistry.MemberSig[] memory sigs) internal pure returns (bytes memory) {
        return abi.encode(d, abi.encode(sigs));
    }

    // ----- acceptance (CTR-UA-0037) -----

    /// Every slot of `d` accepted with `sig`, for members that answer anything (accept-all and burn-all verifiers and wallets).
    function _acceptWith(UARegistry r, bytes memory d, bytes memory sig) internal {
        uint256 count = uint16(bytes2(abi.encodePacked(d[2], d[3])));
        bytes32 ua = UAKinds.uaOf(UAKinds.MSIG, d);
        for (uint256 i; i < count; ++i) {
            r.acceptMembership(ua, IUARegistry.MemberSig(uint16(i), new IUARegistry.InnerSig[](0), sig));
        }
    }

    /// What a derived member signs under `member` to accept its slot.
    function _membershipMd(bytes32 ua, bytes32 member) internal pure returns (bytes32) {
        return _memberDigest(ua, UAKinds.PURPOSE_MEMBERSHIP, UAKinds.membershipDigest(ua, member));
    }

    /// The acceptance of the EOA of `pk` in the structure `d`.
    function _acceptEoaSig(bytes memory d, uint256 pk) internal pure returns (IUARegistry.MemberSig memory) {
        (bytes32 ua, bytes32 id) = (UAKinds.uaOf(UAKinds.MSIG, d), _pad(vm.addr(pk)));
        return IUARegistry.MemberSig(
            _indexOf(d, id), new IUARegistry.InnerSig[](0), _ecdsa(pk, UAKinds.membershipDigest(ua, id))
        );
    }

    /// The acceptance of the registered `key` of `kind` in the structure `d` (the stand-in verifier's signature).
    function _acceptKeySig(bytes memory d, uint16 kind, bytes memory key)
        internal
        pure
        returns (IUARegistry.MemberSig memory)
    {
        (bytes32 ua, bytes32 id) = (UAKinds.uaOf(UAKinds.MSIG, d), UAKinds.uaOf(kind, key));
        return IUARegistry.MemberSig(
            _indexOf(d, id),
            new IUARegistry.InnerSig[](0),
            _sig(key, UAKinds.uaMessage(kind, UAKinds.PURPOSE_MEMBER, _membershipMd(ua, id)))
        );
    }
}

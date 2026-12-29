// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IFactoryToken, ENV_PQZ_VERIFIER, ENV_PQZ_POOL_SINK} from "../../src/factory/IFactoryToken.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {PqzSafety} from "../../src/pqz/PqzSafety.sol";
import {PqzSet} from "../../src/pqz/PqzSet.sol";
import {PqzPoolStore} from "../../src/pqz/pool/PqzPoolStore.sol";

/// @notice The publish order of the kind 4 / 5 pool release (PWR-0016; pqz-pool L2 Task 27, controller call 15): the
///         off-chain guard of the repository's publishing harnesses, one helper for the Solidity ones
///         (`script/pqz/publish_guard.py` is the Python one; the names are one set, `test_publishOrder_namesAgree`), and the
///         env-shape check of the on-chain run's three publishers. A refusal returns its name and the caller sends
///         nothing; the on-chain check of the release's `validateEnv` (Task 24b) stays the layer behind it. UNAUDITED.
library PublishGuard {
    string internal constant ENV_VERIFIER_NO_PRECOMPILE = "PUBLISH_ENV_VERIFIER_NO_PRECOMPILE";
    string internal constant PRECOMPILE_UNREAD = "PUBLISH_PRECOMPILE_UNREAD";
    string internal constant SCHEDULE_NOT_IN_FORCE = "PUBLISH_POOL_SCHEDULE_NOT_IN_FORCE";
    string internal constant SINK_POINTER = "PUBLISH_SINK_POINTER";
    string internal constant KIND5_NO_PROVEN_KEY = "PUBLISH_KIND5_NO_PROVEN_KEY";
    string internal constant HARNESS_ENV = "PUBLISH_HARNESS_ENV";
    /// public wraps plan B6 (review E-4, Codex E-7): a kind 3 / 5 release without the hook on a factory with the entry.
    string internal constant WRAP_HOOKLESS = "PUBLISH_WRAP_HOOKLESS";
    /// CTR-UA-0070: the line holds at most 16 generations.
    uint256 internal constant MAX_GENERATION = 16;

    /// @notice A pool release (PWR-0016, "What a pool release is"): kind 4 or 5 at a set with a pool (`PqzSet.HAS_POOL`, the
    ///         flag, never the set's name) whose env is not the one dependency zero of the harnesses.
    function poolRelease(uint8 kind, address[] memory deps) internal pure returns (bool) {
        return PqzSet.HAS_POOL && (kind == 4 || kind == 5) && !(deps.length == 1 && deps[0] == address(0));
    }

    /// @notice The guard's verdict on publishing kind `kind` under env `e` on the chain `chainUid`: "" to publish, else the
    ///         refusal's name. Not a pool release: "" and nothing read. Else, an env naming a `PqzKeyVerifier`: the
    ///         precompile read by op 6 then op 15 at the head block, each call's success and return data apart (never
    ///         `PqzSafety.selfTest`'s one boolean); every pool release: the sink slot holding PQP-0005's pointer; kind 5 under
    ///         a verifier: one proven PQZ key on the env's registry line.
    function check(uint8 kind, bytes32 chainUid, IFactoryToken.Env memory e) internal view returns (string memory) {
        if (!poolRelease(kind, e.deps)) return "";
        if (e.deps.length != 2) return SINK_POINTER;
        address verifier = e.deps[ENV_PQZ_VERIFIER];
        if (verifier != address(0)) {
            (bool ok, bytes memory r) = PqzSafety.PQZ.staticcall(hex"0600000000");
            if (!ok) return PRECOMPILE_UNREAD;
            if (!_word(r, PqzSet.SELFTEST)) return ENV_VERIFIER_NO_PRECOMPILE;
            (ok, r) = PqzSafety.PQZ.staticcall(hex"0f00000000");
            if (!ok) return PRECOMPILE_UNREAD;
            if (!_word(r, PqzSet.POOL_SELFTEST)) return SCHEDULE_NOT_IN_FORCE;
        }
        if (!sinkOk(e.deps[ENV_PQZ_POOL_SINK], chainUid)) return SINK_POINTER;
        if (kind == 5 && verifier != address(0) && !keyOnLine(e.registry)) return KIND5_NO_PROVEN_KEY;
        return "";
    }

    /// @notice PQP-0005's sink key of `chainUid` at this build's set, as the pointer's code holds it (SSTORE2: `0x00 ‖ data`).
    function sinkCode(bytes32 chainUid) internal pure returns (bytes memory) {
        return bytes.concat(hex"00", PqzPoolStore.sinkKey(PqzPoolStore.sinkSeed(chainUid)));
    }

    /// @notice `ptr`'s data is the expansion of `chainUid`'s sink key.
    function sinkOk(address ptr, bytes32 chainUid) internal view returns (bool) {
        return ptr.code.length != 0 && keccak256(ptr.code) == keccak256(sinkCode(chainUid));
    }

    /// @notice One UA in a `0x0142` list of the line from `reg` (B-3): `predecessor()` walked, at most `MAX_GENERATION`
    ///         generations, a generation without `kindEnabled(0x0142)` skipped. An unproven key is in no list (CTR-UA-0016).
    function keyOnLine(address reg) internal view returns (bool) {
        for (uint256 i; i < MAX_GENERATION && reg != address(0); ++i) {
            IUARegistry g = IUARegistry(reg);
            if (g.kindEnabled(UAKinds.PQZ_MLWE) && g.uaCount(UAKinds.PQZ_MLWE) != 0) return true;
            reg = g.predecessor();
        }
        return false;
    }

    /// @notice The approval of a release, created only after the guard passes on its published env; the refusal's name,
    ///         nothing approved, else "". `hashes`: the init code's and the `implArgs`' keccak256.
    function approve(
        IOpenFactory f,
        IOpenFactory.TokenKind kind,
        uint64 version,
        uint16 envVersion,
        bytes32[2] memory hashes,
        uint64 until
    ) internal returns (string memory refusal) {
        refusal = check(uint8(kind), f.chainUid(), f.tokenEnvOf(kind, envVersion));
        if (bytes(refusal).length != 0) return refusal;
        f.approveTokenRelease(
            kind, version, envVersion, hashes[0], hashes[1], f.chainUid(), address(f), f.adminGeneration(), until
        );
    }

    /// @notice Public wraps plan B6 (review E-4, Codex E-7; PWR-0008): a kind 3 / 5 release on a factory that declares
    ///         `createPublicWraps` (its `publicWraps(address(0))` answers six words) is sent only when its linked candidate
    ///         `impl` answers both hooks: `publicWrapGas()` with one word within the factory's 30,000-gas stipend, `publicWrapConfig(address(0), 6)` (the
    ///         native coin, the reference underlying: no token read) with a non-empty config of the factory's exact shape. Else `PUBLISH_WRAP_HOOKLESS`. Any other kind,
    ///         or a factory without the entry: "".
    function wrapHooks(address factory, uint8 kind, address impl) internal view returns (string memory) {
        if (kind != 3 && kind != 5) return "";
        (bool ok, bytes memory r) = factory.staticcall(abi.encodeWithSignature("publicWraps(address)", address(0)));
        if (!ok || r.length != 192) return "";
        // review Codex D-2 / D-7: the factory's own reads, its 30,000-gas stipend (`_publicReserve`) and its exact ABI shape
        // (`_publicConfig`), so a candidate the factory refuses on every creation is refused here
        (ok, r) = impl.staticcall{gas: 30_000}(abi.encodeWithSignature("publicWrapGas()"));
        if (!ok || r.length != 32) return WRAP_HOOKLESS;
        (ok, r) = impl.staticcall(abi.encodeWithSignature("publicWrapConfig(address,uint8)", address(0), uint8(6)));
        if (!ok || r.length < 64) return WRAP_HOOKLESS;
        (uint256 offset, uint256 len) = abi.decode(r, (uint256, uint256));
        if (offset != 32 || len == 0 || len > r.length || r.length != 64 + (len + 31) / 32 * 32) return WRAP_HOOKLESS;
        return "";
    }

    /// @notice The env-shape check of the on-chain run's publishers: exactly one dependency and it is zero, else
    ///         `PUBLISH_HARNESS_ENV` before any send. A harness that wants a pool or a verifier moves to the guard.
    function harnessEnv(address[] memory deps) internal pure {
        require(deps.length == 1 && deps[0] == address(0), HARNESS_ENV);
    }

    /// @notice The operator's remedy for a refusal, the line a script prints after the name.
    function remedy(string memory name) internal pure returns (string memory) {
        bytes32 h = keccak256(bytes(name));
        if (h == keccak256(bytes(ENV_VERIFIER_NO_PRECOMPILE))) {
            return "the env names a PqzKeyVerifier and the chain has no precompile of this set: publish under the zero-dependency env";
        }
        if (h == keccak256(bytes(PRECOMPILE_UNREAD))) {
            return "the precompile could not be read: read again with the call's whole price";
        }
        if (h == keccak256(bytes(SCHEDULE_NOT_IN_FORCE))) {
            return "op 15 does not answer POOL_SELFTEST at the head block: activate the pool schedule (PQP-0051) first";
        }
        if (h == keccak256(bytes(SINK_POINTER))) {
            return "the sink slot does not hold PQP-0005's pointer of this chain and set";
        }
        if (h == keccak256(bytes(WRAP_HOOKLESS))) {
            return "the kind 3 / 5 release answers no public wrap hook: build it from the commit that holds the hook";
        }
        if (h == keccak256(bytes(KIND5_NO_PROVEN_KEY))) {
            return "no proven PQZ key on the env's registry line: register and prove one, then run the continuation";
        }
        return "";
    }

    function _word(bytes memory r, bytes32 w) private pure returns (bool) {
        return r.length == 32 && abi.decode(r, (bytes32)) == w;
    }
}

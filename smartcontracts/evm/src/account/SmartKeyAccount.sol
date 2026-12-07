// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";
import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {WalletExecute} from "../wallet/WalletExecute.sol";
import {IMetaTx} from "../metatx/IMetaTx.sol";
import {MetaTxLib} from "../common/MetaTxLib.sol";
import {ERC7739Lib} from "../common/ERC7739Lib.sol";
import {WebAuthnClientData} from "../common/WebAuthnClientData.sol";

enum KeyKind {
    NONE, // 0: empty or removed slot
    P256_WEBAUTHN, // 1: passkey: (x, y) P-256 + rpIdHash + originHash
    SECP256K1 // 2: seed-derived key: x = address (right-aligned), the rest 0
}

/// @dev One authorised key of the subject. `keyId = keccak256(abi.encode(key))`.
struct SubjectKey {
    KeyKind kind;
    bytes32 x;
    bytes32 y;
    bytes32 rpIdHash; // sha256(rpId): the first 32 bytes of authenticatorData
    bytes32 originHash; // keccak256(origin): the "origin" value of clientDataJSON
}

/// @dev A signature of the account (CTR-ACC-0002): the explicit form of `abi.encode(keyIndex, proof, signature)`, on its own entries.
struct AccountSig {
    uint256 keyIndex;
    bytes32[] proof;
    bytes signature;
}

/// @title The multi-key ERC-1271 account of one subject on one EVM chain (CTR-ACC-0009…0011), on `MetaTxBase`.
/// @notice ERC-1271 for tokens and the DEX: `isValidSignature(hash, abi.encode(uint256 keyIndex, bytes32[] proof,
///         bytes sig) ‖ ERC-7739 suffix)` (CTR-ACC-0002) over the ERC-7739 message `digest` of `hash`, bound to this account
///         and chain: an empty `proof` signs the digest, a non-empty one a Merkle root whose leaf is `batchLeaf(digest)`; P-256 `sig = abi.encode(authenticatorData, clientDataJSON, r, s)` with challenge =
///         base64url(message), secp256k1 `sig` = 65-byte ECDSA (low-s) over the raw message.
///
///         Key management is a `MetaTransaction` signed by the account itself (CTR-ACC-0010): `from = address(this)`
///         (its passkeys have no address), checked against its own key set, domain `("SCaaS SmartKeyAccount", "1",
///         chainId, account, chain_uid)`, the 2D lane nonce, fee mode `NONE`. `addKey`, `removeKey`, `rotateKey`,
///         `setGuardian`, `cancelRecovery` and `execute` are allowlisted self-calls, `onlySelf`. `mtxExecuteAsOwner` is
///         the named builder of that `MetaTransaction` on lane 0. Each of the six also has a named typed entry (TS-D14) over its
///         own struct, `SubjectKey` flattened, signed with an `AccountSig`: `mtxAddKey`, `mtxRemoveKey`, `mtxRotateKey`,
///         `mtxSetGuardian`, `mtxCancelRecovery`, `mtxExecute`. Guardian recovery adds a key after `RECOVERY_DELAY`
///         (CTR-ACC-0003); the account never has zero keys. No owner or admin: the factory only initialises.
contract SmartKeyAccount is WalletExecute, IERC1271 {
    uint256 public constant RECOVERY_DELAY = 2 days;
    bytes4 private constant _INVALID = 0xffffffff;
    uint8 private constant _FLAG_UP = 0x01;
    uint8 private constant _FLAG_UV = 0x04;
    bytes32 private constant _ADD_KEY_TYPEHASH = keccak256(
        "AddKey(address from,uint8 kind,bytes32 x,bytes32 y,bytes32 rpIdHash,bytes32 originHash,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 private constant _REMOVE_KEY_TYPEHASH = keccak256(
        "RemoveKey(address from,uint256 index,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 private constant _ROTATE_KEY_TYPEHASH = keccak256(
        "RotateKey(address from,uint256 index,uint8 kind,bytes32 x,bytes32 y,bytes32 rpIdHash,bytes32 originHash,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 private constant _SET_GUARDIAN_TYPEHASH = keccak256(
        "SetGuardian(address from,address guardian,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 private constant _CANCEL_RECOVERY_TYPEHASH = keccak256(
        "CancelRecovery(address from,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );

    address public immutable FACTORY;

    bool private _initialized;
    mapping(uint256 index => SubjectKey) private _keys;
    mapping(bytes32 keyId => bool) public hasKey;
    uint256 public keyCount;
    uint256 public nextKeyIndex;
    address public guardian;
    bytes32 public pendingRecovery; // keyId of the key the guardian wants to add
    uint256 public recoveryReadyAt;

    event KeyAdded(uint256 indexed index, KeyKind kind, bytes32 indexed keyId);
    event KeyRemoved(uint256 indexed index, bytes32 indexed keyId);
    event GuardianSet(address indexed guardian);
    event RecoveryInitiated(bytes32 indexed keyId, uint256 readyAt);
    event RecoveryCancelled(bytes32 indexed keyId);

    error NotFactory();
    error AlreadyInitialized();
    error NotSelf();
    error NotGuardian();
    error BadKey();
    error DuplicateKey();
    error NoSuchKey(uint256 index);
    error LastKey();
    error CallFailed(bytes reason);
    error NoRecovery();
    error RecoveryNotReady(uint256 readyAt);

    /// @dev Inside the one self-call of `mtxExecute` the sender is the signer; only the account itself passes.
    modifier onlySelf() {
        if (_msgSender() != address(this)) revert NotSelf();
        _;
    }

    /// @dev Runs once, on the implementation, deployed by the factory; locks the implementation.
    constructor(bytes32 chainUid_) WalletExecute("SCaaS SmartKeyAccount", chainUid_) {
        FACTORY = msg.sender;
        _initialized = true;
    }

    /// @notice Factory only, in the same transaction as the clone (CTR-ACC-0001): no front-run window.
    function initialize(SubjectKey calldata firstKey, address guardian_) external {
        if (msg.sender != FACTORY) revert NotFactory();
        if (_initialized) revert AlreadyInitialized();
        _initialized = true;
        _addKey(firstKey);
        if (guardian_ != address(0)) {
            guardian = guardian_;
            emit GuardianSet(guardian_);
        }
    }

    receive() external payable {}

    // ------------------------------------------------------------------ ERC-1271

    /// @inheritdoc IERC1271
    /// @dev ERC-7739 (CTR-ACC-0002): a key signs `hash` nested in `TypedDataSign` (this account's domain fields inside, the
    ///      app's fields readable) or `PersonalSign` (this account's domain), never the raw `hash`; the `AccountSig` blob
    ///      is the inner signature. `isValidSignature(0x7739…7739, "")` answers `0x77390001`.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (hash == ERC7739Lib.DETECT && signature.length == 0) return ERC7739Lib.SUPPORTED;
        (, string memory n, string memory v, uint256 id, address vc, bytes32 salt,) = _eip712DomainBody();
        (bytes32 message, bytes calldata inner) =
            ERC7739Lib.unwrap(hash, signature, _domainSeparatorV4(), ERC7739Lib.domainFields(n, v, id, vc, salt));
        return _isValid(message, inner) ? IERC1271.isValidSignature.selector : _INVALID;
    }

    /// @notice A key's signature over a digest of this account's own domain, unwrapped (CTR-ACC-0002): the account itself
    ///         only (its static self-call), so no outside caller gets an answer over a raw hash.
    function isValidOwnDigest(bytes32 digest, bytes calldata signature) external view returns (bool) {
        if (msg.sender != address(this)) revert NotSelf();
        return _isValid(digest, signature);
    }

    // ------------------------------------------------------------------ signed by the account (CTR-ACC-0010)

    /// @notice Named builder (CTR-MTX-0021): the `MetaTransaction{from: this, data, batch: 0, nonce, validUntil}`, no
    ///         relayer or fee binding, run through the base pipeline. Same digest and lane as `mtxExecute`.
    function mtxExecuteAsOwner(bytes calldata data, uint256 nonce, uint256 validUntil, bytes calldata signature)
        external
        nonReentrant
        returns (bytes memory)
    {
        MetaTxLib.MetaTransaction memory m;
        m.from = address(this);
        m.data = data;
        m.nonce = nonce;
        m.validUntil = validUntil;
        return _execute(m, signature);
    }

    /// @notice The named typed entries (TS-D14): anyone submits, `e.from` is the account (`onlySelf`), `sig` one of its keys.
    function mtxAddKey(
        MetaTxLib.Envelope calldata e,
        uint8 kind,
        bytes32 x,
        bytes32 y,
        bytes32 rpIdHash,
        bytes32 originHash,
        AccountSig calldata sig
    ) external nonReentrant returns (bytes memory) {
        return _named(
            _ADD_KEY_TYPEHASH,
            SmartKeyAccount.addKey.selector,
            e,
            abi.encode(kind, x, y, rpIdHash, originHash),
            _blob(sig)
        );
    }

    function mtxRemoveKey(MetaTxLib.Envelope calldata e, uint256 index, AccountSig calldata sig)
        external
        nonReentrant
        returns (bytes memory)
    {
        return _named(_REMOVE_KEY_TYPEHASH, SmartKeyAccount.removeKey.selector, e, abi.encode(index), _blob(sig));
    }

    function mtxRotateKey(
        MetaTxLib.Envelope calldata e,
        uint256 index,
        uint8 kind,
        bytes32 x,
        bytes32 y,
        bytes32 rpIdHash,
        bytes32 originHash,
        AccountSig calldata sig
    ) external nonReentrant returns (bytes memory) {
        return _named(
            _ROTATE_KEY_TYPEHASH,
            SmartKeyAccount.rotateKey.selector,
            e,
            abi.encode(index, kind, x, y, rpIdHash, originHash),
            _blob(sig)
        );
    }

    function mtxSetGuardian(MetaTxLib.Envelope calldata e, address guardian_, AccountSig calldata sig)
        external
        nonReentrant
        returns (bytes memory)
    {
        return _named(
            _SET_GUARDIAN_TYPEHASH, SmartKeyAccount.setGuardian.selector, e, abi.encode(guardian_), _blob(sig)
        );
    }

    function mtxCancelRecovery(MetaTxLib.Envelope calldata e, AccountSig calldata sig)
        external
        nonReentrant
        returns (bytes memory)
    {
        return _named(_CANCEL_RECOVERY_TYPEHASH, SmartKeyAccount.cancelRecovery.selector, e, "", _blob(sig));
    }

    /// @notice Struct `Execute`: the wallet shows target and value, `data` stays hex.
    function mtxExecute(
        MetaTxLib.Envelope calldata e,
        address target,
        uint256 value,
        bytes calldata data,
        AccountSig calldata sig
    ) external nonReentrant returns (bytes memory) {
        return _namedExecute(e, target, value, data, _blob(sig));
    }

    function addKey(SubjectKey calldata key) external nonReentrant onlySelf returns (uint256) {
        return _addKey(key);
    }

    function removeKey(uint256 index) external nonReentrant onlySelf {
        _removeKey(index);
    }

    /// @notice Add the new key, then remove the old one, atomically.
    function rotateKey(uint256 index, SubjectKey calldata key) external nonReentrant onlySelf returns (uint256 added) {
        added = _addKey(key);
        _removeKey(index);
    }

    /// @notice A new guardian also cancels the old guardian's pending recovery.
    function setGuardian(address guardian_) external nonReentrant onlySelf {
        guardian = guardian_;
        _clearRecovery();
        emit GuardianSet(guardian_);
    }

    function cancelRecovery() external nonReentrant onlySelf {
        if (pendingRecovery == bytes32(0)) revert NoRecovery();
        _clearRecovery();
    }

    /// @notice The subject does what it wants with its own assets; tokens still apply their own rules (no EOA
    ///         approve). Runs under the guard, so the target cannot re-enter the account.
    function execute(address target, uint256 value, bytes calldata data)
        external
        nonReentrant
        onlySelf
        returns (bytes memory)
    {
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) revert CallFailed(ret);
        return ret;
    }

    // ------------------------------------------------------------------ guardian (CTR-ACC-0003)

    /// @notice Called again while pending: replaces the key and restarts the clock.
    function initiateRecovery(SubjectKey calldata key) external nonReentrant {
        if (_msgSender() != guardian || guardian == address(0)) revert NotGuardian(); // a delegated guardian: CallerDelegated
        _checkKey(key);
        bytes32 id = keyIdOf(key);
        pendingRecovery = id;
        recoveryReadyAt = block.timestamp + RECOVERY_DELAY;
        emit RecoveryInitiated(id, recoveryReadyAt);
    }

    /// @notice Anyone, after the delay. ADDS the key; no key is removed (the subject removes the lost key with the
    ///         new one).
    function completeRecovery(SubjectKey calldata key) external nonReentrant returns (uint256 index) {
        bytes32 id = pendingRecovery;
        if (id == bytes32(0) || keyIdOf(key) != id) revert NoRecovery();
        if (block.timestamp < recoveryReadyAt) revert RecoveryNotReady(recoveryReadyAt);
        pendingRecovery = bytes32(0);
        recoveryReadyAt = 0;
        index = _addKey(key);
    }

    // ------------------------------------------------------------------ views

    function keyAt(uint256 index) external view returns (SubjectKey memory) {
        return _keys[index];
    }

    function keyIdOf(SubjectKey calldata key) public pure returns (bytes32) {
        return keccak256(abi.encode(key));
    }

    /// @notice Merkle leaf of one digest of a batch: `keccak256(keccak256(0x00 ‖ digest))`.
    function batchLeaf(bytes32 digest) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(keccak256(abi.encodePacked(bytes1(0x00), digest))));
    }

    /// @notice The allowlist (CTR-MTX-0019): the base `cancelNonce`, then the six self-only functions; fee `NONE` only.
    function _mtxSelectorsBody()
        internal
        pure
        override
        returns (bytes4[] memory s, uint8[] memory c, uint8[] memory a)
    {
        s = new bytes4[](7);
        c = new uint8[](7);
        a = new uint8[](7);
        s[0] = IMetaTx.cancelNonce.selector;
        s[1] = SmartKeyAccount.addKey.selector;
        s[2] = SmartKeyAccount.removeKey.selector;
        s[3] = SmartKeyAccount.rotateKey.selector;
        s[4] = SmartKeyAccount.setGuardian.selector;
        s[5] = SmartKeyAccount.cancelRecovery.selector;
        s[6] = SmartKeyAccount.execute.selector;
        for (uint256 i; i < 7; ++i) {
            c[i] = FEE_CLASS_ABSOLUTE;
        }
    }

    // ------------------------------------------------------------------ MetaTxBase hooks

    /// @dev Static lengths: a key is five words; `execute` has dynamic `data`.
    function _mtxRule(bytes4 sel) internal view override returns (MtxRule memory) {
        if (sel == SmartKeyAccount.addKey.selector) return MtxRule(FEE_CLASS_ABSOLUTE, 0, 164);
        if (sel == SmartKeyAccount.removeKey.selector) return MtxRule(FEE_CLASS_ABSOLUTE, 0, 36);
        if (sel == SmartKeyAccount.rotateKey.selector) return MtxRule(FEE_CLASS_ABSOLUTE, 0, 196);
        if (sel == SmartKeyAccount.setGuardian.selector) return MtxRule(FEE_CLASS_ABSOLUTE, 0, 36);
        if (sel == SmartKeyAccount.cancelRecovery.selector) return MtxRule(FEE_CLASS_ABSOLUTE, 0, 4);
        if (sel == SmartKeyAccount.execute.selector) return MtxRule(FEE_CLASS_ABSOLUTE, 0, 0);
        return super._mtxRule(sel);
    }

    /// @dev The account is the signer of its own key management (CTR-ACC-0010).
    function _selfSender() internal pure override {}

    /// @dev `from == this`: one of the account's keys over the entry's digest itself, already in this account's own domain
    ///      (no ERC-1271 wrap), through `isValidOwnDigest` as a static self-call with uncapped gas (`SigCheck` caps
    ///      ERC-1271 at 50k; the Solidity P-256 verifier needs about 280k on a chain without the P256VERIFY precompile; a
    ///      blob that does not decode is a refusal); anyone else (only `cancelNonce` on their own lane runs for them): EOA
    ///      or ERC-1271 through `SigCheck`.
    function _requireValidSignature(address from, bytes32 digest, bytes calldata sig) internal view override {
        if (from != address(this)) return super._requireValidSignature(from, digest, sig);
        (bool ok, bytes memory ret) = address(this).staticcall(abi.encodeCall(this.isValidOwnDigest, (digest, sig)));
        if (!ok || ret.length != 32 || !abi.decode(ret, (bool))) revert MetaTxBadSignature();
    }

    // ------------------------------------------------------------------ private

    /// @dev The `AccountSig` as the `bytes` the pipeline and `isValidSignature` take. A dynamic tuple in calldata IS
    ///      `abi.encode(keyIndex, proof, signature)`, its offsets relative to its own start, so this is the rest of the
    ///      calldata from there, never re-encoded. Anything behind the tuple is ignored by `_isValid`'s decode.
    function _blob(AccountSig calldata s) private pure returns (bytes calldata) {
        uint256 at;
        assembly ("memory-safe") { at := s }
        return msg.data[at:];
    }

    function _addKey(SubjectKey calldata key) private returns (uint256 index) {
        _checkKey(key);
        bytes32 id = keyIdOf(key);
        if (hasKey[id]) revert DuplicateKey();
        hasKey[id] = true;
        index = nextKeyIndex++;
        _keys[index] = key;
        keyCount += 1;
        emit KeyAdded(index, key.kind, id);
    }

    function _removeKey(uint256 index) private {
        SubjectKey storage k = _keys[index];
        if (k.kind == KeyKind.NONE) revert NoSuchKey(index);
        if (keyCount == 1) revert LastKey();
        bytes32 id = keccak256(abi.encode(k));
        delete hasKey[id];
        delete _keys[index];
        keyCount -= 1;
        emit KeyRemoved(index, id);
    }

    function _clearRecovery() private {
        bytes32 id = pendingRecovery;
        if (id != bytes32(0)) {
            pendingRecovery = bytes32(0);
            recoveryReadyAt = 0;
            emit RecoveryCancelled(id);
        }
    }

    function _checkKey(SubjectKey calldata k) private pure {
        if (k.kind == KeyKind.P256_WEBAUTHN) {
            if (!P256.isValidPublicKey(k.x, k.y) || k.rpIdHash == 0 || k.originHash == 0) revert BadKey();
        } else if (k.kind == KeyKind.SECP256K1) {
            if (k.x == 0 || uint256(k.x) >> 160 != 0 || k.y != 0 || k.rpIdHash != 0 || k.originHash != 0) {
                revert BadKey();
            }
        } else {
            revert BadKey();
        }
    }

    function _isValid(bytes32 digest, bytes calldata signature) private view returns (bool) {
        (uint256 index, bytes32[] memory proof, bytes memory sig) = abi.decode(signature, (uint256, bytes32[], bytes));
        SubjectKey storage k = _keys[index];
        bytes32 message = proof.length == 0 ? digest : MerkleProof.processProof(proof, batchLeaf(digest));
        KeyKind kind = k.kind;
        if (kind == KeyKind.SECP256K1) {
            (address rec, ECDSA.RecoverError err,) = ECDSA.tryRecover(message, sig);
            return err == ECDSA.RecoverError.NoError && rec == address(uint160(uint256(k.x)));
        }
        if (kind == KeyKind.P256_WEBAUTHN) return _verifyWebAuthn(k, message, sig);
        return false;
    }

    /// @dev WebAuthn assertion (CTR-ACC-0008): the canonical `abi.encode(authenticatorData, clientDataJSON, r, s)` only
    ///      (CTR-UA-0033 C, owner 2026-10-30: byte-equal to its re-encoding, first; a blob `abi.decode` cannot read
    ///      reverts, which ERC-1271 callers read as a refusal), rpIdHash, flags UP and UV, clientDataJSON, then P-256 over
    ///      `sha256(authenticatorData ‖ sha256(clientDataJSON))`. `P256.verify` refuses s > n/2 (clients normalise).
    function _verifyWebAuthn(SubjectKey storage k, bytes32 message, bytes memory sig) private view returns (bool) {
        (bytes memory authData, bytes memory clientData, bytes32 r, bytes32 s) =
            abi.decode(sig, (bytes, bytes, bytes32, bytes32));
        if (keccak256(abi.encode(authData, clientData, r, s)) != keccak256(sig)) return false;
        if (authData.length < 37) return false;
        bytes32 rpIdHash;
        assembly ("memory-safe") { rpIdHash := mload(add(authData, 32)) }
        if (rpIdHash != k.rpIdHash) return false;
        if (uint8(authData[32]) & (_FLAG_UP | _FLAG_UV) != (_FLAG_UP | _FLAG_UV)) return false;
        if (!_clientDataOk(clientData, message, k.originHash)) return false;
        bytes32 h = sha256(abi.encodePacked(authData, sha256(clientData)));
        return P256.verify(h, r, s, k.x, k.y);
    }

    /// @dev The strict clientDataJSON grammar (`WebAuthnClientData.parse`) with the key's origin.
    function _clientDataOk(bytes memory cd, bytes32 challenge, bytes32 originHash) private pure returns (bool) {
        (bool ok, uint256 o, uint256 len) = WebAuthnClientData.parse(cd, challenge);
        return ok && WebAuthnClientData.hashSlice(cd, o, len) == originHash;
    }
}

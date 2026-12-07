// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;
import {IERC5267} from "@openzeppelin/contracts/interfaces/IERC5267.sol";

import {Context} from "@openzeppelin/contracts/utils/Context.sol";
import {IMetaTx} from "./IMetaTx.sol";
import {MetaTxLib} from "../common/MetaTxLib.sol";
import {FeeMode} from "../common/FeePolicy.sol";
import {SaltedEIP712, SaltedEIP712Core} from "../common/SaltedEIP712.sol";
import {SigCheck} from "../common/SigCheck.sol";
import {MtxPipelineLib} from "./MtxPipelineLib.sol";

/// @title The generic meta-transaction core of every SCaaS contract (CTR-MTX-0022; ua-mtx-merge MD-1).
/// @notice The subject signs a `MetaTransaction` (CTR-MTX-0015) whose `data` is one call of one of THIS contract's
///         allowlisted functions; anyone submits it through `executeMetaTransaction` (and, on `SmartKeyAccount`,
///         `MetaTxAddressBase`'s `mtxExecute`; on tokens, the router and the mandate wallets the `mtx*` entries take ids,
///         `UAMetaTxBase`), and
///         the contract runs it on itself
///         (CTR-MTX-0016, CTR-MTX-0017). The signer travels in a transient slot and one ticket admits exactly one
///         self-call (CTR-MTX-0018). The allowlist is fixed per implementation (CTR-MTX-0019): an implementation
///         overrides `_mtxRule` (ending in `return super._mtxRule(sel);`) and `mtxSelectors` (the base entry
///         `cancelNonce` first). A contract that holds no charged balance accepts fee mode `NONE` only
///         (`supportedModes() = 0x03`, CTR-MTX-0022).
abstract contract MetaTxBaseCore is Context, SaltedEIP712Core {
    /// @notice Fee classes published by `mtxSelectors()` (CTR-MTX-0020). 0 = not allowlisted.
    uint8 internal constant FEE_CLASS_ABSOLUTE = MtxPipelineLib.FEE_CLASS_ABSOLUTE;
    uint8 internal constant FEE_CLASS_AMOUNT = MtxPipelineLib.FEE_CLASS_AMOUNT;

    /// @param feeClass  0 (not allowlisted), FEE_CLASS_ABSOLUTE or FEE_CLASS_AMOUNT
    /// @param amountArg for FEE_CLASS_AMOUNT: index of the uint256 argument that is the fee basis
    /// @param staticLen the selector's static ABI length of `data` (4 + 32·args); 0 = has dynamic arguments
    struct MtxRule {
        uint8 feeClass;
        uint8 amountArg;
        uint32 staticLen;
    }

    // Transient slots (CTR-MTX-0018), written as literals: assembly takes no keccak256 constant.
    bytes32 private constant _GUARD = 0xf92fce36488cd980109789c37ce44669ca2ec8fc93bcd6d944c3a5544f9ce252; // keccak256("scaas.mtx.guard")
    bytes32 private constant _SENDER = 0x6f8cf97d962f34e862325b04dcb64b0eb0b06cf30b06b61c33210ec760df0f0b; // keccak256("scaas.mtx.sender")
    bytes32 private constant _TICKET = 0xdea51947149e025e6ed748bbba150c788d4bf051fa2851715a58709dbd31a816; // keccak256("scaas.mtx.ticket")
    bytes32 private constant _BINDING = 0x7a352a4ca0b7d094432a2dbe626c3b7c08a75c6b3464420d2516ca3859c7c12e; // keccak256("scaas.mtx.binding")

    // The nonce map (ERC-7201 `scaas.metatx`) is `MtxPipelineLib.MetaTxStorage`, defined there only. A mapping hashes
    // an `address` key as the padded word, so the slots of native ids are those of the earlier `address`-keyed map.

    /// @param domainName "SCaaS <Contract>" (CTR-MTX-0002); the domain version is always "1".
    /// @param chainUid_  the chain's `chain_uid` (CTR-GEN-0005, NET-ALL-0022)
    constructor(string memory domainName, bytes32 chainUid_) SaltedEIP712Core(domainName, "1", chainUid_) {}

    /// @notice One contract-wide guard; the one self-call of step 5 may enter once and consumes the ticket.
    modifier nonReentrant() {
        bool outer = _enter();
        _;
        _exit(outer);
    }

    // ------------------------------------------------------------------ views

    /// @notice `chain_uid` (a factory-made contract overrides it with its clone's: 0 on the implementation).
    function _chainUidBody() internal view virtual returns (bytes32) {
        return CHAIN_UID;
    }

    /// @notice `0x03`: flags only, fee mode `NONE`. A token (which charges the fee, `ERC20MetaTx`) returns `0xF3`.
    function _supportedModesBody() internal view virtual returns (uint32) {
        return MetaTxLib.MODE_RESTRICT_RELAYER | MetaTxLib.MODE_RESTRICT_FEE_RECIPIENT;
    }

    /// @notice The allowlist (CTR-MTX-0019). An override returns the base entry first, then its own.
    function _mtxSelectorsBody()
        internal
        view
        virtual
        returns (bytes4[] memory selectors, uint8[] memory feeClass, uint8[] memory amountArg)
    {
        selectors = new bytes4[](1);
        feeClass = new uint8[](1);
        amountArg = new uint8[](1);
        selectors[0] = IMetaTx.cancelNonce.selector;
        feeClass[0] = FEE_CLASS_ABSOLUTE;
    }

    // ------------------------------------------------------------------ entry points

    /// @notice EIP-1776 alias of the address `mtxExecute` (CTR-MTX-0017, R3: kept on tokens, `0x47aea5b5`); returns `true`.
    function _executeMetaTransactionBody(MetaTxLib.MetaTransaction calldata m, bytes calldata signature)
        internal
        returns (bool)
    {
        _execute(m, signature);
        return true;
    }

    /// @notice Direct, or signed through `mtxExecute` on another lane (a subject without gas can cancel). A derived
    ///         subject has no address lane: `_msgSender()` is `UA_POOL` for all of them, its cancel is `mtxCancelNonce`.
    function _cancelNonceBody(uint256 batch) internal {
        address from = _msgSender();
        if (from == MetaTxLib.UA_POOL) revert IMetaTx.MtxSelectorNotAllowed(IMetaTx.cancelNonce.selector);
        emit IMetaTx.MetaNonceCancelled(from, batch, _bumpNonce(MetaTxLib.pad(from), batch));
    }

    // ------------------------------------------------------------------ pipeline (CTR-MTX-0017)

    /// @dev Every generic entry (generic, alias, batch, the wallets' builders) goes through here.
    function _execute(MetaTxLib.MetaTransaction memory m, bytes calldata signature)
        internal
        virtual
        returns (bytes memory)
    {
        return _run(
            m, _hashTypedDataV4(MtxPipelineLib._structHash(MetaTxLib.METATX_TYPEHASH, _envelopeOf(m))), signature
        );
    }

    /// @dev A named entry (TS-D14), `sel` a static-shape op: the same pipeline, lanes and self-call as `_execute`, over
    ///      the entry's own struct (`typehash`, `args` = the op's parameters as ABI words, also the call's arguments).
    function _named(bytes32 typehash, bytes4 sel, MetaTxLib.Envelope calldata e, bytes memory args, bytes calldata sig)
        internal
        virtual
        returns (bytes memory)
    {
        MetaTxLib.MetaTransaction memory m = _metaOf(e, abi.encodePacked(sel, args));
        return _run(m, _hashTypedDataV4(MtxPipelineLib._namedHash(typehash, _envelopeOf(m, 0), args)), sig);
    }

    /// @dev CTR-MTX-0017 over the digest of the entry's struct.
    function _run(MetaTxLib.MetaTransaction memory m, bytes32 digest, bytes calldata signature)
        internal
        returns (bytes memory ret)
    {
        _checkEnvelope(MetaTxLib.pad(m.from), m.batch, m.nonce, m.validUntil, m.mode, m.relayer); // 1
        _requireValidSignature(m.from, digest, signature); // 2
        uint256 basis = _checkCall(m.data, m.mode); // 3
        _useNonce(MetaTxLib.pad(m.from), m.batch); // 4
        ret = _selfCall(MetaTxLib.pad(m.from), m.data, _envelopeBinding(m)); // 5
        uint256 fee = _chargeFee(m.from, basis, m); // 6
        emit IMetaTx.MetaTransactionExecuted(m.from, msg.sender, m.batch, m.nonce, digest, _feeRecipientOf(m), fee); // 7
    }

    /// @dev Step 1 on the shared lane space (CTR-MTX-0015, CTR-UA-0026): the common envelope of every signed struct
    ///      (`MetaTransaction`, `UAMetaTransaction`, `UAMetaTransfer`), `from` as an id. Not virtual: one lane, one
    ///      nonce sequence.
    function _checkEnvelope(
        bytes32 from,
        uint256 batch,
        uint256 nonce,
        uint256 validUntil,
        uint32 mode,
        address relayer
    ) internal view {
        if (MtxPipelineLib._checkEnvelope(from, batch, nonce, validUntil, mode, relayer)) _selfSender();
    }

    function _nonce(bytes32 from, uint256 batch) internal view returns (uint256) {
        return MtxPipelineLib._mtxStorage().nonce[from][batch];
    }

    /// @dev Step 4: consume the lane's current nonce (call after `_checkEnvelope` passed).
    function _useNonce(bytes32 from, uint256 batch) internal {
        MtxPipelineLib._useNonce(from, batch);
    }

    /// @dev `cancelNonce` and the signed `mtxCancelNonce` on ids: the lane's next nonce, returned.
    function _bumpNonce(bytes32 from, uint256 batch) internal returns (uint256 n) {
        unchecked {
            n = ++MtxPipelineLib._mtxStorage().nonce[from][batch];
        }
    }

    /// @dev Step 3: shape, allowlist, fee class, `supportedModes()` (`MtxPipelineLib._checkCall`). Returns the fee basis.
    function _checkCall(bytes memory data, uint32 mode) internal view returns (uint256 basis) {
        bytes4 sel = bytes4(data);
        MtxRule memory r = _mtxRule(sel);
        MtxPipelineLib._checkCall(sel, data.length, r.feeClass, r.amountArg, r.staticLen, mode, _supportedModesBody());
        if (r.feeClass == FEE_CLASS_AMOUNT) {
            uint256 basisEnd = 36 + 32 * uint256(r.amountArg);
            assembly ("memory-safe") { basis := mload(add(data, basisEnd)) }
        }
    }

    /// @dev The envelope of `m` for `MtxPipelineLib._structHash`: `from` padded, `data` as its hash.
    function _envelopeOf(MetaTxLib.MetaTransaction memory m) internal pure returns (MtxPipelineLib.Envelope memory) {
        return _envelopeOf(m, keccak256(m.data));
    }

    function _envelopeOf(MetaTxLib.MetaTransaction memory m, bytes32 dataHash)
        internal
        pure
        returns (MtxPipelineLib.Envelope memory)
    {
        return MtxPipelineLib.Envelope(
            MetaTxLib.pad(m.from), dataHash, m.batch, m.nonce, m.validUntil, m.mode, m.relayer, m.fee, m.feeRecipient
        );
    }

    /// @dev The `MetaTransaction` a named entry runs as (the binding hooks and the fee read it).
    function _metaOf(MetaTxLib.Envelope calldata e, bytes memory data)
        internal
        pure
        returns (MetaTxLib.MetaTransaction memory)
    {
        return MetaTxLib.MetaTransaction(
            e.from, data, e.batch, e.nonce, e.validUntil, e.mode, e.relayer, e.fee, e.feeRecipient
        );
    }

    /// @dev Step 5: store the ticket (and the envelope binding, when the contract has one), call self, clear the ticket;
    ///      a failed call reverts with its own revert data. The binding is read only under a live ticket; it is written
    ///      on every self-call (0 included) and cleared on exit (C5-5). `subject` is the signer as
    ///      an id: a native address padded, or a derived UA (the UA ledger, CTR-UA-0026), which the body sees as
    ///      `_msgSender() == UA_POOL` and `_ticketSubject() == subject`.
    function _selfCall(bytes32 subject, bytes memory data, bytes32 binding) internal returns (bytes memory ret) {
        _tstore(_SENDER, uint256(subject));
        _tstore(_TICKET, 1);
        _tstore(_BINDING, uint256(binding)); // C5-5: unconditional, so an item with binding 0 never reads the last one
        bool ok;
        (ok, ret) = address(this).call(data);
        bool guarded = _tload(_TICKET) == 2; // the target was `nonReentrant` and consumed the ticket
        _tstore(_TICKET, 0);
        _tstore(_SENDER, 0);
        _tstore(_BINDING, 0);
        if (!ok) {
            assembly ("memory-safe") { revert(add(ret, 0x20), mload(ret)) }
        }
        if (!guarded) revert IMetaTx.Reentrancy(); // fail closed: an allowlisted function must be `nonReentrant`
    }

    // ------------------------------------------------------------------ hooks

    /// @notice The rule of `sel`; feeClass 0 = not allowlisted. Overrides end with `return super._mtxRule(sel);`.
    function _mtxRule(bytes4 sel) internal view virtual returns (MtxRule memory r) {
        if (sel == IMetaTx.cancelNonce.selector) r = MtxRule(FEE_CLASS_ABSOLUTE, 0, 36);
    }

    /// @notice Whether `sel` may run as a `mtxBatch` item; every allowlisted selector by default, the PQZ ops
    ///         never (CTR-PQZ-0021: one op is ≈ 3–11 M gas and up to ≈ 340 KB).
    function _batchable(bytes4) internal view virtual returns (bool) {
        return true;
    }

    function _requireBatchable(bytes4 sel) internal view {
        if (!_batchable(sel)) revert IMetaTx.MtxNotBatchable(sel);
    }

    /// @notice Step 6 of this base's `_execute`, after the call: no balance to charge => every mode but `NONE` reverts
    ///         (CTR-MTX-0022). A token never reaches it: its `_execute` override takes the fee amount from
    ///         `MtxPipelineLib.preCall`, before the call (owner 2026-10-27), and moves it after.
    function _chargeFee(address, uint256, MetaTxLib.MetaTransaction memory m) internal virtual returns (uint256) {
        if (MetaTxLib.feeModeOf(m.mode) != FeeMode.NONE) revert IMetaTx.MetaTxUnknownMode(m.mode);
        return 0;
    }

    /// @notice EOA, ERC-1271 or (P1c) HIP-632, through `SigCheck` (CTR-MTX-0025).
    function _requireValidSignature(address from, bytes32 digest, bytes calldata sig) internal view virtual {
        if (!SigCheck.isValid(from, digest, sig, _erc1271Gas(from))) revert IMetaTx.MetaTxBadSignature();
    }

    /// @notice 50 000 for every contract wallet. The tokens' rule (400 000 for a `SmartKeyAccount` clone) is
    ///         `MtxPipelineLib._erc1271Gas`.
    function _erc1271Gas(address) internal view virtual returns (uint256) {
        return SigCheck.ERC1271_GAS;
    }

    /// @notice Step 1 for `from == address(this)`: the `SelfSender` guard by default; `SmartKeyAccount`, which signs its
    ///         own `MetaTransaction`s and checks them against its own key set, overrides it with nothing (CTR-ACC-0010).
    function _selfSender() internal pure virtual {
        revert IMetaTx.SelfSender();
    }

    /// @notice The envelope binding a proof inside the self-call carries (CTR-ZTH-0034): every envelope field except
    ///         `data`. 0 (none) by default; a confidential token returns its own (Zether, and PQZ with its own tag).
    ///         Step 5 writes the slot on every self-call and clears it on exit, so 0 for some envelopes is safe.
    function _envelopeBinding(MetaTxLib.MetaTransaction memory) internal view virtual returns (bytes32) {
        return bytes32(0);
    }

    /// @notice The envelope binding inside the one self-call of step 5 (live ticket), else 0: a direct call.
    function _ticketBinding() internal view returns (bytes32) {
        if (msg.sender == address(this) && _tload(_TICKET) != 0) return bytes32(_tload(_BINDING));
        return bytes32(0);
    }

    /// @notice The signer inside the one self-call of step 5 (live ticket), else `msg.sender` (CTR-MTX-0018). A derived
    ///         UA signer (top 96 bits non-zero) is `UA_POOL`: its balance is the pool's sub-ledger (CTR-UA-0018). A direct
    ///         caller that is an EIP-7702 designator reverts `CallerDelegated`: its delegate's code is running as the EOA
    ///         (owner ruling 2026-10-30, D2); it acts through a relayed, key-signed `mtx*`, or, for an owner operation,
    ///         through the chain's `GovernanceRouter`.
    function _msgSender() internal view virtual override returns (address) {
        if (msg.sender == address(this) && _tload(_TICKET) != 0) {
            uint256 s = _tload(_SENDER);
            return s >> 160 == 0 ? address(uint160(s)) : MetaTxLib.UA_POOL;
        }
        SigCheck.requireNotDelegated(msg.sender);
        return msg.sender;
    }

    /// @notice The signer as an id inside the one self-call of step 5, else 0.
    function _ticketSubject() internal view returns (bytes32) {
        if (msg.sender == address(this) && _tload(_TICKET) != 0) return bytes32(_tload(_SENDER));
        return bytes32(0);
    }

    /// @dev `m.feeRecipient`, or `msg.sender` when 0 (CTR-MTX-0013).
    function _feeRecipientOf(MetaTxLib.MetaTransaction memory m) internal view returns (address) {
        return m.feeRecipient == address(0) ? msg.sender : m.feeRecipient;
    }

    // ------------------------------------------------------------------ transient storage

    /// @dev The body of `nonReentrant`, one copy for every entry (lever 2, owner 2026-11-01). Returns whether this frame
    ///      holds the guard; only the self-call under a live ticket may enter it again, and that consumes the ticket.
    function _enter() internal returns (bool outer) {
        outer = _tload(_GUARD) == 0;
        if (outer) {
            _tstore(_GUARD, 1);
        } else {
            if (msg.sender != address(this) || _tload(_TICKET) != 1) revert IMetaTx.Reentrancy();
            _tstore(_TICKET, 2);
        }
    }

    function _exit(bool outer) internal {
        if (outer) _tstore(_GUARD, 0);
    }

    function _tload(bytes32 slot) private view returns (uint256 v) {
        assembly ("memory-safe") { v := tload(slot) }
    }

    function _tstore(bytes32 slot, uint256 v) private {
        assembly ("memory-safe") { tstore(slot, v) }
    }
}

/// @notice `MetaTxBaseCore` with its external entries, each calling its body (T66b, spec 2026-11-09-t66b-library-organisation.md §4.4):
///         the form its non-token users inherit, ABI and modifiers unchanged. UNAUDITED.
abstract contract MetaTxBase is MetaTxBaseCore, IERC5267, IMetaTx {
    function chainUid() external view virtual override returns (bytes32) {
        return _chainUidBody();
    }

    function supportedModes() public view virtual override returns (uint32) {
        return _supportedModesBody();
    }

    function mtxSelectors()
        public
        view
        virtual
        override
        returns (bytes4[] memory selectors, uint8[] memory feeClass, uint8[] memory amountArg)
    {
        return _mtxSelectorsBody();
    }

    function executeMetaTransaction(MetaTxLib.MetaTransaction calldata m, bytes calldata signature)
        external
        override
        nonReentrant
        returns (bool)
    {
        return _executeMetaTransactionBody(m, signature);
    }

    function cancelNonce(uint256 batch) external override nonReentrant {
        _cancelNonceBody(batch);
    }

    function eip712Domain()
        public
        view
        virtual
        override
        returns (
            bytes1 fields,
            string memory name,
            string memory version,
            uint256 chainId,
            address verifyingContract,
            bytes32 salt,
            uint256[] memory extensions
        )
    {
        return _eip712DomainBody();
    }
}

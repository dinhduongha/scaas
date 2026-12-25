// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IERC20Errors} from "@openzeppelin/contracts/interfaces/draft-IERC6093.sol";
import {MetaTxLib} from "../common/MetaTxLib.sol";
import {SigCheck} from "../common/SigCheck.sol";
import {UAKinds} from "../ua/UAKinds.sol";
import {RegulatedLib} from "../regulated/RegulatedLib.sol";
import {IERC20MetaTx} from "./IERC20MetaTx.sol";
import {IUALedger} from "./IUALedger.sol";
import {MtxPipelineLib} from "./MtxPipelineLib.sol";
import {UAMetaTxBaseCore} from "./UAMetaTxBase.sol";

/// @title The ledger moves and their checks for a token face at its size line (CTR-TOK-0030; owner 2026-12-24: a face over its
///        line gives functions to a linked library, every entry still declared in its ABI).
/// @notice **UNAUDITED.** Reached by `DELEGATECALL` from the entries a face keeps (`transfer`, `transferFrom`, `approve`,
///         `transferToUA`): the storage, `address(this)` and the event's emitter are the token's. The bodies are `ERC20MetaTx`'s
///         and `RegulatedBase`'s with the same order, errors and events; a kind's body modules keep those inlined. No
///         `msg.sender` is read here; a registry call's gas floor is read in this frame, the one that makes the call.
library FaceLedgerLib {
    /// @dev OpenZeppelin's `ERC20`: the first base of every token, so its words are slots 0 to 2 (`test/v2/layout/`).
    struct ERC20Words {
        mapping(address account => uint256) balances;
        mapping(address account => mapping(address spender => uint256)) allowances;
        uint256 totalSupply;
    }

    // keccak256(abi.encode(uint256(keccak256("scaas.ua.ledger")) - 1)) & ~bytes32(uint256(0xff)) (`UAMetaTxBaseCore`)
    bytes32 private constant _UA_STORAGE = 0x9e2def943e5a7ec3982e5d00524104579a6b98ce8b31343ac0092718cc04e900;

    function _erc20() private pure returns (ERC20Words storage s) {
        assembly ("memory-safe") { s.slot := 0 }
    }

    function _ua() private pure returns (UAMetaTxBaseCore.UALedgerStorage storage s) {
        assembly ("memory-safe") { s.slot := _UA_STORAGE }
    }

    // ------------------------------------------------------------------ the moves

    /// @notice `ERC20MetaTx._update`; `subject` the ticket's id, read by the caller when `from` is `UA_POOL`.
    function update(address from, address to, uint256 value, bytes32 subject) public {
        _source(from, to, value, subject);
        _move(from, to, value);
    }

    /// @notice `update` of a regulated kind: `RegulatedBase._regMove` between the source and the move.
    function updateRegulated(address from, address to, uint256 value, bytes32 subject) public {
        checkMove(_source(from, to, value, subject), MetaTxLib.pad(to));
        _move(from, to, value);
    }

    /// @dev The refused ends, then the source: the address, or the ticket's UA, debited.
    function _source(address from, address to, uint256 value, bytes32 subject) private returns (bytes32 f) {
        if (to == address(this)) revert IERC20MetaTx.TransferToSelf();
        if (to == MetaTxLib.UA_POOL) revert IUALedger.UAPoolNotPayable();
        if (to == MetaTxLib.SHIELD_POOL || from == MetaTxLib.SHIELD_POOL) revert IUALedger.ShieldPoolNotPayable();
        if (from != MetaTxLib.UA_POOL) return MetaTxLib.pad(from);
        if (UAKinds.inNativeSpace(subject)) revert IUALedger.UAPoolNotPayable();
        _uaDebit(subject, value);
        emit IUALedger.UATransfer(subject, MetaTxLib.pad(to), value);
        return subject;
    }

    /// @notice `ERC20MetaTx._poolMove`.
    function poolMove(bytes32 from, bytes32 to, uint256 value) public {
        bool fromUA = !UAKinds.inNativeSpace(from);
        bool toUA = !UAKinds.inNativeSpace(to);
        bytes32 pool = MetaTxLib.pad(MetaTxLib.UA_POOL);
        if (from == pool || to == pool) revert IUALedger.UAPoolNotPayable();
        if (!toUA && address(uint160(uint256(to))) == address(this)) revert IERC20MetaTx.TransferToSelf();
        if (fromUA) _uaDebit(from, value);
        if (toUA) _ua().balance[to] += value;
        if (!(fromUA && toUA)) {
            _move(
                fromUA ? MetaTxLib.UA_POOL : address(uint160(uint256(from))),
                toUA ? MetaTxLib.UA_POOL : address(uint160(uint256(to))),
                value
            );
        }
        if (fromUA || toUA) emit IUALedger.UATransfer(from, to, value);
    }

    function _uaDebit(bytes32 ua, uint256 value) private {
        uint256 b = _ua().balance[ua];
        if (b < value) revert IUALedger.UAInsufficientBalance(ua, b, value);
        unchecked {
            _ua().balance[ua] = b - value;
        }
    }

    /// @dev OpenZeppelin's `ERC20._update`.
    function _move(address from, address to, uint256 value) private {
        ERC20Words storage s = _erc20();
        if (from == address(0)) {
            s.totalSupply += value;
        } else {
            uint256 b = s.balances[from];
            if (b < value) revert IERC20Errors.ERC20InsufficientBalance(from, b, value);
            unchecked {
                s.balances[from] = b - value; // value <= b <= totalSupply
            }
        }
        unchecked {
            if (to == address(0)) s.totalSupply -= value; // value <= totalSupply
            else s.balances[to] += value; // at most totalSupply
        }
        emit IERC20.Transfer(from, to, value);
    }

    // ------------------------------------------------------------------ the allowance of a regulated kind (CTR-TOK-0001)

    /// @notice `ERC20MetaTx.approve` with `RegulatedBase._regPayer`; `caller` the token's `_msgSender()`, `payer` its
    ///         `_subject()`.
    function approveRegulated(address caller, bytes32 payer, address spender, uint256 value) public {
        if (!SigCheck.isContract(caller)) revert IERC20MetaTx.CallerNotContract(caller);
        if (!SigCheck.isContract(spender)) revert IERC20MetaTx.SpenderNotContract(spender);
        checkSender(payer);
        _erc20().allowances[caller][spender] = value;
        emit IERC20.Approval(caller, spender, value);
    }

    /// @notice `ERC20MetaTx.transferFrom`: the caller, the allowance, OpenZeppelin's zero checks, `updateRegulated`.
    function transferFromRegulated(address caller, address from, address to, uint256 value, bytes32 subject) public {
        if (!SigCheck.isContract(caller)) revert IERC20MetaTx.CallerNotContract(caller);
        uint256 a = _erc20().allowances[from][caller];
        if (a != type(uint256).max) {
            if (a < value) revert IERC20Errors.ERC20InsufficientAllowance(caller, a, value);
            if (from == address(0)) revert IERC20Errors.ERC20InvalidApprover(from);
            _erc20().allowances[from][caller] = a - value;
        }
        if (to == address(0)) revert IERC20Errors.ERC20InvalidReceiver(to);
        updateRegulated(from, to, value, subject);
    }

    // ------------------------------------------------------------------ the checks before a move

    /// @notice `RegulatedBase._regMove`: a mint `P`, `L(to)`, `R(to)`; a burn `F(from)`, `L(from)`; a move all.
    function checkMove(bytes32 from, bytes32 to) public view {
        if (to != 0) RegulatedLib.notPaused();
        if (from != 0) {
            RegulatedLib.notFrozen(from);
            RegulatedLib.listed(from);
        }
        if (to != 0) {
            RegulatedLib.listed(to);
            RegulatedLib.eligible(to);
        }
    }

    /// @notice `RegulatedBase._regSender`: `P`, `F(a)`, `L(a)`.
    function checkSender(bytes32 a) public view {
        RegulatedLib.notPaused();
        RegulatedLib.notFrozen(a);
        RegulatedLib.listed(a);
    }

    /// @notice `ERC20MetaTx._requireDerivedReceiver`: the ledger on, `to` a registered SIGNING derived id.
    function checkDerivedReceiver(address registry, bytes32 to) public view {
        if (registry == address(0)) revert IUALedger.UALedgerOff();
        if (UAKinds.inNativeSpace(to)) revert IUALedger.UANotRegistered(to);
        MtxPipelineLib._checkTo(registry, to);
    }
}

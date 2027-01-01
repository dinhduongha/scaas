// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {NormalPqzRegulatedTokenCore} from "../../src/regulated/NormalPqzRegulatedTokenCore.sol";

import {NormalZetherTokenCore} from "../../src/zether/NormalZetherTokenCore.sol";

import {WrappedZetherTokenCore} from "../../src/zether/WrappedZetherTokenCore.sol";

import {WrappedPqzTokenCore} from "../../src/pqz/WrappedPqzTokenCore.sol";

import {NormalRegulatedTokenCore} from "../../src/regulated/NormalRegulatedTokenCore.sol";

import {UAMetaTxBaseCore} from "../../src/metatx/UAMetaTxBase.sol";

import {MetaTxBaseCore} from "../../src/metatx/MetaTxBase.sol";

import {WrappedPqzRegulatedTokenCore} from "../../src/regulated/WrappedPqzRegulatedTokenCore.sol";

import {WrappedRegulatedTokenCore} from "../../src/regulated/WrappedRegulatedTokenCore.sol";

import {NormalTokenCore} from "../../src/metatx/NormalTokenCore.sol";

import {WrappedTokenCore} from "../../src/metatx/WrappedTokenCore.sol";

import {NormalPqzTokenCore} from "../../src/pqz/NormalPqzTokenCore.sol";

import {GovernanceBaseCore} from "../../src/governance/GovernanceBase.sol";

import {Test} from "forge-std/Test.sol";

/// CTR-MTX-0018: authority and balance owners are read through `_msgSender()`; the reads that stay `msg.sender`
/// are exactly: the reentrancy guard, `_msgSender()` and `_ticketSubject()` themselves (with `_msgSender()`'s EIP-7702
/// designator refusal), the relayer binding (with its designator refusal), the
/// default fee recipient and the event `relayer` (every pipeline, the UA ledger's two included), and the factory check
/// in `initialize`, the governance subject and the router's target compare. Lines whose first non-blank characters
/// are `//` are skipped (block comments are not). A change here is deliberate: update the pin in the same commit and
/// say why.
contract MsgSenderLintTest is Test {
    // ua-mtx-merge MD-6: + MetaTxAddressBase (the address bodies moved out of MetaTxBase), RelayFeeRouter, the PQZ token files,
    // ZetherWrappedLib; `PqzLayer` and `SCaaSDex` read `this.` on purpose (pinned in `test_noExternalSelfCalls`)
    // ua-mtx-merge T3b (MD-6's way): + the mandate wallets, on `UAMetaTxBase` (Q6)
    // ua-mtx-merge T27: + the regulated layer and kinds (`src/regulated/`), none reading `msg.sender`; T28: + kind 8; T31: + kind 12
    string[35] internal FILES = [
        "src/wallet/MandateWallet.sol",
        "src/hedera/HederaMandateWallet.sol",
        "src/metatx/MetaTxAddressBase.sol",
        "src/metatx/RelayFeeRouter.sol",
        "src/pqz/NormalPqzTokenCore.sol",
        "src/pqz/WrappedPqzTokenCore.sol",
        "src/pqz/PqzWrappedLib.sol",
        "src/zether/ZetherWrappedLib.sol",
        "src/metatx/MetaTxBase.sol",
        "src/metatx/UAMetaTxBase.sol",
        "src/metatx/MtxPipelineLib.sol",
        "src/metatx/ERC20MetaTx.sol",
        "src/metatx/MetaTokenBase.sol",
        "src/metatx/NormalTokenCore.sol",
        "src/metatx/WrappedTokenCore.sol",
        "src/metatx/WrappedLib.sol",
        "src/governance/GovernanceLib.sol",
        "src/governance/GovernanceRouterLib.sol",
        "src/governance/RoleHolderLevelLib.sol",
        "src/metatx/FaceLedgerLib.sol",
        "src/hedera/HederaLib.sol",
        "src/trade/TradeLib.sol",
        "src/zether/ZetherLayer.sol",
        "src/zether/ZetherLib.sol",
        "src/zether/NormalZetherTokenCore.sol",
        "src/zether/WrappedZetherTokenCore.sol",
        "src/governance/GovernanceBase.sol",
        "src/governance/GovernanceRouterBase.sol",
        "src/governance/GovernanceRouter.sol",
        "src/regulated/RegulatedBase.sol",
        "src/regulated/RegulatedLib.sol",
        "src/regulated/WrappedRegulatedTokenCore.sol",
        "src/regulated/WrappedPqzRegulatedTokenCore.sol",
        "src/regulated/NormalRegulatedTokenCore.sol",
        "src/regulated/NormalPqzRegulatedTokenCore.sol"
    ];

    /// Occurrences of `.selector` in `path` (any form: `this.f.selector`, `I<X>.f.selector`).
    function _selectorReads(string memory path) internal view returns (uint256 n) {
        bytes memory s = bytes(vm.readFile(path));
        bytes memory p = ".selector";
        for (uint256 i; i + p.length <= s.length; ++i) {
            bool hit = true;
            for (uint256 j; j < p.length && hit; ++j) {
                hit = s[i + j] == p[j];
            }
            if (hit) ++n;
        }
    }

    /// Occurrences of `pat` (not preceded by an identifier character); `exceptSelector` skips `pat<ident>.selector`. White
    /// space (line breaks included) between the pattern's characters is skipped, so a formatter's line break inside a match,
    /// e.g. `I<X>(address(this))` and `.f(...)` on two lines (forge fmt), still counts.
    function _count(string memory path, bytes memory pat, bool exceptSelector) internal view returns (uint256 n) {
        bytes memory s = bytes(vm.readFile(path));
        bool lineStart = true;
        bool comment;
        for (uint256 i; i < s.length; ++i) {
            bytes1 c = s[i];
            if (c == "\n") {
                lineStart = true;
                comment = false;
                continue;
            }
            if (lineStart) {
                if (c == " " || c == "\t") continue;
                lineStart = false;
                comment = c == "/" && i + 1 < s.length && s[i + 1] == "/";
            }
            if (comment) continue;
            uint256 k = i;
            uint256 j;
            while (j < pat.length && k < s.length) {
                if (j > 0 && (s[k] == " " || s[k] == "\t" || s[k] == "\n" || s[k] == "\r")) {
                    ++k;
                    continue;
                }
                if (s[k] != pat[j]) break;
                ++k;
                ++j;
            }
            if (j == pat.length && (i == 0 || !_ident(s[i - 1])) && !(exceptSelector && _selectorRead(s, k))) ++n;
        }
    }

    function _ident(bytes1 c) internal pure returns (bool) {
        return (c >= "a" && c <= "z") || (c >= "A" && c <= "Z") || (c >= "0" && c <= "9") || c == "_" || c == "$";
    }

    /// `s[k..]` is `<identifier>.selector`.
    function _selectorRead(bytes memory s, uint256 k) internal pure returns (bool) {
        uint256 start = k;
        while (k < s.length && _ident(s[k])) ++k;
        bytes memory sel = ".selector";
        if (k == start || k + sel.length > s.length) return false;
        for (uint256 j; j < sel.length; ++j) {
            if (s[k + j] != sel[j]) return false;
        }
        return true;
    }

    function test_msgSenderReadsArePinned() public view {
        // metatx split T2: the relayer binding x2 moved into MtxPipelineLib._checkEnvelope (inlined into MetaTxBase).
        // no7702 (owner ruling 2026-10-30, D2 / D3): `_msgSender()` and the relayer binding refuse a designator caller.
        assertEq(
            _count("src/metatx/MetaTxBase.sol", "msg.sender", false),
            8,
            "MetaTxBase: guard, event, _msgSender x3 (incl. the designator refusal), fee default, ticket binding (CTR-ZTH-34), _ticketSubject"
        );
        assertEq(
            _count("src/metatx/MtxPipelineLib.sol", "msg.sender", false),
            5,
            "MtxPipelineLib: relayer binding x3 (incl. the designator refusal), fee default x2 (preCall, _checkTransfer)"
        );
        // metatx split T4: the fee defaults left with `_checkTransfer` / `_checkUATransfer` / `_callFee` (now in
        // MtxPipelineLib); the event of `_execute` came down from MetaTxBase in T3.
        // dex-round T4 (DX7): the two `restorePulled` overloads read their caller directly (`o.dex`), as `mtxTrade`.
        // ua-mtx-merge T2: 7 -> 6, the address `_executeTransfer` (its event relayer) left for legacy/ua-mtx-merge/
        // ua-mtx-merge T6 (R12): 6 -> 4, the address `mtxTrade(TradeOrder, …)` and `restorePulled(TradeOrder, …)` left
        // for legacy/ua-mtx-merge/ (the merged `mtxTrade` and the one `restorePulled` keep their direct caller reads)
        // ua-mtx-liquidity L2 (b99da37b; pinned at the merge, merge3k): 4 -> 5, `_mtxLiquidityPullBody` reads its caller as
        // the DEX (CTR-DEX-0030: the digest under `verifyingContract = msg.sender`, T1 and T7), a direct read, never allowlisted
        assertEq(
            _count("src/metatx/ERC20MetaTx.sol", "msg.sender", false),
            5,
            "ERC20MetaTx: event relayer x2 (_settle, _uaExecuteTransfer), mtxTrade caller (CTR-DEX-15, -25), restorePulled caller (DX7), mtxLiquidityPull caller (CTR-DEX-30)"
        );
        // ua-mtx-merge T1 (Q2): 1 -> 2, the ordered `mtxCancelNonce` emits its own `UAMetaTransactionExecuted` (no self-call)
        assertEq(
            _count("src/metatx/UAMetaTxBase.sol", "msg.sender", false),
            2,
            "UAMetaTxBase: event relayer (_uaSettle, mtxCancelNonce)"
        );
        // ua-mtx-merge MD-6: the files the merge rewrites, at their base counts (MetaTxAddressBase: new, the address
        // bodies moved out of MetaTxBase, which kept its 8)
        assertEq(_count("src/metatx/MetaTxAddressBase.sol", "msg.sender", false), 0, "MetaTxAddressBase");
        assertEq(
            _count("src/metatx/RelayFeeRouter.sol", "msg.sender", false),
            4,
            "RelayFeeRouter: ROUTER at construction, the router check, the open-mode payee x2 (pay and pad)"
        );
        assertEq(_count("src/pqz/PqzLayer.sol", "msg.sender", false), 0, "PqzLayer");
        assertEq(_count("src/pqz/NormalPqzTokenCore.sol", "msg.sender", false), 0, "NormalPqzToken");
        assertEq(_count("src/pqz/WrappedPqzTokenCore.sol", "msg.sender", false), 0, "WrappedPqzToken");
        // public wraps B4 (PWR-0011): kind 5's `init` compares the creator with `msg.sender`, the factory (`initialize`
        // checked it; DELEGATECALL keeps it), in `PqzWrappedLib` (the pool rule) and `PqzStateLib` (the key kind and PQZL
        // rules): 0 -> 1 each
        assertEq(_count("src/pqz/PqzWrappedLib.sol", "msg.sender", false), 1, "PqzWrappedLib: the public creator check");
        assertEq(_count("src/pqz/PqzStateLib.sol", "msg.sender", false), 1, "PqzStateLib: the public creator check");
        // public wraps B3 (PWR-0011): `init` compares the creator with `msg.sender`, the factory (`initialize` checked it;
        // DELEGATECALL keeps it): 0 -> 1
        assertEq(
            _count("src/zether/ZetherWrappedLib.sol", "msg.sender", false),
            1,
            "ZetherWrappedLib: the public creator check"
        );
        // T66b §4.2: the DEX's `_caller` (its designator refusal and its return) moved to `SCaaSDexGovernance`, shared with D
        assertEq(
            _count("src/dex/SCaaSDex.sol", "msg.sender", false),
            12,
            "SCaaSDex: the factory check, the self-call guard x2, the submitter x9"
        );
        assertEq(
            _count("src/dex/SCaaSDexAdmin.sol", "msg.sender", false),
            2,
            "SCaaSDexGovernance: _caller x2 (with its designator refusal)"
        );
        // ua-mtx-merge T2: 4 -> 3, the address `mtxRelayFee` (its struct's relayer) left for legacy/ua-mtx-merge/
        assertEq(
            _count("src/metatx/MetaTokenBase.sol", "msg.sender", false),
            3,
            "MetaTokenBase: factory check in initialize; the relayer of mtxRelayFee (the payment's word and `_relayHash`), bound to the direct caller"
        );
        assertEq(_count("src/metatx/NormalTokenCore.sol", "msg.sender", false), 0, "NormalToken");
        // ua-mtx-merge T26: 2 -> 3, the submitter as the fee leg of `_regFeeTo` (regulated-kinds spec §2.2, §3.2)
        assertEq(
            _count("src/metatx/WrappedTokenCore.sol", "msg.sender", false),
            3,
            "WrappedToken: mtxWrapOrder submitter x3 (CTR-TOK-20: the pull, the fee mint, the fee leg's hook; ua-mtx-merge T3: 4 -> 2, the address wrap order to legacy, R39)"
        );
        // governance T8 (spec §6.1, GD-20): `_addLeg` asks the factory, `msg.sender` through the DELEGATECALL, `isRegisteredToken`
        assertEq(
            _count("src/metatx/WrappedLib.sol", "msg.sender", false),
            1,
            "WrappedLib: the factory in _addLeg's leg check (CTR-GOV-05)"
        );
        assertEq(_count("src/trade/TradeLib.sol", "msg.sender", false), 0, "TradeLib: the caller is a parameter");
        assertEq(_count("src/governance/GovernanceLib.sol", "msg.sender", false), 0, "GovernanceLib");
        assertEq(_count("src/hedera/HederaLib.sol", "msg.sender", false), 0, "HederaLib");
        assertEq(_count("src/zether/ZetherLayer.sol", "msg.sender", false), 0, "ZetherLayer");
        assertEq(_count("src/zether/ZetherLib.sol", "msg.sender", false), 0, "ZetherLib");
        assertEq(_count("src/zether/NormalZetherTokenCore.sol", "msg.sender", false), 0, "NormalZetherToken");
        // PWR-0011's other half, which must run after `_initPool` (`ZetherWrappedLib` keeps the first): inside `_initRaw` only, where
        // `msg.sender` is the factory `initialize` checked: 0 -> 1
        assertEq(
            _count("src/zether/WrappedZetherTokenCore.sol", "msg.sender", false),
            1,
            "WrappedZetherToken: the public creator check after the pool's init"
        );
        // governance T10b / T11 (CTR-GOV-0001 and CTR-GOV-0015 Changes): the subject of a governance check is the caller's native
        // id, or, from the release's GOV_ROUTER, the UA the router names; the router names it only to its live target
        assertEq(
            _count("src/governance/GovernanceBase.sol", "msg.sender", false),
            2,
            "GovernanceBase: _govSubject's router compare and the subject asked of it"
        );
        assertEq(
            _count("src/governance/GovernanceRouterBase.sol", "msg.sender", false),
            3,
            "GovernanceRouterBase: subject()'s target compare, the event relayer (ua-mtx-merge T7: 3 -> 2, _mtxCall to legacy); the keyed cancel 2 -> 3: its event relayer; CTR-GOV-0038: 7 -> 3, _preAt's four reads to GovernanceRouterLib"
        );
        assertEq(
            _count("src/governance/GovernanceRouterLib.sol", "msg.sender", false),
            4,
            "GovernanceRouterLib: preAt's relayer binding (compare, error, designator refusal) and default fee recipient (G1, CTR-GOV-33)"
        );
        assertEq(_count("src/governance/RoleHolderLevelLib.sol", "msg.sender", false), 0, "RoleHolderLevelLib");
        // CTR-GOV-0037: `GovernanceBaseCore`'s holder read, in the libraries of the auditor list's setters
        assertEq(
            _count("src/pqz/PqzAuditorLib.sol", "msg.sender", false),
            4,
            "PqzAuditorLib: _holder's router compare, the subject asked of it, the designator refusal and the padded caller"
        );
        assertEq(
            _count("src/zether/ZetherAuditorLib.sol", "msg.sender", false),
            4,
            "ZetherAuditorLib: the setters' subject as GovernanceBase._govSubject (the router compare, the subject asked of it, the designator refusal, the native id)"
        );
        assertEq(
            _count("src/metatx/FaceLedgerLib.sol", "msg.sender", false), 0, "FaceLedgerLib: the caller is a parameter"
        );
        assertEq(_count("src/governance/GovernanceRouter.sol", "msg.sender", false), 0, "GovernanceRouter");
        // ua-mtx-merge T3b (Q6): every authority check reads `_subject()` (CTR-ACC-0012), none `msg.sender`
        assertEq(_count("src/wallet/MandateWallet.sol", "msg.sender", false), 0, "MandateWallet");
        assertEq(_count("src/hedera/HederaMandateWallet.sol", "msg.sender", false), 0, "HederaMandateWallet");
        // ua-mtx-merge T27: the subject is `_govSubject()`, passed to `RegulatedLib` as a word (F-05)
        assertEq(_count("src/regulated/RegulatedBase.sol", "msg.sender", false), 0, "RegulatedBase");
        assertEq(_count("src/regulated/RegulatedLib.sol", "msg.sender", false), 0, "RegulatedLib");
        assertEq(_count("src/regulated/ConfTaxLib.sol", "msg.sender", false), 0, "ConfTaxLib");
        assertEq(_count("src/pqz/PqzTaxLib.sol", "msg.sender", false), 0, "PqzTaxLib");
        assertEq(_count("src/pqz/PqzSecondAuditorTaxLib.sol", "msg.sender", false), 0, "PqzSecondAuditorTaxLib");
        assertEq(_count("src/pqz/PqzTaxLayer.sol", "msg.sender", false), 0, "PqzTaxLayer");
        assertEq(
            _count("src/pqz/pool/PqzPoolTaxLib.sol", "msg.sender", false),
            1,
            "PqzPoolTaxLib: the relayer named by the open struct, as the untaxed step B's"
        );
        assertEq(
            _count("src/pqz/pool/PqzPoolSecondAuditorLib.sol", "msg.sender", false),
            1,
            "PqzPoolSecondAuditorLib: the relayer named by the open struct, one check for its three entries and the taxed one"
        );
        assertEq(
            _count("src/pqz/pool/PqzPoolSecondAuditorTaxLib.sol", "msg.sender", false), 0, "PqzPoolSecondAuditorTaxLib"
        );
        assertEq(_count("src/regulated/WrappedRegulatedTokenCore.sol", "msg.sender", false), 0, "WrappedRegulatedToken");
        assertEq(
            _count("src/regulated/WrappedPqzRegulatedTokenCore.sol", "msg.sender", false), 0, "WrappedPqzRegulatedToken"
        );
        assertEq(_count("src/regulated/NormalRegulatedTokenCore.sol", "msg.sender", false), 0, "NormalRegulatedToken");
        assertEq(
            _count("src/regulated/NormalPqzRegulatedTokenCore.sol", "msg.sender", false), 0, "NormalPqzRegulatedToken"
        );
    }

    /// CTR-MTX-0018: an external self-call (`this.f(…)`) inside an allowlisted body would let a guarded callee consume
    /// the ticket for an unguarded body and defeat `_selfCall`'s fail-closed check. The only `this.` uses are
    /// `this.<fn>.selector` reads; T66b 4.1 wrote them `I<X>.<fn>.selector` (the cores inherit no interface), so the
    /// non-vacuity count reads the `.selector` reads of either form (0 `this.` reads in FILES since 4.1).
    function test_noExternalSelfCalls() public view {
        uint256 all;
        // T66b 4.1 also writes an external self-call as `I<X>(address(this)).f(...)`: counted with `this.f(...)`
        for (uint256 i; i < FILES.length; ++i) {
            assertEq(_count(FILES[i], "this.", true) + _count(FILES[i], "address(this)).", false), 0, FILES[i]);
            all += _count(FILES[i], "this.", false) + _selectorReads(FILES[i]);
        }
        assertGt(all, 0);
        // ua-mtx-merge MD-6: three files read `this.` outside a selector on purpose, outside any allowlisted body
        assertEq(
            _count("src/pqz/PqzLayer.sol", "this.", true) + _count("src/pqz/PqzLayer.sol", "address(this)).", false),
            0,
            "PqzLayer: none since `verifyTransferAmount` left it for `PqzViewLib` (SAU-0037)"
        );
        assertEq(
            _count("src/pqz/PqzViewLib.sol", "this.", true)
                + _count("src/pqz/PqzViewLib.sol", "address(this)).", false),
            1,
            "PqzViewLib: `try IPqzDisclosureStatement(address(this)).disclosureStatement` (a view of the token on itself)"
        );
        assertEq(
            _count("src/pqz/PqzAuditorLib.sol", "address(this)).", false),
            1,
            "PqzAuditorLib: `IFactoryOf(address(this)).factory()`, the core's immutable read from its library (a view)"
        );
        assertEq(
            _count("src/zether/ZetherAuditorLib.sol", "this.", true)
                + _count("src/zether/ZetherAuditorLib.sol", "address(this)).", false),
            1,
            "ZetherAuditorLib: `IFactoryOf(address(this)).factory()` in _delay, a view of the token's own word"
        );
        assertEq(
            _count("src/dex/SCaaSDex.sol", "this.", true),
            2,
            "SCaaSDex: `abi.encodeCall(this.settleOne / this.exchangeOne, ...)`, calldata for its own `_selfCall`"
        );
    }
}

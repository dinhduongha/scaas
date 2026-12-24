// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {kindArgs} from "../../script/KindModules.sol";

import {Test} from "forge-std/Test.sol";
import {GovernanceBits as B} from "../../src/governance/GovernanceBits.sol";
import {NormalRegulatedToken} from "../../src/regulated/NormalRegulatedToken.sol";
import {plainEnv, regArgs} from "../helpers/Catalogue.sol";

/// @notice `smartcontracts/vectors/governance/governance_bits.json` (spec 2026-11-02-governance §1.2, §1.8, §4.3, §5.5; plan T14):
///         bit → name → type → disclosure sentence, rows 0-24 of the global band (bits 25-127 are free, 128-255 the application's,
///         labelled by `bitLabel`, CTR-GOV-0010's Change of 2026-11-04: no row). Written from `GovernanceBits` and the kinds' masks;
///         `WRITE_BITS=true forge test --match-path test/governance/GovBitsVector.t.sol` rewrites it, otherwise the file must equal
///         what this test builds. Every client reads the file (`clientkeys`, `ua-rs` and its wrappers, `ua-py`, `ua-go`, `ua-cs`,
///         `ua-dart`). One row per line: `ua-rs` finds a row by its line. ua-mtx-merge T34 (regulated-kinds spec §7; CTR-GOV-0017,
///         CTR-GOV-0020): the regulated rows name their kinds (`kinds`, `RegulatedBase`'s masks) and holder rule (`holder`:
///         `contractOrMsig`, RK-1, or `any`, bits 5 and 22); bit 21 has no entry; bit 22 `OPERATOR_TRANSFER`; the decoy-fee sentence.
///         Group 3h T61: bit 24 `PQZ_PROOF` (kinds 4, 5, 12, 13; any holder; PQZ proof path spec §5). Group 3l: bits 25
///         `WRAP_LIMIT`, 26 `WRAP_LIST`, 27 `REDEEMER` (the hybrids of 1, 3, 5, 9, 11, 13; wrap limits spec 2026-11-10 §2, §9).
///         Round 3s: bit 28 `KYC`. CTR-DEX-0032 (owner 2026-11-12): bit 29 `CLOSED_MARKETS`, the DEX's capability (no kinds row).
///         Round 3zb + 3zc (spec 2026-11-13-burner-wrap-caps.md §1, §4): bit 30 `BURNER` (a power, kinds 0, 2, 4, 8, 10, 12, any
///         holder, CTR-GOV-0029), bit 31 `SUPPLY_CAP_ADJUSTABLE` (a capability, kinds 1, 3, 5, 9, 11, 13, CTR-GOV-0030); bit 1's hybrid
///         sentence gains a bracket printed while bit 31 is set; `sentences.wrapCap`, selected by `maxWrapSupply() != 0`.
contract GovBitsVectorTest is Test {
    string constant OUT = "../vectors/governance/governance_bits.json";

    /// The bits that have holders on some kind of this release (`_roleBits()` of `NORMAL*`, `WRAPPED*`, `SCaaSDex`).
    uint256 constant ROLES = B.NORMAL_ROLES | B.WRAPPED_ROLES | B.DEX_BITS | B.REGULATED_ROLES
        | (1 << B.OPERATOR_TRANSFER) | (1 << B.TAX) | (1 << B.PQZ_PROOF) | (1 << B.ALLOWLIST) | (1 << B.DENYLIST)
        | B.AUDITOR_BITS | B.CONF_TAX_BITS;
    /// The last row (CTR-GOV-0020).
    uint256 constant LAST = B.TAX_ACCOUNT; // CTR-GOV-0036 (was B.AUDITOR, CTR-GOV-0031; B.SUPPLY_CAP_ADJUSTABLE, CTR-GOV-0030; B.CLOSED_MARKETS, CTR-DEX-0032; …)
    /// `RegulatedBase`'s masks (internal there), composed from the same constants: the bits 8-13 add, without `ALLOWLIST` on
    /// 10-13 (CTR-GOV-0017); the contract-only ones (an `msig` UA counts, RK-1), without `FREEZE` (CTR-GOV-0038); bits 5 and 22 any holder. Kind 8's `validBits()` is
    /// held to `REG` below, kinds 9 and 13 in `RegulatedSkeleton.test_masks`.
    uint256 constant REG = B.REGULATED | (1 << B.RECORD) | (1 << B.MODERATE) | (1 << B.OPERATOR_TRANSFER)
        | (1 << B.TAX);
    uint256 constant REG_CONFIDENTIAL = REG & ~(uint256(1) << B.ALLOWLIST);
    uint256 constant REG_CONTRACT_ONLY = B.REGULATED_ROLES & ~(uint256(1) << B.FREEZE);
    uint256 constant REG_ROLES =
        B.REGULATED_ROLES | (1 << B.ALLOWLIST) | (1 << B.DENYLIST) | (1 << B.OPERATOR_TRANSFER) | (1 << B.TAX);

    uint256 private _next;

    /// One row. `type` is checked against the masks where they decide it: a role bit is a power, an always-locked bit a capability.
    function _row(uint256 bit, string memory name, string memory ty, string memory sentences)
        private
        returns (string memory)
    {
        assertEq(bit, _next, "rows in bit order, none missing");
        _next = bit + 1;
        if (ROLES & (1 << bit) != 0) assertEq(ty, "power", name);
        if (B.ALWAYS_LOCKED & (1 << bit) != 0) assertEq(ty, "capability", name);
        // CTR-GOV-0031: bit 32's row says when each of its sentences prints
        string memory when = bit == B.AUDITOR
            ? ', "sentencesWhen": "atOnce while max(noticePeriod(), grantDelay()) is 0; singleKey per holder whose registry kind is a single key; locked while bit 32 is locked and admin() is 0."'
            : "";
        return string.concat(
            '    {"bit": ',
            vm.toString(bit),
            ', "name": "',
            name,
            '", "type": "',
            ty,
            '", ',
            _regulated(bit),
            '"sentences": {',
            sentences,
            "}",
            when,
            "}",
            bit == LAST ? "\n" : ",\n"
        );
    }

    /// The kinds a regulated bit is valid on (`REG` on 8 and 9, `REG_CONFIDENTIAL` on 10-13) and its
    /// holder rule: `contractOrMsig` for the contract-only regulated roles (an `msig` UA counts, RK-1), `any` for bits 5 and 22.
    function _regulated(uint256 bit) private pure returns (string memory r) {
        uint256 m = 1 << bit;
        // group 3h T61: bit 24 is a PQZ kinds' bit (4, 5, 12, 13), any holder, never contract-only (spec §5, O10)
        if (bit == B.PQZ_PROOF) return '"kinds": [4, 5, 12, 13], "holder": "any", ';
        // group 3l: the hybrids of the wrapped kinds; 25 a capability, 26 and 27 any holder (spec §2)
        if (bit == B.WRAP_LIMIT) return '"kinds": [1, 3, 5, 9, 11, 13], ';
        if (bit == B.WRAP_LIST || bit == B.REDEEMER) return '"kinds": [1, 3, 5, 9, 11, 13], "holder": "any", ';
        // round 3zb + 3zc: 30 a power of the Normal kinds, any holder; 31 a capability of every wrapped kind
        if (bit == B.BURNER) return '"kinds": [0, 2, 4, 8, 10, 12], "holder": "any", ';
        if (bit == B.SUPPLY_CAP_ADJUSTABLE) return '"kinds": [1, 3, 5, 9, 11, 13], ';
        // the setAuditor round (CTR-GOV-0031): a power of the confidential kinds, any holder
        if (bit == B.AUDITOR) return '"kinds": [2, 3, 4, 5, 10, 11, 12, 13], "holder": "any", ';
        // the taxed confidential payment (CTR-GOV-0035, CTR-GOV-0036): 33 any holder; 34 contract-only, an `msig` UA counts
        if (bit == B.RELAY_FEE_MIN) return '"kinds": [10, 11, 12, 13], "holder": "any", ';
        if (bit == B.TAX_ACCOUNT) return '"kinds": [10, 11, 12, 13], "holder": "contractOrMsig", ';
        if (REG & m == 0) return "";
        r = REG_CONFIDENTIAL & m != 0 ? '"kinds": [8, 9, 10, 11, 12, 13], ' : '"kinds": [8, 9], ';
        if (REG_CONTRACT_ONLY & m != 0) return string.concat(r, '"holder": "contractOrMsig", ');
        if (REG_ROLES & m != 0) return string.concat(r, '"holder": "any", ');
    }

    function _one(string memory key, string memory text) private pure returns (string memory) {
        return string.concat('"', key, '": "', text, '"');
    }

    function _build() private returns (string memory j) {
        j = string.concat(
            "{\n",
            '  "note": "Generated by smartcontracts/evm/test/governance/GovBitsVector.t.sol (WRITE_BITS=true) from GovernanceBits and the kinds',
            " masks; never edit by hand. Spec 2026-11-02-governance 1.2, 1.8, 4.3, 5.5. A wallet prints one sentence per set bit of features()",
            " (sentences.all, or the one its class selects: bit 1 plain or hybrid on maxSupply() != 0, bit 5 public or confidential by kind).",
            " type: capability (no holder), power (has holders), unused, reserved. kinds: the token kinds a regulated bit, bit 24, bits 25-27 (hybrids only), 30, 31, 32, 33 or 34 is valid on;",
            " holder: contractOrMsig (a native id with code or a threshold msig UA, sentences.msig) or any. Bits 35-127 are free; bits 128-255 are the application",
            " contract's own, the word is bitLabel(bit), never a row here (CTR-GOV-10 Change, owner 2026-11-04). {x} is a value the wallet",
            ' reads on chain.",\n',
            '  "version": 1,\n',
            '  "bits": [\n'
        );
        j = string.concat(
            j,
            _row(
                B.PAYABLE,
                "PAYABLE",
                "capability",
                _one("all", "Anyone may pay through the pay entries; always locked.")
            )
        );
        j = string.concat(
            j,
            _row(
                B.MINTABLE,
                "MINTABLE",
                "power",
                string.concat(
                    _one("plain", "A holder of this power creates new units, within its grant."),
                    ", ",
                    _one(
                        "hybrid",
                        unicode"This token is not fully backed. Supply, wraps included, is capped at {maxSupply}; at the cap, deposits stop. [Its issuer can mint up to {maxSupply − totalSupply} more units, and by filling the cap it can stop deposits.] [Its issuer can lower the rate with no top-up, which also leaves the reserve short.] Any unit, the issuer's included, redeems for the underlying at the rate while the reserve lasts, first come, with no share and no queue. When the reserve is empty your units stay valid, and redeeming the underlying on chain stops; your way out is then off chain. [The cap {maxSupply} can be changed by the admin: see bit 31.]"
                    ),
                    ", ",
                    _one(
                        "hybridBrackets",
                        "Printed when maxSupply() != 0, before a wrap. The first bracket prints only while bit 1 is set, the second only while bit 3 is set, the third only while bit 31 is set."
                    )
                )
            )
        );
        j = string.concat(
            j,
            _row(
                B.BURNABLE,
                "BURNABLE",
                "capability",
                _one("all", "Any holder of units may destroy its own; always locked.")
            )
        );
        j = string.concat(
            j,
            _row(
                B.RATE_ADJUSTABLE,
                "RATE_ADJUSTABLE",
                "power",
                _one("all", "A holder changes a conversion rate under the rate timelock; the holder is a contract.")
            )
        );
        j = string.concat(
            j, _row(B.WRAP_DISABLEABLE, "WRAP_DISABLEABLE", "power", _one("all", "A holder closes an inflow, one-way."))
        );
        j = string.concat(
            j,
            _row(
                B.FREEZE,
                "FREEZE",
                "power",
                string.concat(
                    _one(
                        "public",
                        "A holder stops one account from sending, bounded in time: that account in any role, the envelope from of a meta-tx op included."
                    ),
                    ", ",
                    _one(
                        "confidential",
                        "A holder stops one account from sending, bounded in time: that account as a proof's sender; an envelope from is not read."
                    )
                )
            )
        );
        j = string.concat(
            j,
            _row(
                B.FORCE,
                "FORCE",
                "power",
                _one(
                    "all",
                    "A holder moves units out of a frozen account to a recorded beneficiary; public balances only."
                )
            )
        );
        j = string.concat(
            j,
            _row(
                B.PAUSE,
                "PAUSE",
                "power",
                _one(
                    "all",
                    "A holder stops transfers, mints, wraps, shields, unshields and every relayed fee, bounded in time; unwrap of public units, holder burn, a forced transfer and roll-over are never paused."
                )
            )
        );
        j = string.concat(
            j,
            _row(
                B.ALLOWLIST,
                "ALLOWLIST",
                "power",
                string.concat(
                    _one(
                        "on",
                        "Only listed accounts may hold and move this token's public balance: an unlisted account can neither send, receive, burn nor unwrap, contracts such as the DEX included; a holder of this power lists or unlists an account at once. Once on, this check is never switched off."
                    ),
                    ", ",
                    _one(
                        "enableable",
                        "The admin can switch on an allow list at any time, at once, with no notice but the event; it is never switched off."
                    )
                )
            )
        );
        j = string.concat(
            j,
            _row(
                B.DENYLIST,
                "DENYLIST",
                "power",
                string.concat(
                    _one(
                        "on",
                        "An account on the deny list can neither send, receive, burn nor unwrap this token's public balance, contracts such as the DEX included; a holder of this power denies or clears an account at once. Unlike a freeze it has no end date and no record behind it, and a single key may hold this power. Once on, this check is never switched off."
                    ),
                    ", ",
                    _one(
                        "confidential",
                        "On a confidential kind a denied account still receives shielded credits and each leg's decoyFee; its public balance, its sends and its unshields are stopped."
                    ),
                    ", ",
                    _one(
                        "enableable",
                        "The admin can switch on a deny list at any time, at once, with no notice but the event; it is never switched off."
                    )
                )
            )
        );
        j = string.concat(
            j,
            _row(
                B.RECORD,
                "RECORD",
                "power",
                _one(
                    "all",
                    "A holder writes a compliance record another power relies on; one holder is refused both this and FORCE."
                )
            )
        );
        j = string.concat(
            j,
            _row(B.LISTING, "LISTING", "power", _one("all", "A holder decides what this instance trades or accepts."))
        );
        j = string.concat(
            j,
            _row(
                B.FEE_ROUTING,
                "FEE_ROUTING",
                "power",
                _one("all", "A holder decides who receives this instance's fees, never how much.")
            )
        );
        j = string.concat(j, _row(13, "", "unused", _one("all", "Never allocated, never reused.")));
        j = string.concat(j, _row(14, "", "unused", _one("all", "Never allocated, never reused.")));
        j = string.concat(
            j, _row(15, "ARBITRATE", "reserved", _one("all", "Reserved name, no spec behind it, no meaning yet."))
        );
        j = string.concat(
            j, _row(16, "CORRECT", "reserved", _one("all", "Reserved name, no spec behind it, no meaning yet."))
        );
        j = string.concat(
            j,
            _row(
                B.RESCUABLE,
                "RESCUABLE",
                "capability",
                _one("all", "Anyone may move what this instance does not owe to rescueTo(); always locked.")
            )
        );
        j = string.concat(
            j, _row(18, "PUBLISH", "power", _one("all", "A holder adds a release or an environment to a catalogue."))
        );
        j = string.concat(
            j,
            _row(
                19,
                "DEPRECATE",
                "power",
                _one("all", "A holder marks a release unusable for new instances, never undone.")
            )
        );
        j = string.concat(
            j, _row(20, "ENABLE_KIND", "power", _one("all", "A holder turns a catalogue kind on or off."))
        );
        j = string.concat(
            j,
            _row(
                B.MODERATE,
                "MODERATE",
                "power",
                _one(
                    "all",
                    "A power with no entry yet: its meaning, hierarchical moderation, is still open (owner 2026-11-05); a holder can do nothing with it."
                )
            )
        );
        j = string.concat(
            j,
            _row(
                B.OPERATOR_TRANSFER,
                "OPERATOR_TRANSFER",
                "power",
                _one(
                    "all",
                    "A holder moves public units out of an account to another, no record, within its grant, subject to FREEZE, PAUSE and the receiver check; any holder, a person's key included."
                )
            )
        );
        j = string.concat(
            j,
            _row(
                B.TAX,
                "TAX",
                "power",
                string.concat(
                    _one(
                        "all",
                        "Any holder (an EOA too) sets the tax recipient and the one PERCENT rate; a rate increase waits the factory's notice period (shown; it may be 0 on a test chain), a decrease is immediate and makes PERCENT payments in flight fail; a recipient change is immediate and is not signed by the payer; an AMOUNT tax is the payer's signed figure, unchecked by the contract; the owner can stop tax collection at once."
                    ),
                    ", ",
                    _one(
                        "confidential",
                        "On kinds 10 to 13 a holder also sets the terms of the taxed confidential payment: its tax classes, the default tax account and minAmt, the least net amount of such a payment. A tightening of a class, its retirement and a raise of minAmt wait the factory's notice period; every other change is immediate; a payment in flight whose terms changed is refused."
                    )
                )
            )
        );
        j = string.concat(
            j,
            _row(
                B.PQZ_PROOF,
                "PQZ_PROOF",
                "power",
                _one(
                    "all",
                    "A holder chooses whether the token also logs each later debit's proof as an event, keeps the public fee of each later taxed payment in its state, or neither: the proof is then in the transaction's calldata only. Calldata and events live in the chain's history. Disabling the bit keeps the current choice for good."
                )
            )
        );
        j = string.concat(
            j,
            _row(
                B.WRAP_LIMIT,
                "WRAP_LIMIT",
                "capability",
                _one(
                    "all",
                    "The admin may limit wraps and unwraps per leg: a short and a long fixed window per direction, per account and optionally for all accounts together, counted in the underlying moved in quanta of 10^unitExp of the leg; it may require that an account unwraps at most what it wrapped net of its unwraps (rounded against the account), and let that entitlement decay linearly to 0 over a horizon counted from a weighted-average start (an unwrap and a new wrap make the start younger). Tightening the unwrap side and loosening the wrap side wait the factory's notice period {noticePeriod} (0: at once); the rest applies at once. A window can pass up to twice its cap across its boundary; per-account limits can be split across accounts; a token-wide unwrap cap can be used up by one holder; an account that wrapped before the first configuration has no entitlement; units the issuer mints never count; after a rate rise the extra underlying is not redeemable under the rule; an account with unused entitlement can unwrap other holders' units; a shielded account is a separate account from the public one that wrapped."
                )
            )
        );
        j = string.concat(
            j,
            _row(
                B.WRAP_LIST,
                "WRAP_LIST",
                "power",
                _one(
                    "all",
                    "The admin may let only listed accounts wrap, or only listed accounts unwrap (turning the unwrap list on waits the notice period); any holder of this power adds or removes an account at once, which can stop that account's unwraps at once."
                )
            )
        );
        j = string.concat(
            j,
            _row(
                B.REDEEMER,
                "REDEEMER",
                "power",
                _one(
                    "all",
                    "A holder unwraps beyond its net-wrapped entitlement, within its grant's budget in the leg's units and the unwrap limits; it can take reserve that other holders' entitlements count on. A revoke is immediate."
                )
            )
        );
        j = string.concat(
            j,
            _row(
                B.KYC,
                "KYC",
                "capability",
                string.concat(
                    _one(
                        "all",
                        "No holder, parameters complianceRegistry(), requiredFlags() and deniedFlags(): a receiver of a public balance must hold requiredFlags and none of deniedFlags in that ComplianceRegistry, pinned at creation. The admin can switch it on at once, and off after grantDelay. Read complianceRegistry(), never registry(), which is the UA registry."
                    ),
                    ", ",
                    _one(
                        "enableable",
                        "The admin can switch on the compliance registry check at any time, at once, with no notice but the event."
                    )
                )
            )
        );
        // CTR-DEX-0032 (owner 2026-11-12): the DEX's closed markets, a capability with no holder, off by default
        j = string.concat(
            j,
            _row(
                B.CLOSED_MARKETS,
                "CLOSED_MARKETS",
                "capability",
                _one(
                    "all",
                    "No holder, on a DEX: it settles only pairs it lists (setMarket) and its exchange path takes only tokens it knows; off, any pair and any token. Set and lockable only at creation; the admin can switch it off for good unless locked, never on again."
                )
            )
        );
        // round 3zb (CTR-GOV-0029): the burner role, exclusive with bit 2
        j = string.concat(
            j,
            _row(
                B.BURNER,
                "BURNER",
                "power",
                string.concat(
                    _one(
                        "all",
                        "Only a holder of this power destroys units, and only its own, within its grant; nobody else can burn. [The admin can switch it off for good, after which nobody burns.] [It can never be switched off.]"
                    ),
                    ", ",
                    _one(
                        "allBrackets",
                        "The first bracket prints while bit 30 is not locked, the second while it is (lockedFeatures())."
                    )
                )
            )
        );
        // round 3zc (CTR-GOV-0030): the admin's two supply caps
        j = string.concat(
            j,
            _row(
                B.SUPPLY_CAP_ADJUSTABLE,
                "SUPPLY_CAP_ADJUSTABLE",
                "capability",
                _one(
                    "all",
                    "The admin can raise or lower maxSupply() (when not 0) and maxWrapSupply() after grantDelay {grantDelay} (0: at once), never below totalSupply() / totalWrapped(); the admin can give this up for good. Without this bit both caps are fixed. A lower cap applies only if supply is still under it when the admin applies it."
                )
            )
        );
        // the setAuditor round (CTR-GOV-0031, owner 2026-11-17): the holder replaces the auditor after the delay
        j = string.concat(
            j,
            _row(
                B.AUDITOR,
                "AUDITOR",
                "power",
                string.concat(
                    _one(
                        "all",
                        "A holder can replace this token's auditor with one that consents: the new auditor reads every later transfer that includes the auditor, never an earlier one. Each replacement is announced on chain, takes two calls of the same holder (two uses of its grant) and applies only after {auditorDelay}, the longer of the factory's notice period and this token's grant delay; the admin can stop it at once by revoking the holder before it applies. A token without an auditor never gains one."
                    ),
                    ", ",
                    _one(
                        "atOnce",
                        "This token's delay is 0: a holder of this power replaces the auditor at once, with no notice."
                    ),
                    ", ",
                    _one(
                        "singleKey",
                        "A holder of this power is a single key: that one key can redirect who reads later transfers, after the delay. A threshold (msig) holder is recommended."
                    ),
                    ", ",
                    _one(
                        "locked",
                        "This power can never be switched off, and its admin is gone: nobody can revoke its holders."
                    )
                )
            )
        );
        // the taxed confidential payment (owner 2026-12-22, CTR-GOV-0035, CTR-GOV-0036)
        j = string.concat(
            j,
            _row(
                B.RELAY_FEE_MIN,
                "RELAY_FEE_MIN",
                "power",
                _one(
                    "all",
                    "Any holder (an EOA too) sets the minimums of a hidden relayer fee of a taxed confidential payment: a fixed one or a rate of the net amount, never both. A raise waits the factory's notice period, any other change is immediate; without this bit both stay as they are."
                )
            )
        );
        j = string.concat(
            j,
            _row(
                B.TAX_ACCOUNT,
                "TAX_ACCOUNT",
                "power",
                _one(
                    "all",
                    "A holder chooses, per seller and at once, the account that receives the tax of later taxed confidential payments to that seller; a seller without an entry has the token's default. It moves no balance. Without this bit the entries stay as they are."
                )
            )
        );
        j = string.concat(
            j,
            "  ],\n",
            '  "sentences": {\n',
            '    "delegable": "Can add unlimited leaves at once, sharing a remaining budget of {N}.",\n',
            '    "leg": "Its issuer can stop unwraps of this leg.",\n',
            unicode'    "wrapCap": "Deposits stop when {maxWrapSupply} units are outstanding through wraps; {maxWrapSupply − totalWrapped} can still be wrapped now. [This limit is fixed.] [The admin can change it: see bit 31.]",\n',
            '    "wrapCapWhen": "Printed when maxWrapSupply() != 0 (pure wraps and hybrids), before a wrap; the first bracket prints while bit 31 is not set, the second while it is (round 3zc, CTR-GOV-30).",\n',
            '    "legWhen": "Per leg of underlyings() that is a registered token with bit 5, 7, 8, 9 or 28 set, or one of 8, 9, 28 enableable on it (spec 1.8 step 6; round 3s: read the leg\'s features() and lockedFeatures() live).",\n',
            '    "enableableWhen": "Bit 8, 9 or 28 is enableable when it is valid for the kind, not set, not locked (off), admin() is not 0, and for 28 complianceRegistry() is not 0 (round 3s, CTR-GOV-24). A wallet prints the bit\'s enableable sentence then, and never for a bit locked off.",\n',
            '    "grantDelay": "grantDelay delays an address, never who controls it.",\n',
            '    "grantDelayWhen": "Once, for every holder that is a contract (CTR-GOV-15).",\n',
            '    "msig": "On a regulated kind a holder of bit 6, 7, 10, 21 or 34 is a contract: a native id with code or a threshold (msig) UA; a single-key UA is refused (RK-1). Bit 5 takes any holder; an msig or a contract is recommended.",\n',
            '    "decoyFee": "A multi-recipient shielded transfer pays each leg its decoyFee unchecked: a frozen or denied account named as a leg still receives it, bounded only by minDecoyFee <= d < 2^64, and one leg is enough to reach a denied account\'s public balance.",\n',
            '    "decoyFeeWhen": "On kinds 10-13 with bit 5, 9 or 28 set (CTR-GOV-17; round 3s: denied by the token\'s list or by the registry)."\n',
            "  }\n",
            "}\n"
        );
    }

    /// The file equals what the constants build; `WRITE_BITS=true` writes it first. A bit moved in `GovernanceBits` breaks the bit
    /// order; a type against the masks fails its row; an edit of the file fails the comparison.
    function test_bitsVectorEqualsTheConstants() public {
        string memory j = _build();
        assertEq(_next, LAST + 1, "rows 0-34");
        if (vm.envOr("WRITE_BITS", false)) vm.writeFile(OUT, j);
        assertEq(
            vm.readFile(OUT),
            j,
            "governance_bits.json is stale: WRITE_BITS=true forge test --match-path test/governance/GovBitsVector.t.sol"
        );
    }

    /// The regulated rows' masks are kind 8's: its `validBits()` is its base kind's plus `REG`.
    function test_regulatedRowsEqualKind8() public {
        address impl = address(new NormalRegulatedToken(address(this), kindArgs(8, address(this), regArgs())));
        assertEq(NormalRegulatedToken(impl).validBits(), B.NORMAL_BITS | REG);
    }

    /// The kinds' masks are what the rows say: every role bit and every valid bit of this release has a row with a name.
    function test_everyBitOfAKindHasANamedRow() public {
        string memory j = _build();
        uint256 all = ROLES | B.NORMAL_BITS | B.WRAPPED_BITS | B.DEX_VALID | REG | B.AUDITOR_BITS | B.CONF_TAX_BITS;
        for (uint256 bit; bit < 256; ++bit) {
            if (all & (1 << bit) == 0) continue;
            assertLe(bit, LAST, "a row exists");
            assertFalse(vm.parseJsonUint(j, string.concat(".bits[", vm.toString(bit), "].bit")) != bit, "row index");
            assertGt(
                bytes(vm.parseJsonString(j, string.concat(".bits[", vm.toString(bit), "].name"))).length, 0, "named"
            );
        }
    }
}

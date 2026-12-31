# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of CTR-PQZ-0082's and CTR-PQZ-0083's contract halves (`pqzProofCarry`; the proof's hash in every landing's record) and ua-rs's reader: record
runs/2026-12-30-pqz-proof-hash-<task>-mutants.txt (full output in the git-ignored .log beside it). runs/mutants_lib.py on
scripts/mutant_guard.py. Each mutant names its killing test and that test's failure text.
Usage: PH_TASK=<task> python3 runs/2026-12-30-pqz-proof-hash-mutants.py check | run [name ...]
Heavy commands run through scripts/capped. UNAUDITED tooling."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

EVM = "smartcontracts/evm"
CAPPED = "" if os.environ.get("CAPPED_SCOPE") else "../../scripts/capped "
SRC = f"{EVM}/src/pqz"
CORE = f"{SRC}/PqzCore.sol"
TAX = f"{SRC}/PqzTaxLib.sol"
STATE = f"{SRC}/PqzStateLib.sol"
LAYER = f"{SRC}/pool/PqzPoolLayer.sol"
TAXLAYER = f"{SRC}/PqzTaxLayer.sol"
LINK = f"{SRC}/pool/PqzPoolWithdrawLib.sol"
VIEWS = f"{SRC}/pool/PqzPoolViewLib.sol"
DEPOSIT = f"{SRC}/pool/PqzPoolDepositLib.sol"

FACADE = "clients/ua-rs/src/facade/pqz.rs"

SETTING = "test/pqz/PqzProofCarry.t.sol"
OFF = "test/pqz/pool/PqzPoolOffchain.t.sol"
CARRY = "test/pqz/pool/PqzPoolProofCarry.t.sol"
PTAX = "test/pqz/pool/PqzPoolTax.t.sol"
CTAX = "test/as/confidential/PqzTax.t.sol"
ROWS = "test/pqz/pool/PqzPoolLink.t.sol"
HID = "test/pqz/pool/PqzPoolWithdrawHidden.t.sol"
WD = "test/pqz/pool/PqzPoolWithdraw.t.sol"
RQ = "test/pqz/pool/PqzPoolRagequit.t.sol"
COMPLETE = "test/pqz/pool/PqzPoolDepositComplete.t.sol"
GOV = "test/governance/GovProofBit.t.sol"


def forge(path, name, contract=""):
    """One forge test at the default set, by its name in one file."""
    c = f" --match-contract '^{contract}$'" if contract else ""
    return f"cd {EVM} && {CAPPED}forge test --match-path '{path}'{c} --match-test '^{name}\\('"


def client(name, edits, text):
    """A mutant of ua-rs's slot 0 readers, by their unit test at the default features."""
    cmd = f"cd clients/ua-rs && {CAPPED}cargo test --locked -j 2 --lib -- slot_0_takes_the_proof_carry_the_contract_writes"
    return (name, [(FACADE, *e) for e in edits], cmd, text)


def row(name, edits, path, test, text, contract=""):
    return (name, edits, forge(path, test, contract), text)


DEBIT = "        $().debitRec[o.from][o.sendCounter].proofHash = o.proofHash;\n"
TDEBIT = "        PqzCore.$().debitRec[o.from][o.sendCounter].proofHash = ph;\n"
SPEND = "        PqzPoolStore.layout().spends[PqzPoolDigestLib.nfKey(nf)].proofHash = ph;\n"
STEPA = "        PqzPoolStore.layout().stepA[PqzPoolDigestLib.nfKey(nf)].proofHash = ph;\n"
HIDDEN = (
    "        _keepSpendProof(\n            w.nullifier,\n"
    "            _poolVerify(PqzPoolStmtLib.OP_WITHDRAW_HIDDEN, PqzPoolStmtLib.withdrawHidden(w, out), proof, pqzVerdict)\n        );\n"
)
VHIDDEN = "        _poolVerify(PqzPoolStmtLib.OP_WITHDRAW_HIDDEN, PqzPoolStmtLib.withdrawHidden(w, out), proof, pqzVerdict);\n"
STEP2 = "        PqzPoolStore.layout().deposits[n.depositNo].proofHash =\n            _poolVerify("
LINKW = "        r.proofHash = proofHash;\n"
HASHONLY = "if (PqzCore.$().pqzProofCarry == PqzCore.CARRY_HASH) "
OFFONLY = "if (PqzCore.$().pqzVerifyMode == PqzCore.OFFCHAIN) "
ONE = "test_carry_single_direct"
EACH = "test_proofHash_everyEntry"
SPLIT = "test_proofHash_stepsApart_pages"
EOA = "PqzPoolOffchainEoaTest"
K12 = "PqzPoolTax12Test"
T12 = "PqzTax12Test"
ARMS = "        (0, _) | (1, 1) => Ok(()),"
# a mutant that removes a refusal: the call lands
LANDS = "next call did not revert as expected"


def guarded(line, cond):
    return line.replace("        ", f"        {cond}", 1)


TASKS = {
    # which hash, and the debit record's write: dropped, on a `HASH` token only, on an `OFFCHAIN` token only
    "debit": [
        row(
            "empty-proof-accepted-on-a-PROOF-token",
            [(CORE, "        if ($().pqzProofCarry != CARRY_HASH) revert IPqzToken.PqzProofMissing();\n", "")],
            SETTING, ONE, "refused by name",
        ),
        row(
            "empty-proof-refused-on-a-HASH-token",
            [(CORE, "        if ($().pqzProofCarry != CARRY_HASH) revert", "        revert")],
            SETTING, ONE, "refused by name",
        ),
        row(
            "a-carried-proof-not-hashed",
            [(CORE, "        if (proof.length != 0) return keccak256(proof);\n        if ($().pqzProofCarry",
              "        if (proof.length != 0 && $().pqzProofCarry != CARRY_HASH) return keccak256(proof);\n        if ($().pqzProofCarry")],
            SETTING, ONE, "refused by name",
        ),
        row(
            "the-comparison-removed",
            [(CORE, "        if (pv.proofHash != ph) return 20;\n", "")],
            SETTING, ONE, "refused by name",
        ),
        row(
            "the-hash-of-the-empty-bytes",
            [(CORE, "        ph = pqzVerdict.pqzVerdict.proofHash;\n", "        ph = keccak256(proof);\n")],
            SETTING, ONE, "lands",
        ),
        row(
            "a-zero-hash-accepted",
            [(CORE, "        if (ph == 0) revert IPqzToken.PqzVerdictMismatch(4);\n", "")],
            SETTING, ONE, "refused by name",
        ),
        row("debit-write-dropped", [(CORE, DEBIT, "")], SETTING, ONE, "the proof's hash"),
        row(
            "debit-write-on-HASH-only",
            [(CORE, DEBIT, guarded(DEBIT, "if ($().pqzProofCarry == CARRY_HASH) "))],
            SETTING, ONE, "a PROOF token's",
        ),
        row(
            "debit-write-on-OFFCHAIN-only",
            [(CORE, DEBIT, guarded(DEBIT, "if (offchain) "))],
            SETTING, ONE, "a PRECOMPILE token's",
        ),
        row(
            "debit-write-skipped-when-carried",
            [(CORE, DEBIT, guarded(DEBIT, "if (proof.length == 0) "))],
            SETTING, ONE, "one record, with the proof or without",
        ),
        row(
            "debit-hash-of-another-string",
            [(CORE, DEBIT, DEBIT.replace("= o.proofHash;", "= keccak256(buf);"))],
            SETTING, ONE, "one record, with the proof or without",
        ),
    ],
    # the pool records' writes, one writer a record, the ragequit's hash
    "pool": [
        row("spend-write-dropped", [(LAYER, SPEND, "")], OFF, EACH, "the proof's", EOA),
        row("spend-write-on-HASH-only", [(LAYER, SPEND, guarded(SPEND, HASHONLY))], OFF, EACH, "the proof's", EOA),
        row("step-a-record-write-dropped", [(LAYER, STEPA, "")], OFF, SPLIT, "step B's", EOA),
        row("step-a-record-write-on-HASH-only", [(LAYER, STEPA, guarded(STEPA, HASHONLY))], OFF, SPLIT, "step B's", EOA),
        row("deposit-write-dropped", [(LAYER, STEP2, "        _poolVerify(")], OFF, "test_proofHash_depositSteps", "step 2's", EOA),
        row(
            "deposit-write-on-OFFCHAIN-only",
            [(LAYER, STEP2, "        bytes32 dh = _poolVerify("),
             (LAYER, "        PqzPoolDepositLib.complete(n.depositNo,",
              f"        {OFFONLY}PqzPoolStore.layout().deposits[n.depositNo].proofHash = dh;\n        PqzPoolDepositLib.complete(n.depositNo,")],
            COMPLETE, "test_step2_needsItsOp13Row", "CTR-PQZ-0083 on PRECOMPILE",
        ),
        row(
            "hidden-withdraw-write-dropped",
            [(LAYER, HIDDEN, VHIDDEN)],
            HID, "test_statement_rows", "from the payout's blob",
        ),
        row(
            "public-withdraw-write-on-OFFCHAIN-only",
            [(LAYER, SPEND, guarded(SPEND, OFFONLY))],
            WD, "test_statement_rows", "CTR-PQZ-0083 on PRECOMPILE",
        ),
        row(
            "ragequit-write-on-OFFCHAIN-only",
            [(LAYER, "        _keepSpendProof(r.nullifier, ph);\n", "        if (offchain) _keepSpendProof(r.nullifier, ph);\n")],
            RQ, "test_statement_rows", "CTR-PQZ-0083 on PRECOMPILE",
        ),
        row(
            "step-b-write-on-OFFCHAIN-only",
            [(LAYER, STEPA, guarded(STEPA, OFFONLY))],
            ROWS, "test_statement_rows", "step B's, from the payout's blob",
        ),
        row("link-write-dropped", [(LINK, LINKW, "")], OFF, EACH, "the proof's", EOA),
        row("link-write-on-HASH-only", [(LINK, LINKW, guarded(LINKW, "if (c.pqzProofCarry == PqzCore.CARRY_HASH) "))], OFF, EACH, "the proof's", EOA),
        row(
            "link-write-on-OFFCHAIN-only",
            [(LINK, LINKW, guarded(LINKW, "if (c.pqzVerifyMode == PqzCore.OFFCHAIN) "))],
            ROWS, "test_statement_rows", "the proof's hash on PRECOMPILE too",
        ),
        row(
            "step-b-into-the-spend",
            [(LAYER, STEPA, STEPA + SPEND)],
            OFF, SPLIT, "step A's, unchanged", EOA,
        ),
        row(
            "step-1-into-the-deposit",
            [(DEPOSIT, "        l.depositsOf[o.from].push(uint32(n));\n",
              "        d.proofHash = PqzCore.$().debitRec[o.from][o.sendCounter].proofHash;\n        l.depositsOf[o.from].push(uint32(n));\n")],
            OFF, "test_proofHash_depositSteps", "none before step 2", EOA,
        ),
        row(
            "step-2-into-the-debit",
            [(LAYER, "        PqzPoolDepositLib.complete(n.depositNo,",
              "        PqzPoolStore.Deposit storage pd = PqzPoolStore.layout().deposits[n.depositNo];\n"
              "        PqzCore.$().debitRec[pd.depositor][pd.sendCounter].proofHash = pd.proofHash;\n        PqzPoolDepositLib.complete(n.depositNo,")],
            OFF, "test_proofHash_depositSteps", "step 1's", EOA,
        ),
        row(
            "ragequit-signs-the-bytes-hash",
            [(LAYER, "        bytes32 ph = offchain ? PqzCore.offchainProofHash(proof, pqzVerdict) : keccak256(proof);\n",
              "        bytes32 ph = keccak256(proof);\n")],
            CARRY, EACH, "AuthRejected",
        ),
    ],
    # the taxed payments, and the pool's writes their tests read on a `PRECOMPILE` token
    "tax": [
        row("taxed-debit-write-dropped", [(TAX, TDEBIT, "")], CTAX, "test_proofHash_everyToken", "PRECOMPILE", T12),
        row(
            "taxed-debit-write-on-HASH-only",
            [(TAX, TDEBIT, guarded(TDEBIT, HASHONLY))],
            CTAX, "test_proofHash_everyToken", "PRECOMPILE", T12,
        ),
        row(
            "taxed-debit-write-on-OFFCHAIN-only",
            [(TAX, TDEBIT, guarded(TDEBIT, "if (offchain) "))],
            CTAX, "test_proofHash_everyToken", "PRECOMPILE", T12,
        ),
        row(
            "spend-write-on-OFFCHAIN-only",
            [(LAYER, SPEND, guarded(SPEND, OFFONLY))],
            PTAX, "test_proofHash_stepA_thenTaxed", "step A's, unchanged", K12,
        ),
        row(
            "step-a-record-write-on-OFFCHAIN-only",
            [(LAYER, STEPA, guarded(STEPA, OFFONLY))],
            PTAX, "test_proofHash_stepA_thenTaxed", "the taxed payment's", K12,
        ),
        row(
            "taxed-payment-into-the-spend",
            [(TAXLAYER, "        _poolTaxLib(PqzPoolTaxLib.spend.selector);\n",
              "        PqzPoolStore.Layout storage pl = PqzPoolStore.layout();\n        bytes32 nk = keccak256(abi.encode(b.nullifier));\n"
              "        pl.spends[nk].proofHash = pl.stepA[nk].proofHash;\n        _poolTaxLib(PqzPoolTaxLib.spend.selector);\n"),
             (TAXLAYER, "import {PqzPoolTaxLib} from", "import {PqzPoolStore} from \"./pool/PqzPoolStore.sol\";\nimport {PqzPoolTaxLib} from")],
            PTAX, "test_proofHash_stepA_thenTaxed", "step A's, unchanged", K12,
        ),
        row(
            "pool-precompile-hash-off-the-proof",
            [(LAYER, "                ph := keccak256(add(add(buf, 37), mload(statement)), proof.length)",
              "                ph := keccak256(add(add(buf, 36), mload(statement)), proof.length)")],
            PTAX, "test_proofHash_stepA_thenTaxed", "the taxed payment's", K12,
        ),
    ],
    # the setting at creation and `mtxSetProofStore`
    "setting": [
        row(
            "log-accepted-at-creation",
            [(STATE, "        if (c.pqzProofCarry == PqzCore.CARRY_HASH && c.proofStore == PqzCore.LOG) {\n            revert IPqzToken.ProofStoreNeedsProof();\n        }\n", "")],
            SETTING, "test_proofCarry_hashWithLog", LANDS,
        ),
        row(
            "log-accepted-by-the-setter",
            [(STATE, "        if (next == PqzCore.LOG && s.pqzProofCarry == PqzCore.CARRY_HASH) revert IPqzToken.ProofStoreNeedsProof();\n", "")],
            GOV, "test_setProofStore_logOnHashToken", LANDS,
        ),
        row(
            "a-third-value-accepted",
            [(STATE, "        if (c.pqzProofCarry > PqzCore.CARRY_HASH) revert IPqzToken.PqzProofCarryInvalid(c.pqzProofCarry); // CTR-PQZ-0082\n", "")],
            SETTING, "test_proofCarry_invalid", LANDS,
        ),
        row(
            "hash-accepted-on-precompile",
            [(STATE, "c.pqzOwnKey || c.pqzOpening || c.pqzProofCarry != 0)) {", "c.pqzOwnKey || c.pqzOpening)) {")],
            SETTING, "test_proofCarry_hashOnPrecompile", LANDS,
        ),
    ],
    # each view's field
    "views": [
        row("debit-record-view", [(f"{SRC}/PqzViewLib.sol", "        r.proofHash = d.proofHash;\n", "")], SETTING, ONE, "the proof's hash"),
        row("deposit-view", [(VIEWS, "        r.proofHash = d.proofHash;\n", "")], OFF, "test_proofHash_depositSteps", "step 2's", EOA),
        row("nullifier-view", [(VIEWS, "s.feeRecipient, s.proofHash);", "s.feeRecipient, bytes32(0));")], OFF, SPLIT, "step A's, unchanged", EOA),
        row("step-a-view", [(VIEWS, "        r.proofHash = s.proofHash;\n", "")], OFF, SPLIT, "step B's", EOA),
        row("link-view", [(VIEWS, " = (s.proofHash, s.pqzVerifierEpoch);", " = (bytes32(0), s.pqzVerifierEpoch);")], OFF, EACH, "the proof's", EOA),
    ],
    # ua-rs's readers of slot 0: one check, each side of it, and each reader without it
    "ua-rs": [
        client("client-refuses-HASH", [(ARMS, "        (0, _) => Ok(()),")], "pqzVerifyMode 1, pqzProofCarry 1"),
        client("client-takes-HASH-on-PRECOMPILE", [(ARMS, "        (0 | 1, _) => Ok(()),")], "pqzVerifyMode 0, pqzProofCarry 1"),
        client("client-takes-a-third-value", [(ARMS, "        (0, _) | (_, 1) => Ok(()),")], "pqzVerifyMode 1, pqzProofCarry 2"),
        client("client-modes-without-the-check", [("        proof_carry(slot0)?;\n", "")], "pqzVerifyMode 0, pqzProofCarry 1"),
        client("client-auditor-slot-without-the-check", [("    proof_carry(w)?;\n", "")], "the auditor's slot"),
    ],
}

if __name__ == "__main__":
    task = os.environ.get("PH_TASK", "")
    if task not in TASKS:
        sys.exit(f"PH_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-30-pqz-proof-hash")

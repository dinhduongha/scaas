# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""A gone member posts no message in a flat PqChat session (CTR-CHAT-0011, docs/contracts/pqchat.md#gone-member-post): the
mutants of `PqChat.postMessage`'s check, each killed by its named test.
python3 runs/2027-01-01-flat-session-gone-mutants.py check | run [name...]"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main  # noqa: E402

C = "smartcontracts/evm/src/pqchat/PqChat.sol"
F = "cd smartcontracts/evm && ../../scripts/capped forge test --match-path "
M = F + "test/pqchat/PqChatMessages.t.sol --match-test "
G = F + "test/pqchat/PqChatGas.t.sol --match-test test_gas_twoMembers"
LEFT = " || ep.left[m.sender]"
REMOVED = "(ep.removed != 0 && ep.removedOf[m.sender])"
CHECK = f"""{LEFT}
                || {REMOVED}
        ) revert PqChatNotMember(m.sender);
"""
RECORD = """        (bytes32 hm, bytes memory rec) = abi.decode(_record(PqChatLib.messageRecord.selector), (bytes32, bytes));
"""
NONCE = """        _useNonce(PqChatTypes.scopeMessage(m.epochId, m.sender, m.device), m.counter);
"""
LIST_ONLY = """
        ) revert PqChatNotMember(m.sender);
"""
LATE = f"        if (ep.left[m.sender] || {REMOVED}) revert PqChatNotMember(m.sender);\n"
HOME = "_s().epochs[m.sessionId].home && "


def dies(name, edits, test):
    return (name, [(C, old, new) for old, new in edits], M + test, test)


ORDER = "test_postMessage_goneRefusedBeforeSignatureAndNonce"
MUTANTS = [
    dies("left-read-dropped", [(LEFT, "")], "test_postMessage_leftMemberRefusedAtHome"),
    dies("removed-read-dropped", [(REMOVED, "false")], "test_postMessage_removedMemberRefusedAtHome"),
    dies("left-at-home-only", [(LEFT, f" || ({HOME}ep.left[m.sender])")], "test_postMessage_leftMemberRefusedInAReplica"),
    dies("removed-at-home-only", [(REMOVED, f"({HOME}{REMOVED})")], "test_postMessage_removedMemberRefusedInAReplica"),
    dies("check-after-the-nonce", [(CHECK + RECORD + NONCE, LIST_ONLY + RECORD + NONCE + LATE)], ORDER),
    dies("check-after-the-signature", [(CHECK + RECORD, LIST_ONLY + RECORD + LATE)], ORDER),
    dies("flags-of-the-session-not-the-epoch", [(CHECK, CHECK.replace("ep.", "_s().epochs[m.sessionId]."))],
         "test_postMessage_memberTakenBackPostsUnderTheNewEpoch"),
    # the second cold read where nobody was removed: the gas row's
    ("removed-read-always", [(C, REMOVED, "ep.removedOf[m.sender]")], G,
     "FAIL: postMessage 2 members, 1,040 B ciphertext regular"),
]

if __name__ == "__main__":
    main("all", MUTANTS, prefix="2027-01-01-flat-session-gone")

# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""user-profiles wave 2, task W1 mutants: the store's explicit-revision raw face (review E-1), pqchat-core's store adapter and
its codes, drafts on a sealed store only (CLI-PQC-18 F5), part `pqchat` the raw face's alone:
python3 clients/scaas-sdk/runs/2026-11-28-user-profiles-w1-mutants.py check | run [name]"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import mutants_lib  # noqa: E402

mutants_lib.PREFIX = "2026-11-28-user-profiles-"
mutants_lib.NOT_CODE = [
    ":!clients/scaas-sdk/runs/*-mutants.txt",
    ":!clients/scaas-sdk/runs/2026-11-27-user-profiles-summary.txt",
]

S = "clients/scaas-profile/src/store.rs"
Q = "clients/pqchat-core/src/store.rs"
QP = "clients/pqchat-core/src/profile_store.rs"
QT = "clients/pqchat-core/src/topics.rs"
U = "clients/scaas-sdk/src/user_profile/mod.rs"
CAP = "CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline -j2 "
PROF = "cd clients/scaas-profile && " + CAP + "--test store "
PQC = "cd clients/pqchat-core && " + CAP + "--features test-hooks --test profile_store "
TS = "cd clients/scaas-sdk && " + CAP + "--features user-profile,test-hooks --test user_profile "
MUTANTS = [
    ("put_raw does not compare expected",
     [(S, "            match cur.map_or(0, |(rev, _)| rev) == expected {\n", "            match true {\n")],
     PROF + "raw_two_writers_one_refused"),
    ("put_raw reads the rev from the bytes",
     [(S, "                true => Ok(expected + 1),\n", "                true => Ok(rev_of(bytes)),\n")],
     PROF + "raw_round_trip_keeps_the_callers_revision"),
    ("StoreFault's ProfileLocked collapsed to StoreIo (Items)",
     [(Q, "        StoreFault::ProfileLocked => PqChatError::Sdk(SdkError::ProfileLocked),\n",
       "        StoreFault::ProfileLocked => PqChatError::StoreIo,\n")],
     PQC + "store_fault_carries_profile_locked"),
    ("StoreFault's ProfileLocked collapsed to Io (the adapter)",
     [(QP, "        Error::ProfileLocked => StoreFault::ProfileLocked,\n", "        Error::ProfileLocked => StoreFault::Io,\n")],
     PQC + "store_fault_carries_profile_locked"),
    ("a draft accepted on a store that is not sealed",
     [(QT, "        match self.store.sealed() {\n", "        match true || self.store.sealed() {\n")],
     PQC + "draft_sealed_round_trip_and_refused_on_memory_store"),
    ("part_store(PqChat) allowed",
     [(U, "        if matches!(part, ProfilePart::Sdk | ProfilePart::PqChat) {\n",
       "        if matches!(part, ProfilePart::Sdk) {\n")],
     TS + "w1_part_store_refuses_pqchat"),
]

if __name__ == "__main__":
    mutants_lib.main("w1", MUTANTS)

# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""A rekey keeps nobody who left or was removed (CTR-PQV-0013, `PqVaultRemovedKept`), pqvault-core. `check` | `run [name...]`: clients/scaas-sdk/runs/mutants_lib.py."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L

L.OUT = Path(__file__).parent
L.PREFIX = "2027-01-01-pqvault-"
L.RUNS = "clients/pqvault-core/runs"
L.NOT_CODE = [":!clients/pqvault-core/runs/*-mutants.txt"]

V = "clients/pqvault-core/src/vault.rs"
T = "cd clients/pqvault-core && ../../scripts/capped cargo test --locked --offline -j2 --test devices "
CHECK = "        if members.iter().any(|m| removed.contains(&m.ua))\n            || admins.iter().any(|a| removed.contains(a))\n"
REKEY = T + "a_removed_ua_is_in_no_rekey"
KEPT = T + "kept_lists_hold_nobody_who_went"
COPY = T + "a_replica_writes_nothing"
LISTS = T + "lists_of_another_instance_or_without_an_admin_are_refused"
GONE = T + "an_admin_who_went_authors_no_rekey"
HOME = "        v.state.at_home()?;\n"
NEWEST = "        let e = v.state.newest().ok_or(Error::ChainUnverified)?;\n"

MUTANTS = [
    (
        "the lists of another epoch taken",
        [(V, "        if kept.epoch != parent.id || kept.at != v.state.at {\n", "        if kept.at != v.state.at {\n")],
        T + "lists_of_another_epoch_are_refused",
        "another vault's",
    ),
    (
        "a removed member named in a rekey",
        [(V, CHECK, "        if admins.iter().any(|a| removed.contains(a))\n")],
        REKEY,
        "removed true, a member true, an admin false",
    ),
    (
        "a removed admin named in a rekey",
        [(V, CHECK, "        if members.iter().any(|m| removed.contains(&m.ua))\n")],
        REKEY,
        "removed true, a member false, an admin true",
    ),
    (
        "the kept members unfiltered",
        [(V, "        members.retain(|m| stays(&m.ua));\n", "")],
        KEPT,
        "record true, flag None: a member",
    ),
    (
        "the kept admins unfiltered",
        [(V, "        admins.retain(stays);\n", "")],
        KEPT,
        "record true, flag None: an admin",
    ),
    (
        "one that left kept",
        [(V, "!removed.contains(ua) && !left.contains(ua)", "!removed.contains(ua)")],
        KEPT,
        'record false, flag Some("leftIn"): a member',
    ),
    (
        "a removal known by its record only",
        [(V, '[("removedIn", &mut removed), ("leftIn", &mut left)]', '[("removedIn", &mut BTreeSet::new()), ("leftIn", &mut left)]')],
        KEPT,
        'record false, flag Some("removedIn"): a member',
    ),
    (
        "a flag not answered taken as nobody gone",
        [
            (
                V,
                """                    .read(&v.state.at, &sig, json!({"epochId": e.id, "member": ua}))
                    .await?;
                if get(&r, "flagged")? {""",
                """                    .read(&v.state.at, &sig, json!({"epochId": e.id, "member": ua}))
                    .await
                    .unwrap_or_default();
                if get(&r, "flagged").unwrap_or(false) {""",
            )
        ],
        KEPT,
        "leftIn unread",
    ),
    (
        "a removed one added again",
        [(V, "            if removed.contains(ua) {\n                return Err(Error::MemberRemoved);\n            }\n", "")],
        KEPT,
        "record true, flag None",
    ),
    # the fixes of the S9 review (B-1, B-2, B-4)
    (
        "B-1: the lists read at a copy",
        [(V, HOME + NEWEST + "        let (mut removed", NEWEST + "        let (mut removed")],
        COPY,
        "another contract: kept",
    ),
    (
        "B-1: a write's epoch taken at a copy",
        [(V, "        self.state.at_home()?;\n", "")],
        COPY,
        "another contract: rekey",
    ),
    (
        "B-1: a leave at a copy",
        [(V, HOME + NEWEST + "        // a member a removal", NEWEST + "        // a member a removal")],
        COPY,
        "another contract: leave",
    ),
    (
        "B-1: a removal at a copy",
        [(V, HOME + NEWEST + "        if !e.admins", NEWEST + "        if !e.admins")],
        COPY,
        "another contract: remove",
    ),
    (
        "B-1: a merge's history read at a copy",
        [(V, "        v.write_epoch()?;\n        let history", "        let history")],
        COPY,
        "another contract: resolve",
    ),
    (
        "B-1: the home told by its contract alone",
        [(V, "self.chain_uid == c.home_chain && self.at.contract == c.home_vault_contract", "self.at.contract == c.home_vault_contract")],
        COPY,
        "another chain: kept",
    ),
    (
        "B-4: the lists of another instance taken",
        [(V, "        if kept.epoch != parent.id || kept.at != v.state.at {\n", "        if kept.epoch != parent.id {\n")],
        LISTS,
        "instance",
    ),
    (
        "B-4: an epoch with no admin built",
        [(V, "        if kept.admins.is_empty() {\n            return Err(Error::Shape);\n        }\n", "")],
        LISTS,
        "admin",
    ),
    (
        "B-2: an admin that left authoring a rekey",
        [(V, "kept.removed.contains(&me) || kept.left.contains(&me)", "kept.removed.contains(&me)")],
        GONE,
        'Some("leftIn"), added false',
    ),
    (
        "B-2: an admin removed since the unlock authoring a rekey",
        [(V, "kept.removed.contains(&me) || kept.left.contains(&me)", "kept.left.contains(&me)")],
        GONE,
        'Some("removedIn"), added false',
    ),
]

if __name__ == "__main__":
    L.main("rekey", MUTANTS)

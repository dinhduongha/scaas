#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# PqChat TreeKEM T2 mutants (plan docs/superpowers/plans/2026-11-23-pqchat-treekem.md T2): one change at a time on a clean
# tree, `cargo test --features app-core,vectors --test tree` run, the file restored by `git checkout` and checked by
# `git diff --exit-code`. Writes one row per mutant, `mutant | tests that went red | rc`, to
# runs/2026-11-23-pqchat-treekem-t2-mutants.txt; full output to the git-ignored .log. M1-M17 are T1b's list in Rust; the
# others are T2's (a held node kept after a Remove, the admission skipped for an added key, a nonce reused, K refused by the
# mode-0 entries) and the other checks of src/wallet/tree.rs; M31-M45 the registry KEM record check before an encapsulation
# (src/wallet/tree_public.rs, its three call sites) and the tree's signing operations (src/wallet/pqchat.rs, the reviews).
#   CAPPED_SLOTS=4 CARGO_INCREMENTAL=0 ../../scripts/capped bash runs/2026-11-23-pqchat-treekem-t2-mutants.sh   (from clients/ua-rs)
#   bash runs/2026-11-23-pqchat-treekem-t2-mutants.sh check   (every replacement found exactly once; nothing written, nothing run)
# A hung run (owner 2026-11-24, scripts/mutant_guard.py): past 3 x the unmutated baseline (at least 10 min, or `--timeout N`
# given to the guard) its process group is killed, and the row reads `killed (timeout N s)`; the mutated file is restored on
# every exit (SIGINT / SIGTERM too); a target file that differs from HEAD refuses the run.
set -u
python3 -I "$(dirname "$0")/../../../scripts/mutant_guard.py" takes check '' -- "$@" || exit 2
cd "$(dirname "$0")/.."
OUT=runs/2026-11-23-pqchat-treekem-t2-mutants.txt
LOG=runs/2026-11-23-pqchat-treekem-t2-mutants.log
GUARD="python3 -I ../../scripts/mutant_guard.py"
TESTS=(cargo test -j 2 --features app-core,vectors --test tree)
CHECK=0
[ "${1:-}" = check ] && CHECK=1
cur=
checked=0
missing=0
if [ $CHECK = 0 ]; then
    git diff --quiet HEAD -- src tests || {
        echo "refused: differs from HEAD (a leftover mutation: a run died): $(git diff --name-only HEAD -- src tests)"
        exit 2
    }
    echo "[mutants] start: the unmutated run (the guard's baseline)"
    base=$($GUARD time -- "${TESTS[@]}") || {
        echo 'the unmutated baseline is red'
        exit 2
    }
    trap '[ -z "$cur" ] || git checkout -- "$cur"' EXIT
    trap 'exit 130' INT TERM HUP
    echo "mutant | tests that went red | rc" >"$OUT"
    : >"$LOG"
fi
T=src/wallet/tree.rs
K=src/wallet/pqchat_keys.rs
P=src/wallet/tree_public.rs
C=src/wallet/pqchat.rs
total=0
killed=0

# mutate <id> <description> <file> <old> <new>: the old text must occur exactly once
mutate() {
    local id=$1 what=$2 file=$3
    total=$((total + 1))
    MUT_CHECK=$CHECK python3 -I -c '
import os
import sys
f, a, b = sys.argv[1:]
s = open(f).read()
if s.count(a) != 1:
    sys.exit(f"not exactly once in {f}: {a}")
if os.environ.get("MUT_CHECK") == "1":
    sys.exit(0)
open(f, "w").write(s.replace(a, b))' "$file" "$4" "$5" || {
        [ $CHECK = 1 ] && {
            missing=$((missing + 1))
            return
        }
        echo "$id $what | NOT APPLIED | 3" >>"$OUT"
        echo "[mutants] $id NOT APPLIED"
        return
    }
    if [ $CHECK = 1 ]; then
        checked=$((checked + 1))
        return
    fi
    cur=$file
    local out rc red n
    out=$($GUARD exec "$base" -- "${TESTS[@]}" 2>&1)
    rc=$?
    printf '=== %s %s (rc %s)\n%s\n' "$id" "$what" "$rc" "$out" >>"$LOG"
    red=$(printf '%s\n' "$out" | sed -nE 's/^test (.*) \.\.\. FAILED$/\1/p' | sort -u)
    n=$(printf '%s\n' "$red" | grep -c . || true)
    if printf '%s\n' "$out" | grep -q '^error\[E'; then
        red='does not compile'
        n=1
    fi
    { [ "$rc" -eq 124 ] || { [ "$rc" -ne 0 ] && [ "$n" -gt 0 ]; }; } && killed=$((killed + 1))
    if [ "$rc" -eq 124 ]; then
        echo "$id $what | $(printf '%s\n' "$out" | grep -o 'killed (timeout [0-9]* s)' | tail -1) | $rc" >>"$OUT"
    else
        echo "$id $what | ${n} red: $(printf '%s\n' "$red" | sed 's/.*/`&`/' | paste -sd ',' - | sed 's/`,`/`, `/g') | $rc" >>"$OUT"
    fi
    echo "[mutants] $id rc $rc, $n red ($killed of $total killed)"
    git checkout -- "$file"
    cur=
    git diff --exit-code --quiet HEAD -- "$file" || {
        echo "$file not restored"
        exit 4
    }
}

mutate M1 'pathContext without parentTreeHash' $T '        b32j(rec, "parentTreeHash")?,
        b32j(rec, "author")?,' '        ZERO,
        b32j(rec, "author")?,'
mutate M2 'pathContext without treeId' $T '        sc.tag_path(),
        b32j(rec, "treeId")?,' '        sc.tag_path(),
        ZERO,'
mutate M3 'pathContext without ctTargets' $T '        ct_targets_hash(ct_targets),' '        ct_targets_hash(&[]),'
mutate M4 'K from joiner directly' $T '    let k = h(&s[..], &sc.l("key"))?;' '    let k = s32(joiner)?;'
mutate M5 'the ciphertext aad without the target' $T '            &be32(self.node),
            &be32(self.target),
        ]' '            &be32(self.node),
        ]'
mutate M6 'ctx without parentTreeHash' $T '            self.parent_tree_hash,
            self.tree_hash,' '            ZERO,
            self.tree_hash,'
mutate M7 'epoch 0 under treeId' $T '            tree_id: genesis_ctx(sc.typed, session)?,' '            tree_id: {
                let mut x = session.clone();
                if let Some(o) = x.as_object_mut() {
                    o.entry("wrapHashes").or_insert(json!([]));
                    o.entry("sealedInfo").or_insert(json!("0x"));
                }
                tree_id(sc.typed, &x)?
            },'
mutate M8 'a refresh that re-seals the last info read' $T '        let e = self.epochs.last()?;
        (e.epoch == self.pin.epoch && e.state == State::Followed && !e.flagged)
            .then_some(e.in_force.as_deref())
            .flatten()' '        self.epochs.iter().rev().find_map(|e| e.in_force.as_deref())'
mutate M9 'the gap ignored' $T '                in_force = None;
                flagged = false;' ''
mutate M10 'the compromise warning folded into "not followed"' $T '        state: State::Compromise,' '        state: State::NotFollowed("compromise"),'
mutate M11 'a tree wrap under the flat label' $T '        self.l("wrap")' '        b"scaas/pqchat/v1/wrap".to_vec()'
mutate M12 'a processed commit that skips the derived-key comparison' $T '            if Some(keccak256(&nk.kem_pk())) != nkh.get(k + i).copied() {
                return Ok(not("node key mismatch"));
            }' ''
mutate M13 'the Welcome not compared with the path' $T '                Some(x) if *x == *joiner => {}' '                Some(_) => {}'
mutate M14 'a ciphertext index chosen from the leaf alone' $T '                p.j = p.targets.iter().position(|x| mine.contains(x));' '                p.j = p.targets.iter().position(|x| *x == 2 * leaf);'
mutate M15 'the undo stopped at the key'"'"'s endEpoch' $T '        for n in (lo + 1..=head).rev() {' '        for n in (lo + 1..=last).rev() {'
mutate M16 'the own-commit test on node keys only' $T '            r.derived = derived;
            Ok(r)
        } else {
            Ok(compromise())
        }' '            r.derived = derived;
            Ok(r)
        } else {
            Ok(r)
        }'
mutate M17 'a ciphertext opened at endEpoch' $T '        let last = end_epoch.map_or(head, |e| e - 1);' '        let last = end_epoch.map_or(head, |e| e);'
mutate M18 'a held node kept after a Remove blanked it' $T '                xs.extend(list(&c, "removes", |v| u32j(v, "leaf"))?);' ''
mutate M19 'the admission skipped for a target key' $T '                super::tree_public::admit_kem_key(&kem_pk)?;' ''
mutate M20 'a nonce reused for a rebuilt commit' $T '        self.build_commit(sc, a, u64::from_be_bytes(n), &mut os_rand)' '        self.build_commit(sc, a, u64::from_be_bytes(n) & 0, &mut os_rand)'
mutate M21 'K refused by the mode-0 entries' $K '        if !matches!(k.origin, Origin::Drawn | Origin::Unwrapped | Origin::Tree) {' '        if !matches!(k.origin, Origin::Drawn | Origin::Unwrapped) {'
mutate M22 'a non-admin taken as an admin for rights' $T '        if admins.contains(&author) {
            return Ok(true);' '        if !admins.is_empty() {
            return Ok(true);'
mutate M23 'a non-admin taken as an admin for the info' $T '                let admin = n == 0 || a.admins_at(n - 1)?.contains(&author);' '                let admin = true;'
mutate M24 'the path ciphertext not held to its list hash' $T '                    if Some(ct.hash(sc)?) != hashes.get(j).copied() {' '                    if Some(ct.hash(sc)?) == Some([9; 32]) {'
mutate M25 'a signature not checked' $T '    ok.ok_or(Error::Tree(TreeError::ReadCorrupted))' '    let _ = ok;
    Ok(())'
mutate M26 'a fetched key not held to its hash' $T '    if keccak256(&k) != want {' '    if want == [9; 32] {'
mutate M27 'the checkpoint below the pin passed' $T '        if p.tree_id != self.tree_id || self.head < p.epoch {' '        if p.tree_id != self.tree_id {'
mutate M28 'the epoch-0 leaves not compared with the signed members' $T '            if want != got || b32j(&a.t, "genesisTreeHash")? != g.tree_hash() {' '            if b32j(&a.t, "genesisTreeHash")? != g.tree_hash() {'
mutate M29 'the snapshot not compared with the head'"'"'s tree hash' $T '            if snap != b32j(&rec, "treeHash")? || b32j(&a.t, "treeHash")? != b32j(&rec, "treeHash")?' '            if b32j(&a.t, "treeHash")? != b32j(&rec, "treeHash")?'
mutate M30 'the next info bucket admitted' $T '    if 12 + pt.len() + 16 > TREE_INFO_MAX {' '    if 12 + pt.len() + 16 > 16_412 {'
mutate M31 'an added key not authenticated by its record' $T '            let k = kem_record_key(&x.ua, x.key_id, r)?;' '            let k = r.kem_pk().to_vec();'
mutate M32 'an added key not named by the Add'"'"'s kemHash' $T '            if keccak256(&k) != x.kem_hash {' '            if x.kem_hash == [9; 32] {'
mutate M33 'a genesis member'"'"'s key not authenticated' $T '            let k = kem_record_key(ua, *key_id, r)?;' '            let k = r.kem_pk().to_vec();'
mutate M34 'an epoch-0 leaf target taken as bare bytes' $T '        (Node::Leaf(l), TargetKey::Key(k)) if parent_epoch > 0 => (k, l.kem_hash),' '        (Node::Leaf(l), TargetKey::Key(k)) => (k, l.kem_hash),'
mutate M35 'a leaf target'"'"'s record not authenticated' $T '        (Node::Leaf(l), TargetKey::Record(r)) => (kem_record_key(&l.ua, l.key_id, &r)?, l.kem_hash),' '        (Node::Leaf(l), TargetKey::Record(r)) => (r.kem_pk().to_vec(), l.kem_hash),'
mutate M36 'a version record'"'"'s signature not checked' $P '            crate::ua_portable::check_kem_record(*kind, key_data, ua, version, kem_pk, sig, &none)
                .is_ok()' '            version > 0 && crate::ua_of(*kind, key_data).ok() == Some(*ua)'
mutate M37 'a version record not bound to its UA' $P '            crate::ua_portable::check_kem_record(*kind, key_data, ua, version, kem_pk, sig, &none)' '            crate::ua_portable::check_kem_record(*kind, key_data, &crate::ua_of(*kind, key_data).unwrap_or_default(), version, kem_pk, sig, &none)'
mutate M38 'version 0'"'"'s hash commit not compared' $P '                keccak256(kem_pk) == attrs.kem_pk_hash' '                true'
mutate M39 'version 0'"'"'s full key not compared' $P '                attrs.kem.kem_pk() == *kem_pk' '                true'
mutate M40 'version 0 not bound to its UA' $P '                && crate::derive_ua(*kind, key_data, false).ok() == Some(*ua)' ''
mutate M41 'version 0'"'"'s proof of possession not checked' $P '                && crate::ua_portable::check_registration(*kind, key_data, attrs, pop, &[], &none)
                    .is_ok()' ''
mutate M42 'a registration taken for a version above 0' $P '            version == 0
                && !kem_pk.is_empty()' '            !kem_pk.is_empty()'
mutate M43 'the generic record path takes a tree record' $C '    RECORDS.contains(&td.primary_type())
        && td' '    (RECORDS.contains(&td.primary_type()) || TREE_RECORDS.contains(&td.primary_type()))
        && td'
mutate M44 'the tree'"'"'s path takes any record' $C '    if !TREE_RECORDS.contains(&td.primary_type()) {' '    if false {'
mutate M45 'a leave'"'"'s review without "cannot come back"' $T '        "PqChatTreeLeave",
        rec,
        vec![("cannotComeBack".into(), back)],' '        "PqChatTreeLeave",
        rec,
        vec![],'
mutate M46 'the review'"'"'s admin change against the new list' $T '        let changed = a.admins != a.parent_admins;' '        let changed = a.admins != a.admins.clone();'
if [ $CHECK = 1 ]; then
    echo "$checked mutants found exactly once, $missing not"
    [ $missing = 0 ]
    exit
fi

echo "[mutants] done: $killed of $total killed"
echo "killed | $killed of $total" >>"$OUT"

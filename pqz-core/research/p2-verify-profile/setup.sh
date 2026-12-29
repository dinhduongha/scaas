#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# research (2026-12-09): the throw-away crate copy the bench builds against. tree/ (git-ignored) gets LICENSE,
# pqz-core/{pqzh/ligero,params,stmt} at REV (default b95488424, the tree the prototypes were written on), with its own
# git: one commit for the baseline, one per patch, so mutants.sh restores the prototypes from it. Never the work tree.
set -euo pipefail
cd "$(dirname "$0")"
REV=${REV:-b95488424}
[ -e tree ] && {
    echo "tree/ exists: move it away first" >&2
    exit 2
}
mkdir tree
git -C ../../.. archive "$REV" LICENSE pqz-core/pqzh/ligero pqz-core/params pqz-core/stmt | tar -x -C tree
cd tree
git init -q
export GIT_AUTHOR_NAME=research GIT_AUTHOR_EMAIL=research GIT_COMMITTER_NAME=research GIT_COMMITTER_EMAIL=research
git add -A
git commit -qm baseline
for p in instrumentation-stage-clocks prototype-P1-P1b-P2; do
    git apply "../$p.patch"
    git commit -qam "$p"
done
git log --oneline

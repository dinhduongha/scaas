#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# research (2026-12-09): the bench's inputs (git-ignored, large): from the n2304-kmax4096 calibration corpus
# (CORPUS, default the image build's calib-n2304-kmax4096 directory) and the committed n2304 pool vectors
set -euo pipefail
cd "$(dirname "$0")"
C=${CORPUS:-../../nethermind/bin/calib-n2304-kmax4096}
python3 - "$C" <<'PY'
import json, sys
c = sys.argv[1]
def rows(f, keep):
    return [l for l in open(f'{c}/{f}') if keep(json.loads(l))]
pool = rows('corpus-pool.jsonl', lambda r: r['kind'] == 'honest')
open('pool-honest.jsonl', 'w').writelines(pool)
for m in ('mds', 'p2'):
    open(f'op9-{m}.jsonl', 'w').writelines(l for l in pool if json.loads(l)['form'] == f'WITHDRAW-COMMIT A1C1L1U0 {m}')
open('pqzh-honest.jsonl', 'w').writelines(rows('corpus.jsonl', lambda r: r['kind'] == 'honest' and r['id'] == 'pqzh'))
PY
python3 vec2jsonl.py ../../../smartcontracts/vectors/pqz-pool/n2304-kmax4096 vectors-n2304.jsonl
wc -l pool-honest.jsonl op9-mds.jsonl op9-p2.jsonl pqzh-honest.jsonl vectors-n2304.jsonl

# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""docker-bundle mutants (plan docs/superpowers/plans/2026-12-16-node-verifier-docker.md; ARCH-POS-0023 through
scripts/mutant_guard.py, by runs/mutants_lib.py): one list per task, each mutant naming the test that must kill it (its
`expect` text, the failing assertion's message). A mutant that needs an image build is in its group end's list. mutants_lib
writes runs/2026-12-16-docker-bundle-<task>-mutants.txt and a git-ignored .log.
  DB_TASK=<task> python3 -I runs/2026-12-16-docker-bundle-mutants.py check | run [name...]"""

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "runs"))
from mutants_lib import main

STATIC = "python3 -I docker/test_bundle.py static"
NODE = "docker/scaas-node/Dockerfile"
VER = "docker/scaas-pqz-verifier/Dockerfile"
NODE_IG = "docker/scaas-node/Dockerfile.dockerignore"
VER_IG = "docker/scaas-pqz-verifier/Dockerfile.dockerignore"
BUILD = "docker/build.sh"
RUST = "rust:1.100.1-trixie@sha256:df62ac7989cb1de3fe91497ed50fdb5148534baafcb75bdabef0a5f7b965f7a2"
BASE = "debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
RUSTC_CHECK = ' && [ "$C" = "$RUSTUP_TOOLCHAIN" ] && [ "$V" = "rustc 1.100.1 (20ddd0171 2026-11-25)" ]'


def image_common(df, ig, uid, cargo_old, cargo_new):
    """Task 1's eight on one Dockerfile and its ignore file."""
    t = "node" if df == NODE else "verifier"
    return [
        (
            f"{t}: a FROM by tag only",
            [(df, f"ARG BASE={BASE}", "ARG BASE=debian:trixie-slim")],
            STATIC,
            "is not pinned by digest",
        ),
        (
            f"{t}: another Rust digest",
            [(df, f"ARG RUST={RUST}", "ARG RUST=rust:1.100.1-trixie@sha256:" + "1" * 64)],
            STATIC,
            "P8: the Rust image digest",
        ),
        (
            f"{t}: the compiler check removed",
            [(df, RUSTC_CHECK, "")],
            STATIC,
            "P8: the compiler line compared",
        ),
        (
            f"{t}: the vendor check removed",
            [(df, "RUN sh scripts/vendor.sh check core\n", "")],
            STATIC,
            "P8: the vendor core group checked",
        ),
        (f"{t}: USER removed", [(df, f"USER {uid}:{uid}\n", "")], STATIC, "P5: a USER"),
        (f"{t}: the ignore file's * removed", [(ig, "\n*\n", "\n")], STATIC, "P3: the ignore file starts from *"),
        (f"{t}: -j 2 removed", [(df, cargo_old, cargo_new)], STATIC, "P14: at most two build jobs"),
    ]


T1 = image_common(
    NODE,
    NODE_IG,
    10001,
    "RUN cd scaas-node && cargo build --release --locked -j 2",
    "RUN cd scaas-node && cargo build --release --locked",
) + [
    (
        "build.sh: the memory cap removed from the build line",
        [(BUILD, 'B="docker build --progress plain --resource memory=$MEM"', 'B="docker build --progress plain"')],
        STATIC,
        "P14: no memory cap on",
    ),
]

T2 = image_common(
    VER,
    VER_IG,
    10002,
    "RUN cd scaas-pqz-verifier && cargo build --release --locked -j 2",
    "RUN cd scaas-pqz-verifier && cargo build --release --locked",
) + [
    (
        "verifier: the Dockerfile's hash check removed",
        [
            (
                VER,
                'RUN echo "${FFI_SHA256}  pqz-core/ffi/target/release/libpqz_ffi.so" | sha256sum -c - \\\n',
                'RUN echo "${FFI_SHA256}  pqz-core/ffi/target/release/libpqz_ffi.so" \\\n',
            )
        ],
        STATIC,
        "P9: the Dockerfile compares the library with FFI_SHA256",
    ),
    (
        "build.sh: the script's compare removed",
        [(BUILD, '    [ "$GOT" = "$EXP" ] || fail', '    [ "$GOT" = "$GOT" ] || fail')],
        STATIC,
        "P9: the script's own compare",
    ),
    (
        "verifier: the set not passed to the service's cargo line",
        [
            (
                VER,
                "cargo build --release --locked -j 2 --no-default-features --features set-${PQZ_SET} \\",
                "cargo build --release --locked -j 2 \\",
            )
        ],
        STATIC,
        "P9: the service at the set",
    ),
]

ENV_EX = "docker/env.example"
T3 = [
    (
        "node ignore: docker/.env re-admitted",
        [(NODE_IG, "\n*\n", "\n*\n!docker/.env\n")],
        STATIC,
        "P3: docker/.env re-admitted",
    ),
    (
        "verifier ignore: .env* re-admitted",
        [(VER_IG, "\n*\n", "\n*\n!**/.env*\n")],
        STATIC,
        "P3: **/.env* re-admitted",
    ),
    (
        "node ignore: scratchpad/ re-admitted",
        [(NODE_IG, "\n*\n", "\n*\n!scratchpad/\n")],
        STATIC,
        "P3: scratchpad/ re-admitted",
    ),
    (
        "verifier ignore: scratchpad/ re-admitted",
        [(VER_IG, "\n*\n", "\n*\n!scratchpad\n")],
        STATIC,
        "P3: scratchpad re-admitted",
    ),
    (
        "env.example: a literal secret value",
        [(ENV_EX, "SCAAS_GATEWAY_SECRET=\n", "SCAAS_GATEWAY_SECRET=s3cr3t-value\n")],
        STATIC,
        "P2: SCAAS_GATEWAY_SECRET has a value off the fixed list",
    ),
    (
        "env.example: a machine path",
        [(ENV_EX, "SCAAS_NODE_CONFIG_PATH=\n", "SCAAS_NODE_CONFIG_PATH=/home/op/node.toml\n")],
        STATIC,
        "P2: docker/env.example holds a machine or temp path",
    ),
]

TASKS = {"1": T1, "2": T2, "3": T3}

if __name__ == "__main__":
    task = os.environ.get("DB_TASK", "")
    if task not in TASKS:
        sys.exit(f"DB_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-16-docker-bundle")

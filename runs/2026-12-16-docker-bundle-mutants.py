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
        [(ENV_EX, "SCAAS_NODE_CONFIG_PATH=\n", "SCAAS_NODE_CONFIG_PATH=" + "/ho" + "me/op/node.toml\n")],
        STATIC,
        "P2: docker/env.example holds a machine or temp path",
    ),
]

DC = "docker/docker-compose.yml"
README = "docker/README.md"
NODE_SECRETS = "    secrets:\n      - node_lane_keystore\n"
VER_VOL = "      - ${SCAAS_PQZ_VERIFIER_CONFIG_PATH:-/dev/null}:/etc/scaas-pqz-verifier/pqz-verifier.toml:ro\n"
VER_ENV = "      SCAAS_PQZ_VERIFIER_PASSWORD_FILE: /run/secrets/verifier_password\n"
NODE_RESTART = "      start_period: 60s\n    restart: on-failure:3\n"
VER_TEST = "      test: [CMD, bash, -c, exec 3<>/dev/tcp/127.0.0.1/8547]\n"
T5 = [
    (
        "the verifier's keystore granted to the node",
        [(DC, NODE_SECRETS, NODE_SECRETS + "      - verifier_keystore\n")],
        STATIC,
        "P4",
    ),
    (
        "the password file granted to the node",
        [(DC, NODE_SECRETS, NODE_SECRETS + "      - verifier_password\n")],
        STATIC,
        "P4",
    ),
    (
        "the verifier given the password as a variable",
        [(DC, VER_ENV, VER_ENV + "      SCAAS_PQZ_VERIFIER_PASSWORD: ${SCAAS_PQZ_VERIFIER_PASSWORD}\n")],
        STATIC,
        "P21: the verifier gets its secret files' paths only",
    ),
    (
        "a volume shared by both",
        [(DC, VER_VOL, VER_VOL + "      - node-store:/var/lib/scaas\n")],
        STATIC,
        "P4/P16: no volume shared",
    ),
    (
        "a user override (root) on the node",
        [
            (
                DC,
                "    pull_policy: never\n    profiles: [node]\n",
                '    pull_policy: never\n    profiles: [node]\n    user: "0:0"\n',
            )
        ],
        STATIC,
        "P5: scaas-node runs as its image's uid",
    ),
    (
        "read_only removed",
        [(DC, NODE_RESTART + "    read_only: true\n", NODE_RESTART)],
        STATIC,
        "P5: scaas-node read-only root",
    ),
    ("a memory limit removed", [(DC, "    mem_limit: 2g\n", "")], STATIC, "P6: scaas-pqz-verifier memory limit"),
    (
        "a health check removed",
        [(DC, VER_TEST, "      disable: true\n")],
        STATIC,
        "P7: scaas-pqz-verifier health check on",
    ),
    (
        "a health check that always passes",
        [(DC, VER_TEST, "      test: [CMD, bash, -c, exec 3<>/dev/tcp/127.0.0.1/8547 || true]\n")],
        STATIC,
        "P7: scaas-pqz-verifier always passes",
    ),
    (
        "a restart policy without a bound",
        [(DC, NODE_RESTART, NODE_RESTART.replace("on-failure:3", "on-failure"))],
        STATIC,
        "P6: scaas-node restart bounded",
    ),
    (
        "a variable other than a secret file's path passed to the verifier",
        [(DC, VER_ENV, VER_ENV + '      RUST_BACKTRACE: "1"\n')],
        STATIC,
        "P21: the verifier gets its secret files' paths only",
    ),
    (
        "a weakening setting's name in the env example",
        [(ENV_EX, "COMPOSE_PROFILES=\n", "COMPOSE_PROFILES=\n# allow_seed_in_variable\n")],
        STATIC,
        "P21: docker/env.example names a weakening setting",
    ),
    (
        "a weakening setting's name in the README",
        [
            (
                README,
                "The verifier's own README\nnames them.",
                "They are allow_non_post_quantum_key and the seed variable.",
            )
        ],
        STATIC,
        "P21: docker/README.md names a weakening setting",
    ),
    (
        "depends_on from the verifier to the node",
        [(DC, "    profiles: [verifier]\n", "    profiles: [verifier]\n    depends_on: [scaas-node]\n")],
        STATIC,
        "P16: no depends_on",
    ),
    (
        "depends_on from the node to the verifier",
        [(DC, "    profiles: [node]\n", "    profiles: [node]\n    depends_on: [scaas-pqz-verifier]\n")],
        STATIC,
        "P16: no depends_on",
    ),
    ("a service without a profile", [(DC, "    profiles: [verifier]\n", "")], STATIC, "P16"),
    (
        "a port on all interfaces",
        [(DC, "      - 127.0.0.1:${SCAAS_PQZ_VERIFIER_PORT", "      - ${SCAAS_PQZ_VERIFIER_PORT")],
        STATIC,
        "P17",
    ),
    (
        "a single-URL variable added",
        [(ENV_EX, "COMPOSE_PROFILES=\n", "COMPOSE_PROFILES=\nSCAAS_RPC_URL=\n")],
        STATIC,
        "P11: a single-URL variable in env.example",
    ),
    (
        "a third service added",
        [(DC, "\nsecrets:\n", "\n  sidecar:\n    image: scaas/scaas-node:local\n    profiles: [node]\n\nsecrets:\n")],
        STATIC,
        "P16",
    ),
    (
        "a consumer's name in a comment",
        [(DC, "name: scaas-bundle\n", "name: scaas-bundle\n# the " + "Od" + "oo pull endpoint\n")],
        STATIC,
        "P13: docker/docker-compose.yml",
    ),
    (
        "a literal secret in the compose file",
        [(DC, "      - SCAAS_RELAY_API_KEY\n", "      - SCAAS_RELAY_API_KEY=k3y-literal\n")],
        STATIC,
        "P2",
    ),
    (
        "build: added to a service",
        [
            (
                DC,
                "    profiles: [node]\n",
                "    profiles: [node]\n    build: { context: .., dockerfile: docker/scaas-node/Dockerfile }\n",
            )
        ],
        STATIC,
        "P15: scaas-node never built by up",
    ),
]

# group end A (Task 4): the image mutants of Tasks 2 and 3, each a build (cached but for the mutated step)
VLOG = "docker/runs/$(date +%F)-build-scaas-pqz-verifier-n2304-kmax4096.log"
A = [
    (
        "build.sh: the self-test label taken from another set",
        [
            (
                BUILD,
                """SELF=$(sed -n 's/.*Set = "'"$SET"'", ExpectedHash""",
                """SELF=$(sed -n 's/.*Set = "n2048-kmax1024", ExpectedHash""",
            )
        ],
        f"PQZ_SET=n2304-kmax4096 sh docker/build.sh verifier || {{ tail -n 40 {VLOG}; exit 1; }}",
        'ERROR: process "/bin/bash -o pipefail -c F=smartcontracts/vectors/pqz/',
    ),
    (
        "a build argument carrying the environment's canary (node image)",
        [
            (NODE, "USER 10001:10001\n", "ARG SCAAS_CANARY\nLABEL scaas.canary=${SCAAS_CANARY}\nUSER 10001:10001\n"),
            (
                BUILD,
                "    node) NAME=scaas-node TAG=scaas/scaas-node:local REF=scaas-node ;;",
                "    node) NAME=scaas-node TAG=scaas/scaas-node:local REF=scaas-node ARGS=--build-arg=SCAAS_CANARY ;;",
            ),
        ],
        "PQZ_SETS=n2304-kmax4096 python3 -I docker/test_bundle.py image Canary",
        "P1: a canary in scaas/scaas-node:local",
    ),
]

# Tasks 6 and 7: the harness's own checks, each run against a bundle beside a copy that is up (E2E_DIR: a run's directory
# after its `files` stage, the copy up, no stand-in of its own running): the stage that holds the check, the stand-in
# started by the command itself (so a mutated stand-in is the one asked)
E2E = "docker/e2e.py"
COMPOSE = "docker/docker-compose.yml"
SI = "python3 -I docker/e2e.py standin >/dev/null 2>&1 & S=$!; python3 -I docker/e2e.py {stage}; r=$?; kill $S; exit $r"
BUNDLE, VERDICT = SI.format(stage="bundle"), "scripts/capped sh -c " + repr(SI.format(stage="verdict"))
T6 = [
    (
        "P4's variable check inspects the verifier instead of the node",
        [
            (
                E2E,
                'not any(e.startswith("SCAAS_PQZ_VERIFIER") for e in ni["Config"]["Env"]),',
                'not any(e.startswith("SCAAS_PQZ_VERIFIER") for e in vi["Config"]["Env"]),',
            )
        ],
        BUNDLE,
        "FAIL  P4: the node has no variable of the verifier's",
    ),
    (
        "the verifier started with its password in a variable",
        [
            (
                COMPOSE,
                "SCAAS_PQZ_VERIFIER_PASSWORD_FILE: /run/secrets/verifier_password",
                "SCAAS_PQZ_VERIFIER_PASSWORD: ${SCAAS_E2E_VERIFIER_PASSWORD:-}",
            ),
            (
                E2E,
                'SCAAS_RELAY_API_KEY=secret("relay.key").decode(),',
                'SCAAS_RELAY_API_KEY=secret("relay.key").decode(),\n        SCAAS_E2E_VERIFIER_PASSWORD=secret("verifier.password").decode(),',
            ),
        ],
        BUNDLE,
        "FAIL  P19: the password appears nowhere in the verifier's inspect",
    ),
    (
        "a P7 negative on the healthy configuration",
        [
            (
                E2E,
                'os.path.join(f, "pqz-verifier-chain.toml")), "scaas-pqz-verifier"',
                'os.path.join(f, "pqz-verifier.toml")), "scaas-pqz-verifier"',
            )
        ],
        BUNDLE,
        "FAIL  P7: a verifier pinning another chain_id",
    ),
    (
        "the stand-in's key check removed",
        [(E2E, 'if self.headers.get("authorization") != f"Bearer {key}":', "if False:")],
        BUNDLE,
        "FAIL  P7: a node whose pull API key variable is set but empty",
    ),
]
# the teardown mutant needs no copy up: run alone, after every other run's teardown
T6T = [
    (
        "the teardown removed",
        [("docker/e2e.sh", "trap teardown EXIT\n", "")],
        "E2E_STOP=copy sh docker/e2e.sh && E2E_STOP=copy sh docker/e2e.sh",
        "[e2e] FAIL a pqzcopy container exists",
    ),
]
T7 = [
    (
        "Negative 1 signed by the verifier's own key",
        [
            (
                E2E,
                "neg_sv = [sv[0], E.ml_sig(pq, second, E.P_VERDICT, vd)]",
                "neg_sv = [sv[0], E.ml_sig(pq, own, E.P_VERDICT, vd)]",
            )
        ],
        VERDICT,
        "FAIL  Negative 1: the second mldsa65 key's verdict",
    ),
    (
        "Negative 2's container given the first key",
        [
            (
                E2E,
                'SCAAS_PQZ_VERIFIER_KEYSTORE_PATH=os.path.join(T, "files", "second.json"),',
                'SCAAS_PQZ_VERIFIER_KEYSTORE_PATH=os.path.join(T, "files", "verifier.json"),',
            ),
            (
                E2E,
                'SCAAS_PQZ_VERIFIER_PASSWORD_PATH=os.path.join(T, "files", "second.password"),',
                'SCAAS_PQZ_VERIFIER_PASSWORD_PATH=os.path.join(T, "files", "verifier.password"),',
            ),
        ],
        VERDICT,
        "FAIL  Negative 2: 200",
    ),
    (
        "the no-signature check removed (a fixture log that holds one)",
        [(E2E, 'return re.search(r"[0-9a-fA-F]{256,}", text) is not None', "return False")],
        STATIC,
        "P18: a log holding a signature",
    ),
]

TASKS = {"1": T1, "2": T2, "3": T3, "5": T5, "A": A, "6": T6, "6t": T6T, "7": T7}

if __name__ == "__main__":
    task = os.environ.get("DB_TASK", "")
    if task not in TASKS:
        sys.exit(f"DB_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-16-docker-bundle")

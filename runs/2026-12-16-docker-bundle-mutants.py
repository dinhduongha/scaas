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
        # an active assignment (review R1 B-14: the node's secret variables are commented out since B-6)
        [(ENV_EX, "\nSCAAS_PQZ_VERIFIER_PASSWORD_PATH=\n", "\nSCAAS_PQZ_VERIFIER_PASSWORD_PATH=s3cr3t-value\n")],
        STATIC,
        "P2: SCAAS_PQZ_VERIFIER_PASSWORD_PATH has a value off the fixed list",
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
VER_VOL = (
    "        target: /etc/scaas-pqz-verifier/pqz-verifier.toml\n"
    "        read_only: true\n"
    "        bind: { create_host_path: false }\n"
)
VER_ENV = "      SCAAS_PQZ_VERIFIER_PASSWORD_FILE: /run/secrets/verifier_password\n"
NODE_RESTART = "      start_period: 60s\n    restart: on-failure:3\n"
VER_TEST = "      test: [CMD, bash, -c, exec 3<>/dev/tcp/$$HOSTNAME/8547]\n"
VER_MEM = "    mem_limit: 768m\n"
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
    ("a memory limit removed", [(DC, VER_MEM, "")], STATIC, "P6: scaas-pqz-verifier memory limit"),
    (
        "a health check removed",
        [(DC, VER_TEST, "      disable: true\n")],
        STATIC,
        "P7: scaas-pqz-verifier health check on",
    ),
    (
        "a health check that always passes",
        [(DC, VER_TEST, "      test: [CMD, bash, -c, exec 3<>/dev/tcp/$$HOSTNAME/8547 || true]\n")],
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

# the review's fixes (scratchpad review 2026-12-17, verified and fixed by one fresh agent, ARCH-POS-0037): one mutant per
# new check, each named by its review row
SEEDF = "docker/docker-compose.seed.yml"
SVC_TOML = "scaas-pqz-verifier/Cargo.toml"
FEEF = "docker/docker-compose.fee.yml"
FEE_BIND = "        target: /etc/scaas-node/node.fee.toml\n        read_only: true\n        bind: { create_host_path: false }\n"
R = [
    (
        "A-1: fndsa-multi dropped from the lib stage's cargo line",
        [(VER, "--features pqzl-rust,set-${PQZ_SET},fndsa-multi", "--features pqzl-rust,set-${PQZ_SET}")],
        STATIC,
        "P9: the lib stage's cargo line = the Nethermind image's",
    ),
    (
        "A-1: pqz-core/fndsa-multi not copied into the lib stage",
        [(VER, "COPY pqz-core/fndsa-multi pqz-core/fndsa-multi\n", "")],
        STATIC,
        "P9: the Nethermind library's input pqz-core/fndsa-multi not in the lib stage",
    ),
    (
        "A-1: the service links pqz-ffi without fndsa-multi",
        [(SVC_TOML, '"pqzl-rust", "fndsa-multi"', '"pqzl-rust"')],
        STATIC,
        "P9: the service links pqz-ffi with the library's features",
    ),
    (
        "A-1: the node image without vendor/aerie",
        [(NODE, "COPY vendor/aerie-49b6c21 vendor/aerie-49b6c21\n", "")],
        STATIC,
        "P8: the vendor packages copied = vendor.sh's core group",
    ),
    (
        "A-1: the verifier's ignore file without vendor/akita",
        [(VER_IG, "!vendor/akita-e023b6a\n", "")],
        STATIC,
        "P8: the vendor packages admitted = vendor.sh's core group",
    ),
    (
        "A-5: the lib stage's compare with SelfTest.cs removed",
        [(VER, ' && { [ "$P" = "${FFI_SHA256}" ] || {', ' && { [ -n "$P" ] || {')],
        STATIC,
        "P9: the lib stage compares FFI_SHA256",
    ),
    (
        "A-6: the service's crate copied before the library check",
        [(VER, "FROM rust AS lib\n", "FROM rust AS lib\nCOPY scaas-pqz-verifier scaas-pqz-verifier\n")],
        STATIC,
        "A-6: scaas-pqz-verifier copied before the library check",
    ),
    (
        "A-2: the label's paths back to a fixed list",
        [(BUILD, 'docker $(admitted "$1") ', "docker scaas-node scaas-pqz-verifier clients pqz-core ")],
        STATIC,
        "A-2: a change under an admitted path marks the image -dirty",
    ),
    (
        "A-2: the label counts the run records",
        [(BUILD, " ':(glob,exclude)**/runs/**'", "")],
        STATIC,
        "A-2: a run record under runs/ leaves the label clean",
    ),
    (
        "A-7: the build log emptied before the lock",
        [(BUILD, "REC=docker/runs/build-$REF.txt\n", 'REC=docker/runs/build-$REF.txt\n: >"$LOG"\n')],
        STATIC,
        "A-7: the log emptied before the lock is held",
    ),
    (
        "E-8: fail back on stdout",
        [(BUILD, '    say "FAIL $*" >&2\n', '    say "FAIL $*"\n')],
        STATIC,
        "E-8: fail writes to stderr",
    ),
    (
        "A-3 / E-3: **/*.secret removed from the node's ignore file",
        [(NODE_IG, "**/*.secret\n", "")],
        STATIC,
        "P3: the deny row **/*.secret",
    ),
    (
        "A-8: the runtime base's review date removed",
        [(NODE, " Review by\n# 2027-03-16", "\n#")],
        STATIC,
        "A-8: the runtime base's review date",
    ),
    (
        "B-2: the verifier's probe back on loopback",
        [(DC, VER_TEST, "      test: [CMD, bash, -c, exec 3<>/dev/tcp/127.0.0.1/8547]\n")],
        STATIC,
        # P7's own-address assertion runs before B-2's since 0580825cc (review R1 B-14)
        "P7: scaas-pqz-verifier's health check probes /dev/tcp/$$HOSTNAME/8547",
    ),
    (
        "B-2: the node's gateway probe removed",
        [(DC, "\n          && exec 4<>/dev/tcp/$$HOSTNAME/8547", "")],
        STATIC,
        "P7: scaas-node's health check probes /dev/tcp/$$HOSTNAME/8547",
    ),
    (
        "B-5: the verifier without init",
        [
            (
                DC,
                '    command: ["/etc/scaas-pqz-verifier/pqz-verifier.toml"]\n    init: true\n',
                '    command: ["/etc/scaas-pqz-verifier/pqz-verifier.toml"]\n',
            )
        ],
        STATIC,
        "B-5: scaas-pqz-verifier under init",
    ),
    (
        "B-7: the fee file's bind may create its host path",
        [(FEEF, FEE_BIND, FEE_BIND.replace("false", "true"))],
        STATIC,
        "B-7: scaas-node /etc/scaas-node/node.fee.toml",
    ),
    (
        "B-8: the verifier's cpus fixed",
        [(DC, "cpus: ${SCAAS_PQZ_VERIFIER_CPUS:-2}", "cpus: 2")],
        STATIC,
        "B-8: scaas-pqz-verifier's cpus from SCAAS_PQZ_VERIFIER_CPUS",
    ),
    (
        "B-6: a node secret variable set empty in env.example",
        [(ENV_EX, "# SCAAS_RELAY_API_KEY=\n", "SCAAS_RELAY_API_KEY=\n")],
        STATIC,
        "B-6: env.example",
    ),
    (
        "D-3: the fee file mounted away from node.toml",
        [(FEEF, FEE_BIND, FEE_BIND.replace("node.fee.toml", "fee/node.fee.toml"))],
        STATIC,
        "D-3: the node's fee file mounted beside node.toml",
    ),
    (
        "D-2: the seed override keeps the keystore's secrets",
        [(SEEDF, "    secrets: !override\n", "    secrets:\n")],
        STATIC,
        "D-2: the seed file only",
    ),
    (
        "D-2: the seed override keeps the password file's variable",
        [(SEEDF, "    environment: !override\n", "    environment:\n")],
        STATIC,
        "D-2, P21: the verifier's one variable is the seed file's path",
    ),
]

# re-review R1 (scratchpad review 2026-12-17, R1 rows, verified and fixed by one fresh agent): one mutant per new check
NODE_STORE = "      - node-store:/var/lib/scaas\n"
R1 = [
    (
        "D-10: the fee file mounted by the bundle again, from /dev/null",
        [
            (
                DC,
                NODE_STORE,
                "      - type: bind\n        source: ${SCAAS_NODE_FEE_PATH:-/dev/null}\n" + FEE_BIND + NODE_STORE,
            )
        ],
        STATIC,
        "D-10: scaas-node",
    ),
    (
        "D-10: the fee override defaults an unset path to /dev/null",
        [
            (
                FEEF,
                "${SCAAS_NODE_FEE_PATH:?SCAAS_NODE_FEE_PATH, the node's fee file, is not set}",
                "${SCAAS_NODE_FEE_PATH:-/dev/null}",
            )
        ],
        STATIC,
        "D-10: the override with SCAAS_NODE_FEE_PATH unset evaluates",
    ),
    (
        "E-1: the label's status back to the configured untracked mode",
        [(BUILD, "--porcelain --untracked-files=all --", "--porcelain --")],
        STATIC,
        "R1 E-1: an untracked admitted file under showUntrackedFiles=no",
    ),
    (
        "A-2: the label without the verifier's files outside its context",
        [(BUILD, ' $(outside "$1")', "")],
        STATIC,
        "R1 A-2: a change to pqz-core/nethermind/Dockerfile marks the verifier -dirty",
    ),
    (
        "E-3: the context copies untracked files that no ignore rule names again",
        [(BUILD, "git ls-files -cz -- $paths", "git ls-files -coz --exclude-standard -- $paths")],
        "python3 -I docker/test_bundle.py image context_is_a_copy",
        "A-4: seed.words in the context",
    ),
]

# re-review R2 (scratchpad review 2026-12-17, row E-3, verified and fixed by one fresh agent)
R2 = [
    (
        "E-3: a non-file at an indexed path no longer refused",
        [(BUILD, '    [ -z "$bad" ] || fail', '    [ -z "$bad" ] || :')],
        STATIC,
        "R2 E-3: a directory at an indexed file path must refuse the context",
    ),
]

# re-review R3 (row A-9, P3): one single-change mutant per safeguard of the context archive (replaces R2's second,
# which changed two guards at once)
R3 = [
    (
        "A-9: a deleted indexed file passes the path check (only directories refused)",
        [(BUILD, '[ -L "$f" ] || [ -f "$f" ] ||', '[ ! -d "$f" ] ||')],
        STATIC,
        "R3 A-9: the path check refuses a deleted file",
    ),
    (
        "A-9: the archive's error ignored",
        [(BUILD, '|| fail "the context archive ($2/ctx.tar)"', "|| :")],
        STATIC,
        "R3 A-9: the archive's own refusal",
    ),
    (
        "A-9: the extraction's error ignored",
        [(BUILD, '|| fail "the context extraction ($2/ctx.tar)"', "|| :")],
        STATIC,
        "R3 A-9: an extraction error must refuse the context",
    ),
    (
        "A-9: --no-recursion dropped",
        [(BUILD, "tar -c --null --no-recursion -T", "tar -c --null -T")],
        STATIC,
        "R3 A-9: the context archive recurses",
    ),
]

TASKS = {"1": T1, "2": T2, "3": T3, "5": T5, "A": A, "6": T6, "6t": T6T, "7": T7, "R": R, "R1": R1, "R2": R2, "R3": R3}
# their baselines need the images, a Nethermind copy and the e2e (ARCH-POS-0032: the machine's): CI's sweep names their
# committed records (runs/mutants_lib.py, MUTANTS_CI)
LOCAL_ONLY = {"A", "6", "6t", "7"}

if __name__ == "__main__":
    task = os.environ.get("DB_TASK", "")
    if task not in TASKS:
        sys.exit(f"DB_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-16-docker-bundle", local_only=LOCAL_ONLY)

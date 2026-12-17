# The node + verifier service Docker bundle (`docker/`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** build the bundle of [ARCH-POS-0045](../../decisions/ARCH-POS-0045.md): one image of `scaas-node`, one image
of `scaas-pqz-verifier` per parameter set, and one compose file that starts the node, the verifier or both; then prove
it with one end-to-end run beside a local Nethermind copy in which an `OFFCHAIN` token accepts a verdict the real
service signed.

**Architecture:** two images, two containers, two trust roles ([ARCH-POS-0039](../../decisions/ARCH-POS-0039.md)).
Every Docker file is under `docker/`; the build context is the repository root, cut down by an allowlist. The crates
are not edited (the password file form the owner ruled, owner ruling 3, is the [verifier key plan](2026-12-16-verifier-pq-sign.md)'s Task 1b): the images run the binaries with the configuration files and secrets the crates define. The verifier image reuses the reviewed-library check of the Nethermind image
(`pqz-core/nethermind/Dockerfile`, `build-image.sh`): same pinned Rust image, same per-set pin in
`Nethermind.Pqz/SelfTest.cs`. The compose file gives each service its own profile, its own network identity, its own
secrets and its own limits; nothing in it makes one service need the other.

**Tech Stack:** Docker with BuildKit and Compose v2; Rust 1.100.1 from the root `rust-toolchain.toml`, by the image
digest `pqz-core/nethermind/Dockerfile` pins; POSIX `sh` for the build and run scripts; Python 3 standard library for
the tests and the mutant runner; `pqz-core/nethermind/chain/copy.sh` for the Nethermind copy; the deploy and on-chain
scripts of `smartcontracts/evm/script/`.

**Spec:** [ARCH-POS-0045](../../decisions/ARCH-POS-0045.md) (the rule, clauses (a) to (h));
[node/ops.md §15](../../node/ops.md#container-bundle) (the operator text). Read, not reopened:
[ARCH-POS-0027](../../decisions/ARCH-POS-0027.md), [ARCH-POS-0015](../../decisions/ARCH-POS-0015.md),
[ARCH-POS-0013](../../decisions/ARCH-POS-0013.md), [ARCH-POS-0018](../../decisions/ARCH-POS-0018.md); the node's
[health](../../node/ops.md#health), [logs](../../node/ops.md#logs) and
[verifier section](../../node/ops.md#pqz-verifier); `scaas-node/node.example.toml`;
`scaas-pqz-verifier/README.md` and `pqz-verifier.example.toml`; the
[verifier-service spec](../specs/2026-11-30-pqz-verifier-service.md) and its
[plan](2026-12-09-pqz-verifier-service.md) (the lean service, not built: this bundle packages whatever binary the
crate builds, today's route and probe).

**Status:** IN PROGRESS on branch `docker-bundle` (from `dev` f9e24b661, 2026-12-16): Tasks 0 to 8 Step 5 done 2026-12-17 (group end A: docker/runs/2026-12-16-docker-bundle-group-a.txt; group end B and C: docker/runs/2026-12-17-docker-bundle-group-end.txt; the e2e record docker/runs/2026-12-16-docker-bundle-e2e.txt), Parts A to C **BUILT**, **UNAUDITED**; open: Step 6 (the review), Step 7 (ci-full and the whole-list mutant sweep, once pushed); reviewed 2026-12-16 (areas A, B, D, E, F), its findings fixed; the
owner ruled the review's two questions the same day (owner rulings 4 and 5 below: the node sample on the legacy
pull path; a relayed debit's signers); re-reviewed the same day, its findings fixed; re-reviewed a second time, its findings fixed. The rule is **BUILT** (Parts A to C); Parts A to C are this round;
Part D is **PLANNED**, a later round. Docs and Docker files only; no crate edit: the password file form (how the verifier's start-up reads the keystore password) is the [verifier key plan](2026-12-16-verifier-pq-sign.md)'s Task 1b;
the two services stay **UNAUDITED**
([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)), and a bundle around them does not change that label.

**Branch:** `docker-bundle`, its own worktree from `dev` (`scripts/vendor.sh link <main checkout> core kat research`,
then `check`). Commits local, staged by explicit path, `git commit --only -- <paths>`, `git diff --cached --name-only`
read before each commit, the session's attribution line, no `Signed-off-by`. No push and no merge: the owner says so.

**The verdict key's kind and sources are not this plan's:** they are
[VS-0014](../specs/2026-11-30-pqz-verifier-service.md#VS-0014) and its
[plan](2026-12-16-verifier-pq-sign.md) (an `mldsa65` key by default; the keystore with its password, or a BIP-39 seed
in a secret file). This plan mounts whatever secret files that source needs into the verifier container only, and
its Part C runs after that plan's Tasks 0a to 4, with an `mldsa65` verifier in normal mode: Task 6 Step 0 first
rebuilds the verifier image on that binary, and Task 8 reruns group A's image checks before the final run (review
rows D-3, RR1-3). Where a task below says
"the keystore and its password file", read "the verifier's key source files".

**Ready by:** the next SCaaS testnet reset (after PQZ L2 and `fndsa-multi` merge). Parts A to C are what the reset
needs; Part D does not block it.

**What it builds, and what it does not.**

| Builds | Does not build (who does) |
|---|---|
| `docker/scaas-node/Dockerfile`, `docker/scaas-pqz-verifier/Dockerfile`, each with its `Dockerfile.dockerignore` | any change under `scaas-node/`, `clients/`, `pqz-core/`, `smartcontracts/evm/src/` (a need found there stops the task and is reported) |
| (no crate edit: the verifier's password from a secret file is the [verifier key plan](2026-12-16-verifier-pq-sign.md)'s Task 1b, which this plan waits for) | any change in `scaas-pqz-verifier/` |
| `docker/build.sh`: the capped local build and the checks after it | an image pushed anywhere; a CI job that builds an image ([ARCH-POS-0027](../../decisions/ARCH-POS-0027.md)) |
| `docker/docker-compose.yml`, `docker/env.example`, `docker/README.md` | a reverse proxy, TLS termination, a log shipper, a metrics stack (the operator's) |
| `docker/test_bundle.py`: the static and the image tests; `docker/e2e.sh`: the run beside the Nethermind copy | the lean verifier service and its mailbox (its own plan); the node samples after the cutover to the node's own queue (Part D) |
| the mutant lists of the checks above | the on-chain run's `pqoff` group moved to the service's verdicts (Part D) |

## Facts this plan rests on (read on `dev` 5d5c4d1ab; Task 0 confirms each)

- **F1.** The verifier links `pqz-ffi` statically (`features = ["pqzl-rust", "fndsa-multi"]` since owner ruling 6, one `set-<set>` per build). There is
  no `libpqz_ffi.so` in its binary. Its own guard is the start-up `OP_SELFTEST` against the set's `selftest.json`.
- **F2.** The verifier has two routes, both `POST`; it has no health route. `main` binds the listener only after the
  keystore opened, every `rpc_urls` endpoint answered the pinned `chain_id`, and `check_pins` passed (the self-test,
  the registry's generation and `chainUid`). A listener that accepts is therefore a start that passed.
- **F3.** The verifier reads its keystore password from an environment variable only (`keystore_password_env`);
  the [verifier key plan](2026-12-16-verifier-pq-sign.md)'s Task 1b adds the file form (owner ruling 3; moved from this plan's Task 1a).
- **F4.** The node serves `/healthz` and `/readyz` on `admin_bind`. A non-empty `admin_bind`, `submit` or `indexer`
  requires `[external_pull]` at load (`config.rs`, the legacy rule, [NODE-JOB-0010](../../node/job-api.md#NODE-JOB-0010)); the gateway requires `submit` (`main.rs`:
  "gateway needs the submit module"); with `submit` on, the EVM arm reads the pull endpoint's `node_config` before any
  listener binds. A node that serves the gateway therefore needs a pull endpoint that answers at start: a gateway-only
  node without the pull path does not start as built (review row A-1; the sample's shape: owner ruling 4). The pull
  client reads its API key from the variable that `relay_api_key_env` names before its first request, and an unset
  variable stops the start (`main.rs` `legacy`, `external_pull.rs` `ExternalPull::new`); a variable set but empty is
  taken as the key and sent; with the indexer off (the
  sample's shape) the admin listener uses that key too, and the variable `indexer_api_key_env` names is not read,
  though the file must name one. The pull path is transitional: [ARCH-POS-0005](../../decisions/ARCH-POS-0005.md)
  (the node never depends on an ERP) holds, and the node's own queue
  ([NODE-JOB-0021](../../node/job-api.md#NODE-JOB-0021)) replaces the pull path later (owner 2026-12-16).
- **F5.** The node refuses `gateway_auth = "none"` on a non-loopback bind; inside a container the gateway binds all
  interfaces, so it needs `bearer` or `hmac` and a secret variable.
- **F6.** The node never creates its store: `scaas-node store init` does, once.
- **F7.** The node's gateway fills a PQZ debit's verdict from `[pqz_verifier] endpoints` before it simulates
  (`gateway.rs`, `pqz_fill`). With no endpoint answering, an `OFFCHAIN` debit is refused or waits; other jobs are
  untouched.
- **F8.** `scaas-rpc` carries its own trust roots (rustls with the bundled `webpki-roots`); neither binary reads the
  system's CA store.
- **F9.** `.gitignore` holds `.env` and `.env.*` at any depth: `docker/.env` is ignored, and a file named
  `.env.example` would be ignored too. The committed example is therefore `docker/env.example`.
- **F10.** A worktree's `vendor/` holds links into another checkout that no build stage can follow;
  `build-image.sh` copies the packages into a context directory and runs `scripts/vendor.sh check core` on the copy.
- **F11.** `smartcontracts/evm/script/onchain/matrix.sh` has `ONCHAIN_PQZ=offchain` (only the `OFFCHAIN` group);
  `pq.py` signs that group's verdicts itself through one replaceable function (`E.verdict`).

## Properties and their tests

Each row is a required property; the test named must fail when the property is broken (the positive control first,
one change per negative). "static" needs `docker compose config` only; "image" needs the built image; "run" needs the
bundle up (Part C's harness).

| Id | Property | Test (kind) | Task |
|---|---|---|---|
| P1 | **No secret in an image**: no layer, build argument, label or history line of either image holds a secret. A canary secret placed in the context before the build (an untracked `docker/.env`, a keystore under `scratchpad/`, a variable in the builder's environment) is in no layer and no `docker history --no-trunc` line | image | 3 |
| P2 | **No secret in a committed file**: every assignment in `docker/env.example` has an empty value or a non-secret one from a fixed list (profile names, a set name, a file path, a port); the compose file takes every secret from a `secrets:` file or a variable, never a literal; no machine path | static | 3, 5 |
| P3 | **The context is an allowlist**: each `Dockerfile.dockerignore` starts from `*` and re-admits only what its Dockerfile copies; `.git`, `.env*`, `scratchpad/`, `runs/`, `target/` are in no context | image (P1's canary), static | 1, 2, 3 |
| P4 | **The verdict key is the verifier's only**: with both up, the node container has no mount, secret, volume or variable of the verifier's (by `docker inspect` of both), cannot read the keystore's or the password file's path, and shares no writable volume with the verifier; the verifier has none of the node's (lane keystore, passphrase, gateway secret, the pull path's API key, F4); the verifier's and the node's secret sources are different host paths | static, run | 5, 6 |
| P5 | **Non-root**: each image's configured user is a fixed numeric non-zero uid; in the running container the process's uid is non-zero, the image's or the one P20's choice names; the root file system is read-only, every capability dropped, `no-new-privileges` set; only the node's store volume is writable | image, static, run | 1, 2, 5, 6 |
| P6 | **Limits**: each service has a memory limit and a CPU limit, a restart policy `on-failure` with a bounded count (a start that fails closed does not loop: each turn of the verifier runs scrypt and the start reads), and a size-bounded log; the running containers carry them; what the policy does across a restart of the Docker daemon is what Task 0 Step 5 records, and the README says it | static, run | 5, 6 |
| P7 | **Health**: each service has its own health check that is healthy only after the process passed its start checks; a verifier whose configuration pins another `chain_id` never turns healthy, and neither does a node whose store is missing | static, run | 5, 6 |
| P8 | **Pinned and reproducible inputs**: every `FROM` and the Dockerfile frontend are pinned by digest; the Rust image digest is the one `pqz-core/nethermind/Dockerfile` names; the build stage refuses any compiler but the root `rust-toolchain.toml`'s (`RUSTUP_AUTO_INSTALL=0`, the version line compared) before it compiles; cargo runs `--locked`; the vendor core group is checked inside the stage before any cargo command | static, image | 1, 2 |
| P9 | **The reviewed library of the set**: a verifier build at `PQZ_SET` fails unless the PQZ library built from the same context, toolchain and set has the set's `ExpectedLibrarySha256` (`Nethermind.Pqz/SelfTest.cs`, the one pin); the Dockerfile checks it again, not only the script; the image's labels say the set, that hash, the set's self-test hash and the commit; an unknown set fails; a binary of one set is never tagged as another's | image | 2 |
| P10 | **One image per set**: the image of a set starts only at that set (its own `OP_SELFTEST` at start, F1) and refuses a `[releases]` row of another set, as the binary does today | image, run | 2, 6 |
| P11 | **Node lists** ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)): each service's RPC endpoints come from its own configuration file as a list; `docker/` has no single-URL variable and no default endpoint; the README repeats the verifier's operator rule (under `failover` every endpoint is a node its operator trusts; `strict_majority` needs two or more) and the node's quorum rule; the bundle discovers no node | static | 5 |
| P12 | **Never an oracle** ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)): the bundle adds no route, proxy, sidecar or log setting; the only processes are the two binaries; no file under `docker/` raises a log level to one that prints request bodies | static | 5 |
| P13 | **The node is open**: no file under `docker/` names a consumer of the node (the pattern `scripts/docs_check.py`'s consumer check uses, read from it, not copied) | static | 5 |
| P14 | **A capped build**: `docker/build.sh` passes a memory cap and at most two build jobs to every build, runs one build at a time, and refuses to run inside `scripts/capped` or `timeout`; the record of a build shows the cap | static, image | 1 |
| P15 | **Local only** ([ARCH-POS-0027](../../decisions/ARCH-POS-0027.md)): the built images have empty `RepoDigests`; no file of the repository pushes one; no workflow builds one | image, static | 1, 2, 5 |
| P16 | **Three modes, neither needs the other**: the compose file has exactly the two services, each under its own profile (`node`, `verifier`); with no profile nothing starts; no `depends_on`, shared volume or shared secret between them; `--profile verifier` brings the verifier up healthy with no node container, `--profile node` the node healthy with no verifier container, both profiles both, on one compose network | static, run | 5, 6 |
| P17 | **Loopback by default**: every published port is bound to the host's loopback; the verifier's listener is reachable from the node by its service name when both run | static, run | 5, 6 |
| P19 | **The password from a file** (owner ruling 3): when the `…_FILE` form names a file, the service's password is that file's bytes; both forms set, or the file missing, unreadable, empty or above its byte bound, is a named refusal at start that prints neither the password nor the file's content; the env form alone works as before; in the bundle the verifier uses the file form, and `docker inspect` of the running verifier container (its environment, its configuration, its labels) holds no byte string equal to the password | crate tests, run | PQ 1b, 5, 6 |
| P20 | **Secret files readable by their service only**: Compose mounts a file secret by bind mount with the host file's owner and mode (the `uid`, `gid` and `mode` keys are ignored for a file source); each secret file on the host is owned by the uid its service runs as, with mode 0400, and the README states the owner and the mode of each; the verifier refuses at start, before it reads the content, a password file or a seed file with any group or other permission bit (the [verifier key plan](2026-12-16-verifier-pq-sign.md)'s Task 1b file reader, which its seed file reuses): the mode in the container is the host file's, so the refusal also guards an operator's plain `docker compose up`, not only the harness. The two keystores are encrypted at rest and no start check reads their mode; the README's owner and mode are their guard | crate tests, static, run | 0, PQ 1b, 5, 6 |
| P21 | **No weakening setting in the bundle**: the compose file passes the verifier no variable but the paths of its secret files (the test is that allowlist over the evaluated configuration); no sample under `docker/` (the env example, the README) sets either of the verifier's two weakening settings (a key that is not post-quantum; a seed in a plain variable, [VS-0014](../specs/2026-11-30-pqz-verifier-service.md#VS-0014)) or names a seed variable (a search for those names as whole names, never as a prefix of a longer one such as the seed file's `…_MNEMONIC_FILE` variable, with the test file itself excluded, on the names the verifier key plan's Task 3 fixes, so it runs once that task is done); the README describes the two settings by what they allow and never writes their keys (the verifier's own README names them) | static | 5 |
| P18 | **The bundle works**: beside a Nethermind copy without the PQZ precompile, an `OFFCHAIN` token accepts a debit whose verdict the bundle's verifier signed, once asked directly (an `mldsa65` holder, an `mldsa65` verifier) and once through the node's gateway (a classical envelope signer, an `mldsa65` holder, an `mldsa65` verifier: the shape with three `mldsa65` signers cannot fit 2^24, a known limit by owner ruling 5); a verdict signed by a key that is not the token's verifier is refused by the token, and a verifier the token does not name signs nothing | run | 7 |

## Global Constraints

- **Docs and Docker files only; no crate edit** (the password file form is the [verifier key plan](2026-12-16-verifier-pq-sign.md)'s Task 1b). No crate,
  contract or core edit. A task that needs one (a health route, a setting) stops and reports it with the fact that
  requires it.
- **Docker bypasses `capped`** (AGENTS.md "Machine"). Every `docker build` carries the memory cap and `-j 2`; every
  `docker run` and every service a memory and a CPU limit. One build at a time. A build the cap kills is reported
  with its numbers, not rerun higher (open point 5). No `sleep` or `until` loop that could match itself: a wait is
  `docker compose up --wait` or `docker wait`, with a deadline.
- **No timing run.** Limits are sized from observed peak memory of the Part C run, never from a calibration.
- **Secrets.** Every test secret is made at run time under a `mktemp -d` directory outside the repository and
  removed on exit. No key, password, mnemonic, machine path or temp path in a committed file or a committed record;
  records print addresses, UAs and transaction hashes only.
- **Runs are never silent:** the scripts print one short line per step (start, ok, FAIL, a heartbeat about every
  30 s); full output goes to a git-ignored `.log`; a committed record is `step | commit | rc | counts`.
- **Interfaces are stated as properties and their tests.** No task fixes a script's options, a stage name or a
  variable name beyond those the rule itself names (`PQZ_SET`, `COMPOSE_PROFILES`, the profiles `node` and
  `verifier`, the file names of ARCH-POS-0045 (a)).
- **Mutants** ([ARCH-POS-0023](../../decisions/ARCH-POS-0023.md)): one runner
  `docker/runs/2026-12-16-docker-bundle-mutants.py` on `runs/mutants_lib.py` (so `scripts/mutant_guard.py`: a deadline
  per mutant, the restore on every exit, a dirty target refused), one list per task. Each mutant names the test that
  must kill it; "killed elsewhere" is a survivor. A mutant that needs an image build is listed as such and runs only
  at its group's end.
- **Formatting:** `scripts/format.sh --check` over every new file before each commit (a new runner `.sh` broke CI
  twice).
- New source files carry `SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0`.
- Do not touch the live testnet stack, its containers or its RPC port. Every run here is on the local copy
  (project `pqzcopy`) and on containers this plan names with its own compose project name. Never restart, stop or
  reconfigure the shared Docker daemon: the live testnet runs on it.

### Gate recipes

- **G-static:** `python3 docker/test_bundle.py static` (needs the Docker CLI, builds nothing).
- **G-image:** `docker/build.sh` for the images the task touches, then `python3 docker/test_bundle.py image`.
- **G-run:** `docker/e2e.sh` (Part C).
- **G-svc** (the [verifier key plan](2026-12-16-verifier-pq-sign.md)'s Task 1b; moved): from `scaas-pqz-verifier`, `../scripts/capped cargo test --offline --locked -j2`, then
  `../scripts/capped cargo clippy --offline --locked --all-targets -- -D warnings`. No file of the pqz gate's paths
  is edited, so that gate is not run.
- **G-fmt:** `scripts/format.sh --check`. **G-docs:** `python3 scripts/docs_check.py check`, `… paths`,
  `python3 scripts/decisions_split.py --check`.

## Controller calls (the owner may override each)

1. **(Owner ruling 1, 2026-12-16.) P9 is checked on a library built beside the service**, because the service links the library statically (F1):
   the build makes `libpqz_ffi.so` from the same context, Rust image and set (the Nethermind Dockerfile's own
   target, reused, not copied), requires the set's `ExpectedLibrarySha256`, and only then builds the service from
   that tree. It proves the core sources and the toolchain are the reviewed ones; it does not pin the service
   binary's own bytes: that pin is Part D's D5.
2. **(Owner ruling 3.) The password is a secret file in the bundle:** the keystore and its password are two compose
   secret files of the verifier only; the verifier's environment holds the password file's path. Task 1a's own
   calls (Task 1a moved to the [verifier key plan](2026-12-16-verifier-pq-sign.md)'s Task 1b, content unchanged): the file's bytes are the password exactly, with no trimming (the password may be any bytes, as today; the
   README says to write the file without a trailing newline); the file is read within a byte bound before anything
   is allocated for it; both forms set is a refusal, never a preference. The refusal at start of a password file or a seed file with
   any group or other permission bit (P20; review row fb-RR1-6) is a new start refusal of the verifier, recorded in
   [VS-0014](../specs/2026-11-30-pqz-verifier-service.md#VS-0014)'s key sources: a controller call, the owner may
   override it.
3. **(Owner ruling 4.) The node's sample runs gateway + submit on the legacy pull path as built** (F4, review row
   A-1): `[external_pull]` names the operator's pull endpoint, the admin listener is on and `/healthz` is the
   node's health check. Part C runs a stand-in pull endpoint as a process of the harness, never a compose service
   (P16), and lists the test token in what it serves. No node edit. The sample is transitional under
   [ARCH-POS-0005](../../decisions/ARCH-POS-0005.md) and [NODE-JOB-0010](../../node/job-api.md#NODE-JOB-0010): the
   node depends on no ERP, and `[external_pull]` names whatever pull endpoint the operator runs. Once the node's own
   queue ([NODE-JOB-0021](../../node/job-api.md#NODE-JOB-0021)) replaces the pull path, the default sample is
   gateway-only, as the `TODO.md` row of 2026-10-12 asks (owner 2026-12-16; Part D's D3).
4. **The node's sample configuration names the bundle's verifier** as one `[pqz_verifier] endpoints` entry, by its
   service name. With the profile `verifier` off, that endpoint does not answer and the node behaves as built (F7).
   The README says so and shows the line to remove for a node that never serves `OFFCHAIN` tokens.
5. **(Owner ruling 2.) The copy "without the PQZ precompile" is the stock pinned Nethermind image**, no plugin,
   started by `copy.sh` with its stock genesis: no PQZ, ML-DSA or Falcon precompile, so the software paths of
   ARCH-POS-0018 run there too. Task 6 reports what the stock copy lacks.
6. **Part C reaches the copy by attaching the bundle's two services to the copy's network** at run time; no port of
   the copy is published for it. How (an override file under `docker/`, or an external network named by a
   variable) is the implementer's, under P16 and P17.
7. **`docker/test_bundle.py`'s static part runs in CI** (the docs job's cost class: no build), listed in
   `.github/ci_changes.py` for `docker/`; nothing in CI builds an image.
8. **Limits start at** node 1 GiB and 2 CPUs, verifier 2 GiB and 2 CPUs (its `concurrency = 2`), and are replaced by
   Task 8 with the Part C run's observed peak plus a margin, old → new in the commit.

## File Structure

| Path | Responsibility | Task |
|---|---|---|
| `docker/scaas-node/Dockerfile`, `…/Dockerfile.dockerignore` | the node image: build stage, runtime stage, labels | 1 |
| `docker/scaas-pqz-verifier/Dockerfile`, `…/Dockerfile.dockerignore` | the verifier image at `PQZ_SET`: the library check, the service, labels | 2 |
| `docker/build.sh` | the capped build of one image or all, the context for a worktree with vendor links (F10), the checks after the build, the record under `docker/runs/` | 1, 2 |
| `docker/test_bundle.py` | the tests of P1 … P21 by kind (`static`, `image`); stdlib only | 1 … 6 |
| `docker/docker-compose.yml`, `docker/env.example` | the two services, their profiles, secrets, limits, health checks, network | 5 |
| `docker/e2e.sh` | the copy, the deploy, the run-time configuration and secrets, the three modes, the verdict run, the teardown | 6, 7 |
| `docker/README.md` | the three commands, the build, the files an operator writes, the operator rules, the known limits | 5, 8 |
| `docker/runs/` | the mutant runner, its lists and records, the build and run records | all |
| `.github/ci_changes.py`, `.github/workflows/ci.yml` | the static test's row and step | 5 |
| `docs/node/ops.md` §15, `docs/decisions/ARCH-POS-0045.md`, `AGENTS.md`, `scaas-node/README.md`, `scaas-pqz-verifier/README.md`, `TODO.md`, `COMPLETED.md` | status tags to BUILT, the link to `docker/README.md`, the rows | 8 |

## Part A — the images

### Task 0: Entry and inventory

No file of the bundle is written. Output: `docker/runs/2026-12-16-docker-bundle-entry.txt`.

- [x] **Step 1:** `scripts/vendor.sh check`; `python3 scripts/docs_check.py check`; record the commit.
- [x] **Step 2:** confirm F1 … F11 on the branch's tree, one line each with the file and line that shows it. A fact
  that no longer holds stops the plan at the task it feeds.
- [x] **Step 3:** list what each release binary needs at run time (`ldd`, files opened at start): the shared
  libraries the runtime base must hold, and that no CA bundle is needed (F8); and the verifier's health probe (it
  has no health route, F2: a TCP connect run inside the container) with the tool that runs it, and the node's
  (`/healthz` on the admin listener) with its tool. Confirm, with file and line, that the node's admin listener binds
  only after its start checks (the store, the pull endpoint's `node_config`), so a `/healthz` that answers is a start
  that passed (P7). List the node e2e's stand-in of the pull endpoint, if one exists, for Task 6 to reuse, and the tool that signs a UA
  authorization over a given digest with an `mldsa65` key (Task 7's Negative 1: a `ua-rs` signer, or the on-chain
  scripts' `clientkeys` signer). Tasks 1
  and 2 require the runtime base to hold the probe tools; a probe that needs a crate change stops the plan here as
  an owner question.
- [x] **Step 4:** run the library-hash check (`ffi-hashes.sh`, or the Nethermind Dockerfile's `ffi-export` target)
  at the four sets on the branch's tree and record each set's hash beside its pin: the verifier links `pqz-ffi`
  statically, so a tree whose `pqz-core` is not the reviewed one cannot build any verifier image (no `FFI_REV`
  split). A mismatch is reported before any bundle file is written, never a pin edit.
- [x] **Step 5:** settle P20 with one `docker compose config` and one run of a throwaway service under the temp
  directory: a file secret's owner and mode in the container are the host file's. Record how the service's uid
  meets the file (the README's `chown` to the image's uid, or the service's user from a variable whose default is
  the image's: the implementer's, under P20), with these three facts written beside the choice: an unprivileged
  harness cannot `chown` a file to the image's uid; under a `user:` override the node's store volume, owned by the
  image's uid, is not writable unless the choice also covers it; a variable may be set to 0, which P5 refuses. Record
  what `on-failure` does across a restart of the Docker daemon for a container that was running (P6), from Docker's
  documented restart policy, or from a run on an isolated daemon of the harness's own (its own data root and socket
  under the temp directory), never by restarting the shared daemon (Global Constraints: the live testnet runs on
  it); the record names which source settled it.
- [x] **Step 6:** commit the record.

### Task 1: The node image (P3, P5, P8, P14, P15)

- [x] **Step 1 (red):** write in `docker/test_bundle.py` the static tests of P8 (every `FROM` and the frontend by
  digest; the Rust digest equal to the Nethermind Dockerfile's, read from that file), P3 (the ignore file starts
  from `*`; every re-admitted path is one the Dockerfile copies) and P14 (the build script's cap, job count and its
  refusal inside `capped` and `timeout`), and the image tests of P5 (user) and P15. Run: they fail, no file exists.
- [x] **Step 2:** write the Dockerfile and its ignore file. Required: a build stage on the pinned Rust image that
  checks the compiler line and the vendor core group before cargo, builds `scaas-node` `--release --locked -j 2`;
  a runtime stage on a digest-pinned base of the same distribution release as the build image, holding the binary,
  the licence, a fixed numeric user, no shell script of ours, no package manager run without a pinned snapshot; the
  default command is the node with a configuration path under a mounted directory; labels for the commit and the
  toolchain. The same image runs `store init`, `addresses` and `keystore new` as one-off commands.
- [x] **Step 3:** write `docker/build.sh` for the node: the context (the root, or a checked copy when `vendor/`
  holds links, F10), the capped build, then the checks: the labels, empty `RepoDigests`, the user, `--version`
  runs, the record.
- [x] **Step 4:** build once; G-static, G-image green; G-fmt.
- [x] **Step 5:** the task's mutants: a `FROM` by tag only; another Rust digest; the compiler check removed; the
  vendor check removed; `USER` removed; the ignore file's `*` removed; the memory cap removed from the build line;
  `-j 2` removed. Each killed by the test of its property.
- [x] **Step 6:** commit the code and the list; run the mutants on that commit; commit the record.

### Task 1a: moved (the password from a secret file)

Built by the [verifier key plan](2026-12-16-verifier-pq-sign.md)'s Task 1b (moved 2026-12-16, content unchanged; owner remark: the reader is a `scaas-pqz-verifier` start-up feature, not a Docker one). This plan waits for it.

### Task 2: The verifier image, one per set (P3, P5, P8, P9, P10, P15)

- [x] **Step 1 (red):** add the tests of P9 and P10: a build with a wrong expected hash fails in the Dockerfile
  itself (the script's own compare bypassed); a build at an unknown set fails before any compile; the image's
  labels equal the set, the set's `ExpectedLibrarySha256`, the set's self-test hash and the commit; the image of
  `n2304-kmax4096` run with no configuration prints the binary's own refusal, and its binary reports its set.
- [x] **Step 2:** write the Dockerfile and its ignore file as in Task 1, plus: `PQZ_SET` as a build argument with no
  hidden default in the script (the script names the set it builds in its record); the library of controller
  call 1 built and compared before the service; the service built `--no-default-features --features set-<set>`.
- [x] **Step 3:** extend `docker/build.sh`: the set's two pins read from `Nethermind.Pqz/SelfTest.cs` as
  `build-image.sh` reads them (one source; a missing pin fails), the tag carrying the set's name, the checks after
  the build (labels, `RepoDigests`, user, the library hash in the record).
- [x] **Step 4:** build at `n2304-kmax4096`; G-static, G-image green; G-fmt.
- [x] **Step 5:** mutants: the Dockerfile's hash check removed; the script's compare removed; the set argument not
  passed to the cargo line (the default set built under another set's tag); the self-test label taken from another
  set; plus Task 1's eight on this Dockerfile.
- [x] **Step 6:** commit, mutants, record, as Task 1.

### Task 3: No secret in an image or a committed file (P1, P2, P3)

- [x] **Step 1 (red):** the canary test of P1: before a build, place three canaries (random strings made at run
  time) in an untracked `docker/.env`, in a keystore-shaped file under `scratchpad/`, and in the builder's
  environment; build both images; export every layer and the history; require no canary anywhere. The positive
  control comes first: a throwaway Dockerfile variant under the temp directory that copies the whole context must
  make the same scan find the canary; without that control passing the test is not trusted.
- [x] **Step 2 (red):** the committed-file test of P2 over every tracked file under `docker/` (names only; no value
  that is not on the fixed list; no machine or temp path).
- [x] **Step 3:** fix whatever the two tests find in Tasks 1 and 2's files. G-static, G-image; G-fmt.
- [x] **Step 4:** mutants: `.env*` re-admitted in an ignore file; `scratchpad/` re-admitted; a build argument that
  carries the environment canary; a literal value added to `docker/env.example` (written once Task 5 has the file;
  until then against a fixture).
- [x] **Step 5:** commit, mutants, record.

### Task 4: Group end A

- [x] **Step 1:** the verifier image at the other three sets, one build at a time; P9 and P10 at each. A set whose
  library hash differs from its pin is a finding reported with both hashes, never a pin edit.
- [x] **Step 2:** every image mutant of Tasks 1 to 3 that was deferred to the group end.
- [x] **Step 3:** G-static, G-image over the five images, G-fmt, G-docs; the record
  `docker/runs/2026-12-16-docker-bundle-group-a.txt` (`step | commit | rc | counts`, image ids, sizes, labels).

## Part B — the bundle

### Task 5: The compose file (P2, P4 … P7, P11 … P13, P15 … P17)

- [x] **Step 1 (red):** write the static tests of P2, P4, P5, P6, P7, P11, P12, P13, P15, P16, P17, P20 and P21 against
  `docker compose -f docker/docker-compose.yml config --format json`, evaluated for each of the three profile
  choices and for none. Run: they fail, no compose file exists.
- [x] **Step 2:** write `docker/docker-compose.yml`. Required, beyond the properties' rows: its own project name;
  the images by the tags `docker/build.sh` writes, never built by `up`; each service's configuration file mounted
  read-only from a path a variable names; the verifier's keystore as a `secrets:` file granted to the verifier
  only, its password as a second one, also the verifier's only, with the `…_FILE` variable set to its mounted path
  (P19); the node's lane keystore as a secret granted to the node only; each service's secret variables listed on
  that service only and passed through by name, never a `${…}` value that turns an unset variable into an empty one; the node's store on a named volume of the node only; one bundle network; `PQZ_SET` choosing the
  verifier's image tag.
- [x] **Step 3:** write `docker/env.example` (F9: this name): `COMPOSE_PROFILES`, `PQZ_SET`, the paths of the two
  configuration files and of the secret files, the names of the secret variables with empty values (the node's:
  the gateway secret, the lane keystore's passphrase, the pull path's API key of F4). Check
  `git check-ignore` says the example is tracked and `docker/.env` ignored.
- [x] **Step 4:** write `docker/README.md`: the three commands
  (`docker compose -f docker/docker-compose.yml --profile node up -d --wait`, the same with `--profile verifier`,
  and with both), `COMPOSE_PROFILES` as the alternative; the build; the one-off `store init`; the files an operator
  writes, their owner and mode (P20), and who may read them; that the verifier's seed file is clear text at rest
  while the keystore is not, and that it is never the node's lane mnemonic (different paths, P4); the node's
  secrets that stay variables (the gateway secret, the lane keystore passphrase, the pull path's API key: unset, the node does not
  start; set but empty, it sends an empty key, F4): their values sit in `docker/.env` (mode 0600) and show in `docker inspect` of
  the node container; that the node's sample is transitional (controller call 3); what `on-failure` does across a
  daemon restart (Task 0 Step 5); the operator rules of P11; the known limits
  (behind a proxy or the Docker bridge the verifier's per-address rate limit sees one address, and the node's
  `[pqz_verifier]` calls arrive from the node's own address on the bundle network, so `rate_per_minute` is sized for
  them; today's verdict route is unauthenticated, so the loopback default of P17 is the guard until the lean service
  is built; a keystore's 32 bytes do not say their kind: under a post-quantum kind a keystore of another kind derives
  another UA and is refused at start as not registered, while under the `secp256k1` setting no record is read, so a
  keystore of another kind starts as a native UA of its own and signs verdicts and ordinary probes only for a token
  that names that UA (the token meant for the post-quantum UA gets `NOT_THIS_VERIFIER`; a proposal probe signs the
  fixed probe statement whatever verifier the token names, as for every kind); the start line prints the UA, the operator's check
  against the token's verifier; a key's bytes are never reused under another kind); **UNAUDITED**.
- [x] **Step 5:** the CI row and step of controller call 7. G-static green; G-fmt; G-docs.
- [x] **Step 6:** mutants, one per property: the verifier's secret granted to the node; the password file granted
  to the node; the verifier given the password as a variable instead of the file; a volume shared by both; `user` removed; `read_only` removed; a memory limit removed; a health check
  removed; a health check that always passes; a restart policy without a bound; a variable other than a secret
  file's path passed to the verifier (P21's allowlist); a weakening setting's name written into the env example or
  the README (P21's search, once the verifier key plan's Task 3 named the settings); `depends_on` from the verifier
  to the node, and the reverse; a
  service without a profile; a port published on all interfaces; a single-URL variable added; a third service
  added; a consumer's name in a comment; a literal secret in the compose file; `build:` added to a service.
- [x] **Step 7:** commit, mutants, record.

## Part C — the run beside the Nethermind copy

### Task 6: The harness; three modes, health, isolation at run time (P4 … P7, P10, P16, P17, P20)

- [x] **Step 0:** the verifier image rebuilt on the tree that holds the
  [verifier key plan](2026-12-16-verifier-pq-sign.md)'s Tasks 0a to 4 (its binary now builds `clients/ua-rs`):
  the verifier Dockerfile's copies, its ignore file and the in-stage vendor check follow the service's new
  dependency graph (`clients/ua-rs` and its path dependencies, `vendor/`'s `falcon-rs` packages, as that plan's Task
  0 Step 4 lists them); P3's static test rerun; G-image at the default set green. The record names the image id, and
  every run of Tasks 6 and 7 uses that id (review row RR1-3); Task 8 rebuilds on the final tree and its runs use the
  ids it records.
- [x] **Step 1 (red):** write `docker/e2e.sh` up to "the bundle is up", with its run-time assertions, and run it:
  it fails at the first missing piece. Stages, each a printed line and a resumable step:
  1. a fresh copy (`copy.sh init`, the stock image and genesis of controller call 5, `up`), its own `COPY`
     directory under the temp directory; never a copy that is already up (the copy's project and container names
     are fixed, `pqzcopy`), never the live stack;
  2. the deploy on the copy with the deploy scripts as they are (the deploy set without the precompiles), and one
     `OFFCHAIN` token whose verifier is the UA of a throwaway verdict key made here (an `mldsa65` UA, its expanded
     key cached part by part and then registered, the only order the registry accepts without a precompile, as the
     [verifier key plan](2026-12-16-verifier-pq-sign.md) says; this stage is also where that plan's gas rows are
     read), and a second throwaway `mldsa65` UA, cached and registered the same way, that no token names (Task 7's
     negatives);
  3. the run-time files outside the repository: the verifier's configuration (the copy's RPC as a one-entry list,
     the chain id, `chain_uid`, the registry and its generation, the release of the token → the set), its keystore
     and its password file, each owned by the verifier's uid at mode 0400 (P20); the node's configuration (controller
     calls 3 and 4: gateway + submit, `[external_pull]` naming the harness's stand-in pull endpoint, which the
     harness starts here as its own process and stops at teardown, the node e2e's stand-in if Task 0 found one), its
     lane keystore funded with gas only, its gateway secret and the pull path's API key (F4), both run-time variables
     of the node only. The stand-in listens on an address the node container reaches on the network of controller
     call 6, never the host's loopback, and the node's run-time configuration names it; it refuses a request whose
     API key is not the run's; the shipped compose file has
     no line for it. `store init` as a one-off container. The record names the RPC address the two services use on the copy and its proxy's
     limit (10 requests a second per address, `nginx-rpc.conf`);
  4. the three modes in turn, each `up --wait` then `down`: verifier alone (P16: healthy, no node container),
     node alone (healthy, no verifier container), both;
  5. with both up: P4 (inspect both; the node container cannot read the keystore path or the password file),
     P19 (the password's bytes appear nowhere in `docker inspect` of the verifier container; the positive control
     first: the same search finds a marker variable set on that container; with the seed-file source the same
     search for the seed's words, the verifier key plan's Q6), P20 (the verifier started by plain `docker compose up`
     with a copy of its password file at mode 0444 stops with the [verifier key plan](2026-12-16-verifier-pq-sign.md)'s Task 1b named refusal and never turns healthy),
     P5 (uids, read-only root),
     P6 (limits as inspected), P17 (the node resolves and reaches the verifier by name; the published ports answer
     on loopback only);
  6. P7's negatives, one change each against the healthy control: a verifier configuration pinning another
     `chain_id` never turns healthy; a node whose store was not created never turns healthy; a node whose pull path's
     API key variable is unset, and one whose variable is set but empty, never turns healthy (F4: unset, the node's
     own refusal; empty, the stand-in refuses the key at the start read); P10's: a `[releases]`
     row of another set stops the verifier;
  7. teardown on every exit, only of what this run started (a flag set after its own `up`): the bundle down, the
     copy down, its data dirs wiped through `copy.sh wipe` (they belong to the container user), the temp directory
     removed.
- [x] **Step 2:** make it pass. Whatever needs a crate change stops the task (Global Constraints).
- [x] **Step 3:** G-run to stage 7, G-static, G-fmt.
- [x] **Step 4:** mutants on the harness's own checks: the P4 assertion inverted target (it inspects the verifier
  instead of the node); the verifier started with the password in a variable (P19's search must find it); a P7 negative that reuses the healthy configuration; the stand-in's key check removed (the empty-key negative
  must then fail); the teardown removed (the next run must
  refuse a copy that is up). And the Task 5 mutants that only a run can kill, if any survived G-static.
- [x] **Step 5:** commit, mutants, record.

### Task 7: One verdict accepted, one refused (P18)

- [x] **Step 1 (red):** extend the harness after stage 5 and run it; it fails where the verdict is asked.
  - **Positive, direct:** a proof-carrying debit by an `mldsa65` holder on the `OFFCHAIN` token built by the on-chain
    scripts' own prover; its verdict asked of the bundle's verifier over HTTP (the request of `scaas-pqz-verifier/README.md`),
    placed in the call; the token accepts it; the record shows the transaction hash and the verifier's UA.
  - **Positive, through the node:** the same kind of debit as a relayed operation sent
    to the node's gateway with no verdict, its envelope signed by a classical signer, its holder and the verifier
    `mldsa65` (three `mldsa65` signers cannot fit 2^24 without the precompile: a known limit, owner ruling 5); the node asks the bundle's verifier (F7) and the token accepts. This row is the bundle's own.
  - **Negative 1 (the token refuses):** the direct positive's verdict, same fields, signed in the positive's form
    (an `mldsa65` `UASig` with empty `keyData` over the same digest; the signer is the tool Task 0 Step 3 lists, a
    `ua-rs` signer or the on-chain scripts' `clientkeys` signer) by the second `mldsa65` key of stage 2, registered and cached but not the
    token's verifier (not the built `pqoff` negative's native `UAAuth` signer, whose key could not start Negative
    2's container in normal mode): the token reverts `PqzVerdictRejected()`. One change against the direct positive.
  - **Negative 2 (the service signs nothing):** a second verifier container of the same image holding that second
    key, which passes the start check because it is registered, asked for the same token: a named refusal
    (`NOT_THIS_VERIFIER`), no signature in the answer or its log.
  - **Negative 3 (the node holds nothing):** with the profile `verifier` down and the node up, the gateway answers
    the relayed debit with its built refusal and sends no transaction.
- [x] **Step 2:** make it pass with the scripts as they are plus the smallest hook the test needs in the test's own
  files; an edit to `pq.py` or `e2e.py` beyond calling them is Part D's and stops the task.
- [x] **Step 3:** G-run whole, twice from a clean state (the second run must not depend on the first).
- [x] **Step 4:** mutants: negative 1 signed by the verifier's own key (must be accepted, so the negative's assert
  must fail); negative 2's container given the first key; the "no signature in the log" check removed against a
  fixture log that holds one.
- [x] **Step 5:** commit, mutants, the record `docker/runs/2026-12-16-docker-bundle-e2e.txt` (steps, counts, the
  chain id, addresses, transaction hashes, image ids; no key).

### Task 8: Group end B and C; the docs

- [x] **Step 1:** the images first, on the final tree: the verifier binary changed after group A (the
  [verifier key plan](2026-12-16-verifier-pq-sign.md)'s Tasks 0a to 4 add `ua-rs` to its build), so G-image at the
  four sets, P1's canary and Part A's image mutants run again here, and their record, with the image ids, replaces
  `docker/runs/2026-12-16-docker-bundle-group-a.txt`.
- [x] **Step 2:** the observed peak memory of each container in Task 7's run; the limits of controller call 8
  replaced, old → new in the commit; then G-static and G-run on the image ids of Step 1 (the run's record names
  them, and they must equal Step 1's).
- [ ] **Step 3:** every deferred mutant of Tasks 5 to 7; the whole list once more on the final tree. (2026-12-17: no
  deferred mutant left, Part A's image mutants rerun at ec5724ad7, 2/2; the whole list is CI's manual sweep,
  ARCH-POS-0032: open until the branch is pushed.)
- [x] **Step 4:** docs: `docs/node/ops.md` §15 and ARCH-POS-0045's status to **BUILT**, **UNAUDITED**, naming the
  tests; `AGENTS.md`'s `docker/` row from SPECIFIED to BUILT; one line and a link in `scaas-node/README.md` and
  `scaas-pqz-verifier/README.md`; the `TODO.md` row closed into `COMPLETED.md` with the commits (in a commit that
  holds more than `TODO.md`).
- [x] **Step 5:** G-fmt, G-docs, `python3 scripts/test_docs_check.py`; the round record.
- [ ] **Step 6:** the review ([docs/review.md](../../review.md), skill `scaas-review`): a fresh Fable agent that
  wrote none of it; areas: the node's container, the verifier's container, cross-layer (the two together and the
  copy), cryptography (P9, P10: what the hash check proves and does not), adversarial (a compromised node container
  reaching for the verdict key; a hostile build context). Findings verified before they are fixed
  ([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)).
- [ ] **Step 7:** the full CI run (`gh workflow run ci.yml --ref docker-bundle -f full=ci-full`) once the branch is
  pushed on the owner's word; the machine runs only G-image and G-run, which CI does not.

## Part D — PLANNED, a later round (not built by this plan)

- **D1. The on-chain run on a chain without the precompile uses the service.** `matrix.sh local` gains the stock
  copy as its `ONCHAIN_PQZ=offchain` chain, and `pq.py`'s `pqoff` group takes its verdicts from the bundle's
  verifier instead of signing them (F11), keeping its built negatives. Needs its own entries and a new coverage
  list; it changes on-chain scripts every target runs, so it is a round of its own.
- **D2. The SCaaS testnet's reset uses the images:** the operator's own compose project for the testnet's node and
  verifier, outside this repository like the rest of the live stack.
- **D3. The node's samples after the cutover** (the `TODO.md` row of 2026-10-12, owner 2026-12-16). Until the
  cutover, the bundle's one node sample on the legacy pull path (gateway + submit, controller call 3) is that row's
  second sample on the pull path, not dropped (ARCH-POS-0005, NODE-JOB-0010, NODE-JOB-0021; a controller call, the
  owner may override it). Once the node's
  own queue ([NODE-JOB-0021](../../node/job-api.md#NODE-JOB-0021)) replaces the pull path, the default sample is
  gateway-only with no `[external_pull]`, and a second sample runs submit + indexer on the node's own queue, with the
  admin listener and `/readyz` as its health check; no sample depends on an ERP
  ([ARCH-POS-0005](../../decisions/ARCH-POS-0005.md)).
- **D5. A pinned hash of the verifier binary per set** (owner ruling 1): once the builds are reproducible, four
  reviewed pins and a build that refuses any other binary; until then P9 as built.
- **D4. The lean verifier service in the bundle:** its record store's volume and its mailbox adapters, when its
  plan is built; the health check moves to whatever route that service specifies.

## Open points

1. **P9's reading** (controller call 1): ruled; the binary's own pin is D5.
2. **The node without the pull path** (F4, controller call 3): ruled (owner ruling 4); a node that runs without the
   pull path is a node change for the node's own round, not this plan's.
3. **The password** (F3, controller call 2): ruled; the [verifier key plan](2026-12-16-verifier-pq-sign.md)'s Task 1b (moved from Task 1a).
4. **What the stock copy lacks beyond the PQZ precompile** (controller call 5): Task 6's stage 2 is where it shows.
   If the deploy or the `OFFCHAIN` token needs a precompile the stock image has not (ML-DSA, Falcon), the task
   reports which; ARCH-POS-0018's software path is the rule there (owner ruling 2).
5. **The build's memory cap:** `build-image.sh` builds at 4 GB; AGENTS.md's cap is 3 GB since 2026-12-01. The plan
   starts at 3 GB; a kill is reported with its numbers.
6. **ARCH-POS-0045's id** was free on every local and remote-tracking branch on 2026-12-16; a branch that takes the
   same number before this one merges renumbers the later one.

## Owner rulings (2026-12-16, on this plan's three questions)

1. **The reviewed-library check for a statically linked service.** The plan's check stands: the library built beside
   the service from the same tree, toolchain and set against the set's pin, plus the service's start-up self-test.
   A pinned hash of the verifier binary per set is PLANNED for a later round, once builds are reproducible (D5).
2. **"A chain without the PQZ precompile"** is the stock Nethermind image with no plugin at all: no ML-DSA or
   Falcon precompile either, so the software paths of ARCH-POS-0018 run too. Task 6 reports what the stock copy
   lacks.
3. **The verdict keystore's password** is also read from a secret file: a `…_FILE` variable names a file mounted
   into the verifier container only, like the verdict key. The variable form stays for local use. The change in
   `scaas-pqz-verifier` is a task of this plan (Task 1a; moved 2026-12-16 to the [verifier key plan](2026-12-16-verifier-pq-sign.md)'s Task 1b, content unchanged), red first, with its mutants and a test that the password
   is not visible in `docker inspect` of the verifier container when the file form is used.

ARCH-POS-0045 is confirmed `owner: yes`.

## Owner rulings (2026-12-16, on the review's two questions)

4. **The node's sample on the legacy pull path** (review row A-1): the bundle's node sample runs gateway + submit on
   the legacy pull path as built, with the admin listener and `/healthz` as its health check; Part C runs a stand-in
   pull endpoint as a harness process, not a compose service; no node edit. The pull path is replaced later by the
   node's own queue ([NODE-JOB-0021](../../node/job-api.md#NODE-JOB-0021)), with no ERP dependency
   ([ARCH-POS-0005](../../decisions/ARCH-POS-0005.md)); the sample is transitional until then (D3).
5. **A relayed debit's signers without the ML-DSA precompile** (review row D-2): a relayed debit whose envelope
   signer, holder and verifier are all `mldsa65` checks 3 × 5,950,000 = 17,850,000 gas at the cached caps, above
   2^24, and is a known limit: a post-quantum holder relays through a classical envelope signer (as the cached
   `mldsa87` rollover row of [CTR-UA-0016](../../contracts/accounts.md#CTR-UA-0016) already says). The shapes with a
   cheaper verifier (`fndsa512`, `slhdsa128s`) are measured when the contract Change on `pqz-pool-l2` that widens
   the verifier kinds lands. P18's relayed positive uses a classical envelope signer.

## Owner ruling (2026-12-17, on the review of the merged tree)

6. **The verifier builds `pqz-ffi` from the Nethermind library's sources and features** (review rows A-1, D-1, F-2): the merge of `dev` moved the
   Nethermind library line to `pqzl-rust,set-<set>,fndsa-multi` and its `SelfTest.cs` pins with it, so a library built
   without `fndsa-multi` can match no pin. `scaas-pqz-verifier` enables `pqz-ffi`'s feature `fndsa-multi`: the service
   links `pqz-ffi` from the sources and with the features of the library the Nethermind image builds and `SelfTest.cs`
   pins (that library a sibling build under `pqz-ffi`'s lock, the service's under its own: owner ruling 9). The verifier image's `lib` stage uses
   the Nethermind image's recipe exactly: the same cargo line and features, and its inputs (`pqz-core/fndsa-multi`, the
   vector file `smartcontracts/vectors/fndsa-multi/vectors.json`, the vendor trees `aerie-49b6c21` and `akita-e023b6a`).
   Both images copy every row of `scripts/vendor.sh`'s core group, so `vendor.sh check core` passes in each. Static
   tests read the cargo line and its inputs from `pqz-core/nethermind/Dockerfile`, the core rows from
   `scripts/vendor.sh` and the features from `scaas-pqz-verifier/Cargo.toml`, so the next drift is red in CI's `static`
   step. This is a crate edit (`Cargo.toml`, `Cargo.lock` by cargo), with the crate's own tests and clippy. Owner ruling 1
   still holds; this ruling extends it.

## Owner rulings (2026-12-17, on the re-review R1 of the bundle)

9. **The verifier's lock and the pinned Aerie lock** (re-review row F-5): `scaas-pqz-verifier/Cargo.lock` is exempt from
   the pinned Aerie lock ([ARCH-POS-0030](../../decisions/ARCH-POS-0030.md), its Change of 2026-12-14) until the service
   binary's own hash is pinned (D5, PLANNED); ARCH-POS-0030's Change of 2026-12-17 holds it. The library the `lib` stage
   checks against `SelfTest.cs` is a sibling build of the sources the service links, under `pqz-ffi`'s lock; the
   service resolves the same sources under its own lock, so P9's check covers the sources and the toolchain, not the
   binary's dependency graph (owner ruling 1 already says it does not pin the binary). No lock edit, no change to
   `pqz-core/fndsa-multi/backends.sh`. TODO.md ties the exemption's end to D5.
10. **The verifier's dependency gate and Aerie's git sources** (re-review row D-9), for the verifier only:
   `scaas-pqz-verifier/deny.toml` allows the git sources `https://github.com/a16z/jolt` and
   `https://github.com/arkworks-rs/spongefish` (the forms `Cargo.lock` holds) and sets `wildcards = "warn"` (the vendored
   `akita-transcript` names spongefish by git without a version; cargo-deny has no per-crate exception). No other
   `deny.toml` changes.

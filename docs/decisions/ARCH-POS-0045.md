<a id="ARCH-POS-0045"></a>
### ARCH-POS-0045 — The node and the verifier service deploy as one compose bundle: two images, two containers, the verdict key in the verifier's only
- old: — · status: current · owner: yes · date: 2026-12-16 · normative: decisions/ARCH-POS-0045.md#ARCH-POS-0045 · superseded-by: —

**Rule.** Owner 2026-12-14 and 2026-12-16. `scaas-node` and `scaas-pqz-verifier` ship as **one compose bundle of two
images and two containers**; they stay two processes ([ARCH-POS-0039](ARCH-POS-0039.md): the verifier is a side
service, never linked into the node) with separate specs ([ARCH-POS-0035](ARCH-POS-0035.md)).

- (a) **Layout.** Everything is under the top-level `docker/`: `docker/scaas-node/Dockerfile` and
  `docker/scaas-pqz-verifier/Dockerfile`, each with its `Dockerfile.dockerignore` beside it; the bundle
  `docker/docker-compose.yml`, `docker/README.md` and a committed env example. The build context is the repository
  root (the crates need `clients/`, `pqz-core/`, `vendor/`). The crate directories hold no Docker file.
- (b) **One flag, three modes.** Run from the repository root with `-f docker/docker-compose.yml`. Each service has
  its own compose profile, `node` and `verifier`: `--profile node` starts the node alone, `--profile verifier` the
  verifier alone (an operator who only verifies for `OFFCHAIN` tokens), both compose profiles start both; `COMPOSE_PROFILES`
  in a git-ignored `docker/.env` made from the committed example may hold `node`, `verifier` or `node,verifier`.
  Neither service requires the other: no `depends_on` between them, each with its own RPC node list and its own
  health check, each healthy alone; together they share the bundle's network. The node's sample runs on the legacy
  pull path ([NODE-JOB-0010](../node/job-api.md#NODE-JOB-0010)) as built, transitional under
  [ARCH-POS-0005](ARCH-POS-0005.md) (the node depends on no ERP): once the node's own queue
  ([NODE-JOB-0021](../node/job-api.md#NODE-JOB-0021)) replaces the pull path, the default sample is gateway-only.
- (c) **The verdict key.** The verifier's keystore is a secret file mounted into the verifier container only. Its
  password is a second secret file mounted into that container only: the service reads the password from the file a
  `…_FILE` variable names, so the container's environment holds a path and never the password. The variable that
  holds the password itself stays for local use outside the bundle. The node container has no mount, variable,
  volume or network path that gives it the key. The node's lane key is the node's own and is never mounted into the
  verifier.
- (d) **One image per parameter set.** The verifier image takes `PQZ_SET` as a build argument and says its set in a
  label. The service links the PQZ library statically, so the build checks the library built beside the service
  from the same tree, toolchain and set against that set's reviewed pin (the one the Nethermind image uses), and the
  service runs its self-test at start. A pinned hash of the verifier binary per set is PLANNED, a later round, once
  the builds are reproducible.
- (e) **No secret** in an image layer, a build argument, a label or a committed file: the committed files hold names
  of variables and files only.
- (f) **Local images.** The images are built on the operator's machine and never pushed to GitHub
  ([ARCH-POS-0027](ARCH-POS-0027.md)); a store outside GitHub is allowed.
- (g) **Unchanged rules bind the bundle too:** both services take a list of RPC nodes
  ([ARCH-POS-0015](ARCH-POS-0015.md)); the bundle adds no route, proxy or log that could answer for a ciphertext
  ([ARCH-POS-0013](ARCH-POS-0013.md)); its files name no consumer of the node.
- (h) **The test chain without the PQZ precompile** is the stock Nethermind image with no plugin: no PQZ, ML-DSA or
  Falcon precompile, so the software paths of [ARCH-POS-0018](ARCH-POS-0018.md) run there too.

**Status.** BUILT on branch `docker-bundle`, UNAUDITED; tests: `docker/test_bundle.py` (`static`, `image`), `docker/e2e.sh` (beside a stock Nethermind copy: the three modes, the negatives, a verdict accepted and refused, a relayed debit through the node); Part D PLANNED. Plan:
[superpowers/plans/2026-12-16-node-verifier-docker.md](../superpowers/plans/2026-12-16-node-verifier-docker.md), which
states each property with its test. Operator text: [node/ops.md](../node/ops.md#container-bundle).
**Why.** An operator of a chain without the PQZ precompile needs both services; one bundle starts them with one flag
while the trust roles stay apart: whoever holds the verdict key can approve a false proof up to the token's maximum
loss, so the relayer's container must never hold it. The first use is the `OFFCHAIN` test on a local Nethermind copy
with the real service signing the verdicts.
**Cost if wrong.** One image or one container for both would put the verdict key beside the lane key and the open
gateway; Docker files beside the crates would spread one bundle over three directories.
**Source.** Owner 2026-12-14: one compose bundle and one configuration flag start both; two processes; the verdict key
in the verifier process only. Owner 2026-12-16: two containers and two images; every Docker file under `docker/`; the
compose file named `docker-compose.yml`; a compose profile per service, so that the verifier also runs alone; `PQZ_SET` as the verifier's build argument; images built locally only. Owner 2026-12-16, on the plan's three
questions: the library check of (d) as planned, the binary's own pin later; the stock image of (h); the password
from a secret file as in (c), a change in `scaas-pqz-verifier` that the plan builds. Owner 2026-12-16, on the plan's review: the
bundle's node sample runs gateway + submit on the legacy pull path as built, with the admin listener and `/healthz`
as its health check; the end-to-end test runs a stand-in pull endpoint as a harness process, not a compose service;
no node edit; the pull path is replaced later by the node's own queue, with no ERP dependency. Owner 2026-10-12
(the earlier row of the same bundle, now one `TODO.md` row with it): a standalone bundle, default gateway-only, a
second sample with submit + indexer.

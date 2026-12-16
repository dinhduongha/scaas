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
  verifier alone (an operator who only verifies for `OFFCHAIN` tokens), both profiles start both; `COMPOSE_PROFILES`
  in a git-ignored `docker/.env` made from the committed example may hold `node`, `verifier` or `node,verifier`.
  Neither service requires the other: no `depends_on` between them, each with its own RPC node list and its own
  health check, each healthy alone; together they share the bundle's network.
- (c) **The verdict key.** The verifier's keystore is a secret file mounted into the verifier container only, and the
  name and value of its password variable exist in that container only. The node container has no mount, variable,
  volume or network path that gives it the key. The node's lane key is the node's own and is never mounted into the
  verifier.
- (d) **One image per parameter set.** The verifier image takes `PQZ_SET` as a build argument; the image of a set
  carries only the reviewed PQZ library of that set (the pin the Nethermind image uses) and says its set in a label.
- (e) **No secret** in an image layer, a build argument, a label or a committed file: the committed files hold names
  of variables and files only.
- (f) **Local images.** The images are built on the operator's machine and never pushed to GitHub
  ([ARCH-POS-0027](ARCH-POS-0027.md)); a store outside GitHub is allowed.
- (g) **Unchanged rules bind the bundle too:** both services take a list of RPC nodes
  ([ARCH-POS-0015](ARCH-POS-0015.md)); the bundle adds no route, proxy or log that could answer for a ciphertext
  ([ARCH-POS-0013](ARCH-POS-0013.md)); its files name no consumer of the node.

**Status.** SPECIFIED, nothing built. Plan:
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
compose file named `docker-compose.yml`; a profile per service, so that the verifier also runs alone; `PQZ_SET` as the verifier's build argument; images built locally only.

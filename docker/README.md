<!-- SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0 -->
# The node and verifier bundle (`docker/`)

Status: **BUILT** (the images, the compose file, the run beside a Nethermind copy); **UNAUDITED**. Rule: [ARCH-POS-0045](../docs/decisions/ARCH-POS-0045.md). Operator text:
[docs/node/ops.md](../docs/node/ops.md#container-bundle).

There are two images and two containers. `scaas-node` is the open relayer and indexer. `scaas-pqz-verifier` is the
`OFFCHAIN` PQZ verifier at one parameter set. Each has its own compose profile, and neither needs the other. The
verdict key reaches the verifier container only. The lane key reaches the node container only.

## Build

Build the images on your own machine, from the repository root. They are never pulled and never pushed
([ARCH-POS-0027](../docs/decisions/ARCH-POS-0027.md)).

```sh
docker/build.sh node                                  # scaas/scaas-node:local
PQZ_SET=n2304-kmax4096 docker/build.sh verifier       # scaas/scaas-pqz-verifier:n2304-kmax4096
```

What the script does:

- It runs one build at a time, with a 3 GiB memory cap and two cargo jobs.
- The verifier build first makes the PQZ library of the set from the same tree. It requires the library to match the
  set's reviewed hash, read from `Nethermind.Pqz/SelfTest.cs`. The Dockerfile checks the hash a second time.
- It writes a record to `docker/runs/build-<image>.txt`, and the full output to a git-ignored `.log`. The record holds the image id, the labels and
  `ldd`.

Labels:

- The verifier image's labels give its set, the library hash, the self-test hash and the commit.
- A verifier image starts only at its own set.

## Run: three modes

```sh
docker compose -f docker/docker-compose.yml --profile node up -d --wait                       # the node alone
docker compose -f docker/docker-compose.yml --profile verifier up -d --wait                   # the verifier alone
docker compose -f docker/docker-compose.yml --profile node --profile verifier up -d --wait    # both
```

Instead of the flags, you can set `COMPOSE_PROFILES` (`node`, `verifier` or `node,verifier`) in `docker/.env`. Make
that file from `docker/env.example` (git-ignored, mode 0600). With no profile, nothing starts.

A new node needs its store created once, before its first start:

```sh
docker compose -f docker/docker-compose.yml --profile node run --rm --no-deps scaas-node \
  store init --config /etc/scaas-node/node.toml
```

Health:

- The node is healthy once its admin listener answers `/healthz`. That happens after the store, the registry line
  and the pull endpoint's `node_config` were read.
- The verifier has no health route. It binds its listener only after its key, the pinned `chain_id`, its self-test
  and the registry checks pass. So an accepted connection means a start that passed.
- A service that fails its start checks never turns healthy.
- `restart: on-failure:3` restarts a failing service three times, then stops.

After a restart of the Docker daemon:

- `on-failure` does not start the containers again. Only `always` and `unless-stopped` do, per Docker's documented
  restart policies.
- Run `up -d` again.
- An operator who wants the bundle to come back on its own sets their own restart policy, knowing that a start
  failing closed then loops.

## The files an operator writes

Every file sits outside the repository. Name each one by an absolute path in `docker/.env`.

Compose mounts a file secret by bind mount, with the host file's owner and mode: the `uid`, `gid` and `mode` keys do
not apply to a file source. So set the owner and the mode on the host.

| File | Variable | Owner | Mode | Read by |
|---|---|---|---|---|
| the node's `node.toml` | `SCAAS_NODE_CONFIG_PATH` | the operator | 0644 | the node (read-only) |
| the node's lane keystore | `SCAAS_NODE_LANE_KEYSTORE_PATH` | uid 10001 | 0400 | the node only (`/run/secrets/node_lane_keystore`) |
| the verifier's `pqz-verifier.toml` | `SCAAS_PQZ_VERIFIER_CONFIG_PATH` | the operator | 0644 | the verifier (read-only) |
| the verifier's keystore | `SCAAS_PQZ_VERIFIER_KEYSTORE_PATH` | uid 10002 | 0400 | the verifier only (`/run/secrets/verifier_keystore`) |
| the verifier's password file | `SCAAS_PQZ_VERIFIER_PASSWORD_PATH` | uid 10002 | 0400 | the verifier only (`/run/secrets/verifier_password`) |

The node runs as uid 10001 and the verifier as uid 10002.

The password file:

- Its bytes are the password, exactly as written. Write it without a trailing newline.
- The verifier refuses to start if the password file has any group or other permission bit. It checks before it
  reads the file.
- The container's environment holds only the file's path, never the password.

The two keystores:

- They are encrypted at rest, and no start check reads their mode. The owner and the mode in the table are their
  guard.
- The verifier's keystore is never the node's lane keystore, and the node's lane mnemonic is never the verifier's
  seed. They are different files with different owners.

The verifier's other key source:

- Instead of a keystore, the verifier can take a BIP-39 seed from a secret file (`pqz-verifier.example.toml`, source
  (b)).
- That file is clear text at rest, under the same file rules as the password file.
- To use it in the bundle, grant it to the verifier only, in place of the keystore and password secrets.

The node's secret variables stay variables:

- They are `SCAAS_GATEWAY_SECRET`, `SCAAS_KEYSTORE_PASSPHRASE` and `SCAAS_RELAY_API_KEY`, the pull path's API key.
- Compose passes them to the node container by name.
- Unset, the node does not start. Set but empty, the node uses an empty value: an empty pull key is sent as is, and
  the pull endpoint refuses it.
- Their values sit in `docker/.env` and show in `docker inspect` of the node container.

### The node's configuration

The node's sample runs gateway and submit on the legacy pull path, as built
([NODE-JOB-0010](../docs/node/job-api.md#NODE-JOB-0010)):

- `[external_pull]` names the pull endpoint the operator runs.
- The admin listener is on, at `admin_bind = "127.0.0.1:9108"` inside the container. It is the health check.
- The gateway listens on `gateway_bind = "0.0.0.0:8547"` with `gateway_auth = "bearer"` or `"hmac"`. A non-loopback
  bind refuses `"none"`.
- The store is `url = "sqlite:///var/lib/scaas/node.db"`, on the node's own volume.

This sample is transitional:

- Under [ARCH-POS-0005](../docs/decisions/ARCH-POS-0005.md) the node depends on no ERP.
- Once the node's own queue ([NODE-JOB-0021](../docs/node/job-api.md#NODE-JOB-0021)) replaces the pull path, the
  default sample is gateway-only.

To use the bundle's verifier, add one `[pqz_verifier] endpoints` entry naming it by service name:

```toml
[pqz_verifier]
endpoints = ["http://scaas-pqz-verifier:8547"]
```

When the `verifier` profile is off, that endpoint does not answer, and the node behaves as it does with no verifier: an
`OFFCHAIN` debit sent without a verdict is refused. A node that never serves `OFFCHAIN` tokens leaves `endpoints`
empty.

### The verifier's configuration

Start from `scaas-pqz-verifier/pqz-verifier.example.toml`, with these settings:

- `bind = "0.0.0.0:8547"`, inside the container. The published port stays on the host's loopback.
- `keystore = "/run/secrets/verifier_keystore"`.
- `keystore_password_env` names the password variable. Compose sets the matching `…_FILE` variable to
  `/run/secrets/verifier_password`. That variable is `SCAAS_PQZ_VERIFIER_PASSWORD_FILE`, from the default
  `keystore_password_env = "SCAAS_PQZ_VERIFIER_PASSWORD"`.
- The `[releases]` rows of this image's set only. A row of another set stops the service at start.

The verifier has two settings that weaken it: one admits a key that is not post-quantum, and one reads the seed from
a plain variable. Both are for tests and the control only, and the bundle sets neither. The verifier's own README
names them.

## Operator rules

**RPC nodes ([ARCH-POS-0015](../docs/decisions/ARCH-POS-0015.md)):**

- Each service reads its RPC endpoints, as a list, from its own configuration file. `docker/` sets no endpoint.
- Verifier, under `rpc_policy = "failover"`: every endpoint must be a node you trust. Nodes are not compared, and a
  lying node could pass a key check that `OFFCHAIN` tokens trust you for.
- Verifier, under `strict_majority`: list two endpoints or more.
- Node: each chain's `rpc_urls` holds at least `finality.quorum` independent endpoints.
- The bundle discovers no node.

**Never an oracle ([ARCH-POS-0013](../docs/decisions/ARCH-POS-0013.md)):** the bundle adds no route, proxy, sidecar
or log setting. Do not raise a log level that prints request bodies.

**Ports:**

- Both ports are published on the host's loopback only: `SCAAS_NODE_GATEWAY_PORT` (default 8547) and
  `SCAAS_PQZ_VERIFIER_PORT` (default 8550).
- To expose a service, put your own reverse proxy in front of it. Size its rate limit there.

## Known limits

- **Rate limit.** Behind a proxy or the Docker bridge, the verifier's per-address rate limit sees one address. The
  node's `[pqz_verifier]` calls all come from the node's address on the bundle network, so size `rate_per_minute`
  for them.
- **The verdict route is unauthenticated today.** The loopback default is its guard until the lean service is built.
- **A keystore's 32 bytes do not say their kind:**
  - Under a post-quantum kind, a keystore of another kind derives another UA. The service refuses it at start as not
    registered.
  - Under the `secp256k1` setting, no record is read. A keystore of another kind starts as a native UA of its own,
    and signs verdicts and ordinary probes only for a token that names that UA. The token meant for the
    post-quantum UA gets `NOT_THIS_VERIFIER`.
  - A proposal probe signs the fixed probe statement whatever verifier the token names, as for every kind.
  - The start line prints the UA. Check it against the token's verifier.
  - Never reuse a key's bytes under another kind.
- **The node's container** holds its lane keystore and its secret variables, and nothing of the verifier's.
- **The node's RPC list.** Give the node RPC nodes that do not rate-limit it and that pass its transactions on to a
  block producer. Seen in the e2e run: behind the copy's proxy (10 requests a second per address) the node's
  simulation of a PQZ debit got 429, and the node dropped the gateway operation it had queued (202) without sending
  it; the copy's follower kept the lane's transaction in its own pool and never passed it to the signer. The run
  points the node at the copy's signer.
- **Not reproducible yet.** The verifier binary's own pinned hash per set is PLANNED. Today the build checks the
  library built beside it.

All of this is **UNAUDITED**.

## Tests

| Command | What it needs | What it checks |
|---|---|---|
| `python3 docker/test_bundle.py static` | the Docker CLI only | the Dockerfiles, the ignore files, the build script and the compose file |
| `python3 docker/test_bundle.py image` | the built images | the images, plus P1's canary build |
| `docker/e2e.sh` | a local Nethermind copy, never the live stack | the three modes and a verdict accepted and refused |

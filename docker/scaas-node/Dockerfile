# syntax=docker/dockerfile:1.29@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The scaas-node image (ARCH-POS-0045; plan docs/superpowers/plans/2026-12-16-node-verifier-docker.md, Task 1). Built
# locally by docker/build.sh (context = the repository root, cut down by Dockerfile.dockerignore), never pushed
# (ARCH-POS-0027). The binary only: its configuration and secrets are mounted at run time (docker/docker-compose.yml).
# One-off commands on the same image: `store init --config ...`, `addresses --config ...`, `keystore new ...`. UNAUDITED.
# BuildKit runs outside scripts/capped: docker/build.sh caps the build's memory, the stage caps cargo at 2 jobs.

# The root rust-toolchain.toml's 1.100.1, by the digest pqz-core/nethermind/Dockerfile pins (one Rust image for both)
ARG RUST=rust:1.100.1-trixie@sha256:df62ac7989cb1de3fe91497ed50fdb5148534baafcb75bdabef0a5f7b965f7a2
# the runtime base: the build image's distribution release (Debian trixie), slim, by digest (2026-12-16). Review by
# 2027-03-16 (Debian's security updates move the tag): docker/README.md "Moving the runtime base"
ARG BASE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

FROM ${RUST} AS build
# rustup never downloads a toolchain the image lacks; the compiler is compared before anything compiles
ENV RUSTUP_TOOLCHAIN=1.100.1 RUSTUP_AUTO_INSTALL=0 CARGO_BUILD_JOBS=2
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
WORKDIR /src
COPY LICENSE rust-toolchain.toml ./
RUN C=$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml) && V=$(rustc --version) \
 && echo "rust toolchain: $V (rust-toolchain.toml: $C)" \
 && [ "$C" = "$RUSTUP_TOOLCHAIN" ] && [ "$V" = "rustc 1.100.1 (20ddd0171 2026-11-25)" ]
# the vendored crates (falcon-rs through ua-rs) checked against their pins before any cargo command; `check core` reads
# every package of the group (scripts/vendor.sh's core rows: Aerie and Akita too), the forge libraries and their links
COPY scripts/vendor.sh scripts/
COPY vendor/falcon-rs-0.3.1 vendor/falcon-rs-0.3.1
COPY vendor/falcon-rs-0.4.0 vendor/falcon-rs-0.4.0
COPY vendor/openzeppelin-contracts-5.7.0 vendor/openzeppelin-contracts-5.7.0
COPY vendor/forge-std-1.17.0 vendor/forge-std-1.17.0
COPY vendor/aerie-49b6c21 vendor/aerie-49b6c21
COPY vendor/akita-e023b6a vendor/akita-e023b6a
COPY smartcontracts/evm/lib smartcontracts/evm/lib
RUN sh scripts/vendor.sh check core
# the crates, and the files their sources include
COPY clients/scaas-rpc clients/scaas-rpc
COPY clients/ua-rs clients/ua-rs
COPY scaas-node scaas-node
COPY smartcontracts/vectors/governance/governance_bits.json smartcontracts/vectors/governance/
COPY smartcontracts/algorand/artifacts.json smartcontracts/algorand/
COPY smartcontracts/evm/chain-uids.json smartcontracts/evm/
COPY smartcontracts/evm/release-data/PqChatStore.json smartcontracts/evm/release-data/
RUN cd scaas-node && cargo build --release --locked -j 2 \
 && mkdir /out && cp target/release/scaas-node /out/ && sha256sum /out/scaas-node && ldd /out/scaas-node

FROM ${BASE}
ARG COMMIT=unknown
# the store's directory (a named volume of the node only, docker/docker-compose.yml), the node's uid only
RUN mkdir -p /var/lib/scaas /etc/scaas-node && chown 10001:10001 /var/lib/scaas && chmod 0700 /var/lib/scaas
COPY --from=build /out/scaas-node /usr/local/bin/scaas-node
COPY --from=build /src/LICENSE /usr/share/doc/scaas-node/LICENSE
LABEL org.opencontainers.image.title="scaas-node" \
      org.opencontainers.image.description="The SCaaS node: relayer lanes, gateway, indexer (local only, never pushed; UNAUDITED)" \
      org.opencontainers.image.revision="${COMMIT}" \
      scaas.toolchain="rustc 1.100.1 (20ddd0171 2026-11-25)"
USER 10001:10001
WORKDIR /var/lib/scaas
ENTRYPOINT ["/usr/local/bin/scaas-node"]
CMD ["--config", "/etc/scaas-node/node.toml"]

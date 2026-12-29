# syntax=docker/dockerfile:1.29@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The scaas-pqz-verifier image of one parameter set (ARCH-POS-0045 (d); plan
# docs/superpowers/plans/2026-12-16-node-verifier-docker.md, Task 2). Built locally by `docker/build.sh verifier` with
# PQZ_SET (context = the repository root, cut down by Dockerfile.dockerignore), never pushed (ARCH-POS-0027). The service
# links the PQZ library statically, so the `lib` stage builds libpqz_ffi.so from this tree, toolchain and set with
# pqz-core/nethermind/Dockerfile's own command and requires the set's reviewed hash (FFI_SHA256, Nethermind.Pqz/
# SelfTest.cs's ExpectedLibrarySha256) before the service is built from the same tree (owner ruling 1); the service's
# start-up self-test is the run-time guard. The binary only: configuration and key sources are mounted at run time.
# UNAUDITED. BuildKit runs outside scripts/capped: docker/build.sh caps the build's memory, the stages cap cargo at 2 jobs.

# The root rust-toolchain.toml's 1.100.1, by the digest pqz-core/nethermind/Dockerfile pins (one Rust image for both)
ARG RUST=rust:1.100.1-trixie@sha256:df62ac7989cb1de3fe91497ed50fdb5148534baafcb75bdabef0a5f7b965f7a2
# the runtime base: the build image's distribution release (Debian trixie), slim, by digest (2026-12-16). Review by
# 2027-03-16 (Debian's security updates move the tag): docker/README.md "Moving the runtime base"
ARG BASE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
# the parameter set: no default (docker/build.sh names it); an unknown one fails before any compile
ARG PQZ_SET

FROM ${RUST} AS rust
ARG PQZ_SET
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN case "${PQZ_SET}" in n2048-kmax1024 | n2304-kmax4096 | n2560-kmax16384 | n2816-kmax65536) echo "set ${PQZ_SET}" ;; \
    *) echo "PQZ_SET '${PQZ_SET}' is not a parameter set" >&2; exit 1 ;; esac
# rustup never downloads a toolchain the image lacks; the compiler is compared before anything compiles
ENV RUSTUP_TOOLCHAIN=1.100.1 RUSTUP_AUTO_INSTALL=0 CARGO_BUILD_JOBS=2
WORKDIR /src
COPY LICENSE rust-toolchain.toml ./
RUN C=$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml) && V=$(rustc --version) \
 && echo "rust toolchain: $V (rust-toolchain.toml: $C)" \
 && [ "$C" = "$RUSTUP_TOOLCHAIN" ] && [ "$V" = "rustc 1.100.1 (20ddd0171 2026-11-25)" ]
# the vendored crates (falcon-rs through pqz-ffi and ua-rs) checked against their pins before any cargo command
COPY scripts/vendor.sh scripts/
COPY vendor/falcon-rs-0.3.1 vendor/falcon-rs-0.3.1
COPY vendor/falcon-rs-0.4.0 vendor/falcon-rs-0.4.0
COPY vendor/openzeppelin-contracts-5.7.0 vendor/openzeppelin-contracts-5.7.0
COPY vendor/forge-std-1.17.0 vendor/forge-std-1.17.0
COPY vendor/aerie-49b6c21 vendor/aerie-49b6c21
COPY vendor/akita-e023b6a vendor/akita-e023b6a
COPY smartcontracts/evm/lib smartcontracts/evm/lib
RUN sh scripts/vendor.sh check core
# the PQZ core as pqz-core/nethermind/Dockerfile's rust stage copies it, and the vectors pqz-ffi's build reads
COPY pqz-core/NOTICE pqz-core/
COPY pqz-core/pqzl/check_symbols.sh pqz-core/pqzl/
COPY pqz-core/pqzl/src pqz-core/pqzl/src
COPY pqz-core/pqzl/lazer pqz-core/pqzl/lazer
COPY pqz-core/pqzl/params pqz-core/pqzl/params
COPY pqz-core/params/sets pqz-core/params/sets
COPY pqz-core/pqzl/rust pqz-core/pqzl/rust
COPY pqz-core/stmt pqz-core/stmt
COPY pqz-core/pqzh/ligero pqz-core/pqzh/ligero
COPY pqz-core/ffi pqz-core/ffi
# fndsa512-multi: the crate pqz-ffi's feature fndsa-multi builds (over the vendored Aerie and Akita above) and the vector
# file its build reads OP_SELFTEST's kat-1 from (the Nethermind rust stage's inputs)
COPY pqz-core/fndsa-multi pqz-core/fndsa-multi
COPY smartcontracts/vectors/fndsa-multi/vectors.json smartcontracts/vectors/fndsa-multi/
COPY smartcontracts/vectors/pqz smartcontracts/vectors/pqz
COPY smartcontracts/vectors/pqz-pool smartcontracts/vectors/pqz-pool

# the reviewed library of the set, from this tree (the Nethermind image's command and features, which the service's
# pqz-ffi dependency enables too: owner 2026-12-17): its hash is required here, in the Dockerfile, not only by the script
FROM rust AS lib
ARG PQZ_SET
RUN cd pqz-core/ffi && cargo build --release --locked -j 2 --no-default-features --features pqzl-rust,set-${PQZ_SET},fndsa-multi \
 && sha256sum target/release/libpqz_ffi.so
# (declared after the build, so a changed pin reruns only this check)
ARG FFI_SHA256
RUN echo "${FFI_SHA256}" | grep -Eqx '[0-9a-f]{64}' || { echo "FFI_SHA256 build arg missing or not 64 hex digits" >&2; exit 1; }
RUN echo "${FFI_SHA256}  pqz-core/ffi/target/release/libpqz_ffi.so" | sha256sum -c - \
 || { echo "FAIL libpqz_ffi.so of ${PQZ_SET} is not the reviewed library ${FFI_SHA256}" >&2; exit 1; }
# and FFI_SHA256 is the set's pin itself (review A-5): read here from SelfTest.cs, so a direct `docker build` given another
# hash fails too, not only docker/build.sh's compare
COPY pqz-core/nethermind/Nethermind.Pqz/SelfTest.cs pqz-core/nethermind/Nethermind.Pqz/
RUN P=$(sed -n 's/.*Set = "'"${PQZ_SET}"'",.*ExpectedLibrarySha256 = "\([0-9a-f]\{64\}\)";.*/\1/p' pqz-core/nethermind/Nethermind.Pqz/SelfTest.cs) \
 && { [ "$P" = "${FFI_SHA256}" ] || { echo "FAIL FFI_SHA256 ${FFI_SHA256} is not SelfTest.cs's ExpectedLibrarySha256 of ${PQZ_SET} ($P)" >&2; exit 1; }; }

# the service from the same tree, at the same set: its own crates copied only now (review A-6: an edit of the service
# reruns neither the library build nor its check)
FROM lib AS build
ARG PQZ_SET
ARG SELFTEST
COPY clients/scaas-ct clients/scaas-ct
COPY clients/scaas-rpc clients/scaas-rpc
COPY clients/ua-rs clients/ua-rs
COPY smartcontracts/vectors/governance/governance_bits.json smartcontracts/vectors/governance/
COPY scaas-pqz-verifier scaas-pqz-verifier
# the set's OP_SELFTEST hash (SelfTest.cs's ExpectedHash, the label) is the one the binary embeds and checks at start
RUN F=smartcontracts/vectors/pqz/${PQZ_SET}/selftest.json && { [ -f "$F" ] || F=smartcontracts/vectors/pqz/selftest.json; } \
 && H=$(sed -n 's/.*"hash": *"\([0-9a-f]\{64\}\)".*/\1/p' "$F" | head -n 1) && echo "selftest ${PQZ_SET}: $H" \
 && [ -n "$H" ] && [ "$H" = "${SELFTEST}" ]
RUN cd scaas-pqz-verifier && cargo build --release --locked -j 2 --no-default-features --features set-${PQZ_SET} \
 && mkdir /out && cp target/release/scaas-pqz-verifier /out/ && sha256sum /out/scaas-pqz-verifier \
 && ldd /out/scaas-pqz-verifier

FROM ${BASE}
ARG COMMIT=unknown
ARG PQZ_SET
ARG FFI_SHA256
ARG SELFTEST
RUN mkdir -p /etc/scaas-pqz-verifier /var/lib/scaas-pqz-verifier \
  && chown 10002:10002 /var/lib/scaas-pqz-verifier && chmod 0700 /var/lib/scaas-pqz-verifier
COPY --from=build /out/scaas-pqz-verifier /usr/local/bin/scaas-pqz-verifier
COPY --from=build /src/LICENSE /usr/share/doc/scaas-pqz-verifier/LICENSE
COPY --from=build /src/pqz-core/NOTICE /usr/share/doc/scaas-pqz-verifier/NOTICE-pqz-core.txt
COPY --from=build /src/pqz-core/pqzl/lazer/LICENSE /usr/share/doc/scaas-pqz-verifier/LICENSE-lazer.txt
COPY --from=build /src/vendor/falcon-rs-0.4.0/LICENSE /usr/share/doc/scaas-pqz-verifier/LICENSE-falcon-rs.txt
LABEL org.opencontainers.image.title="scaas-pqz-verifier" \
      org.opencontainers.image.description="The reference PQZ verifier at one parameter set (local only, never pushed; UNAUDITED)" \
      org.opencontainers.image.revision="${COMMIT}" \
      scaas.toolchain="rustc 1.100.1 (20ddd0171 2026-11-25)" \
      scaas.pqz.set="${PQZ_SET}" \
      scaas.pqz.ffi.sha256="${FFI_SHA256}" \
      scaas.pqz.selftest="${SELFTEST}"
USER 10002:10002
WORKDIR /etc/scaas-pqz-verifier
ENTRYPOINT ["/usr/local/bin/scaas-pqz-verifier"]
CMD ["/etc/scaas-pqz-verifier/pqz-verifier.toml"]

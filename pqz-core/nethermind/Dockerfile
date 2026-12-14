# syntax=docker/dockerfile:1.29@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# (the frontend pinned by digest like every image below, review S-3; the 1.29 the pinned builds resolved. Review by 2026-12-31.)
# P6f D13: scaas/nethermind-pqz:2.2.0-pqz<n> = the pinned Nethermind 2.2.0 image + /nethermind/plugins/{Nethermind.Pqz.dll,
# libpqz_ffi.so, NOTICE-pqz.txt, NOTICE-pqz-core.txt, LICENSE-lazer.txt, LICENSE-falcon-rs.txt,
# LICENSE-{aerie,akita}-{MIT,APACHE}.txt}. Built locally by build-image.sh (context = the repo root), never pushed. Targets:
#   ffi   - libpqz_ffi.so (release, features pqzl-rust + set-$PQZ_SET + fndsa-multi, no prove, no test-hooks)
# ARG PQZ_SET (default n2304-kmax4096, pqz-ffi's default set): the parameter set of the library and of the plugin
# (-p:PqzSet; SelfTest.cs holds each set's reviewed library hash; review R4-C3 / part b of the R0 review fix)
#   node  - the node image (default)
#   calib - the node image + /opt/pqz-calibrate (Calibrate.dll, fresh proofs, the corpus): Task 6 only, never run as a node
# BuildKit runs outside scripts/capped, so the stages cap themselves: cargo -j 2, dotnet -m:2.
# BASE held below the owner .NET floor (deps round 2026-11-29: runtime >= 10.0.15): 2.2.0 ships .NET 10.0.13, 2.2.1
# 10.0.13, 2.2.2 (newest stable) 10.0.14, 2.3.0-rc (pre-release) 11.0.0; no stable Nethermind image ships >= 10.0.15.
# Moves to the first stable Nethermind release on the 10 line whose runtime is >= 10.0.15 (ref.sh, harness.sh,
# leak/run.sh, NOTICE-pqz.txt with it). Review by 2026-12-31.
ARG BASE=nethermind/nethermind:2.2.0@sha256:5cc0061e6a317e9249e1e1f537a0a40a2036525c62f1cb250943432f4c000a38
# The root rust-toolchain.toml's 1.100.1 (ARCH-POS-0012), as published, by digest (2026-12-13; it was the 1.100.0 image
# plus a rustup-installed 1.100.1 pinned by its sysroot digest until this image was published, ARCH-POS-0030): the digest
# pins the toolchain's files, and the rust stage still refuses any other compiler before it compiles anything.
ARG RUST=rust:1.100.1-trixie@sha256:df62ac7989cb1de3fe91497ed50fdb5148534baafcb75bdabef0a5f7b965f7a2
ARG SDK=mcr.microsoft.com/dotnet/sdk:10.0.404-resolute@sha256:2d64f50ba64d62b05c0154d81a219f18f0dc5e71cb6c852199d4022edf4daec9
ARG PQZ_SET=n2304-kmax4096

FROM ${BASE} AS base

# the library's sources (review W-G): this build context, or, when build-image.sh runs with FFI_REV=<commit>, that
# commit's tree (--build-context ffisrc=<dir>): the plugin follows the work tree, the library stays the reviewed one
FROM scratch AS ffisrc
COPY . /

FROM ${RUST} AS rust
# No clang: the node's library is built --no-default-features --features pqzl-rust (no C backend, ffi/build.rs compiles
# no C), so the library follows the base image's link environment (its gcc / binutils / glibc, pinned by its digest)
# and the toolchain below (review S-2: the clang 19 step guarded nothing here and was removed).
# = the root rust-toolchain.toml (ARCH-POS-0012); the ffi build needs no wasm32 target. RUSTUP_AUTO_INSTALL=0: rustup
# never downloads a toolchain the image lacks (a 1.100.0 image would otherwise fetch 1.100.1 unpinned and pass the check)
ENV RUSTUP_TOOLCHAIN=1.100.1 RUSTUP_AUTO_INSTALL=0 CARGO_BUILD_JOBS=2
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN V=$(rustc --version) && echo "rust toolchain: $V" && [ "$V" = "rustc 1.100.1 (20ddd0171 2026-11-25)" ]
WORKDIR /src
COPY --from=ffisrc /LICENSE ./
COPY --from=ffisrc /pqz-core/pqzl/check_symbols.sh pqz-core/pqzl/
COPY --from=ffisrc /pqz-core/pqzl/src pqz-core/pqzl/src
COPY --from=ffisrc /pqz-core/pqzl/lazer pqz-core/pqzl/lazer
COPY --from=ffisrc /pqz-core/pqzl/params pqz-core/pqzl/params
# the parameter sets (the crates #[path]-include the chosen set's generated files; pqz-ffi's default n2304-kmax4096)
COPY --from=ffisrc /pqz-core/params/sets pqz-core/params/sets
# pqz-ffi's default PQZL backend (CTR-PQZ-0009, 2026-10-18): the Rust crate pqzl; the C sources above stay for pqzl-c
COPY --from=ffisrc /pqz-core/pqzl/rust pqz-core/pqzl/rust
COPY --from=ffisrc /pqz-core/stmt pqz-core/stmt
COPY --from=ffisrc /pqz-core/pqzh/ligero pqz-core/pqzh/ligero
COPY --from=ffisrc /pqz-core/ffi pqz-core/ffi
# fndsa512-multi (plan 2026-12-13-fndsa-multi-l01 Task 13b): the crate pqz-ffi's feature fndsa-multi builds (its Aerie
# and Akita come with vendor/ below), and the vector file ffi/build.rs reads OP_SELFTEST's kat-1 from
COPY --from=ffisrc /pqz-core/fndsa-multi pqz-core/fndsa-multi
COPY --from=ffisrc /smartcontracts/vectors/fndsa-multi/vectors.json smartcontracts/vectors/fndsa-multi/
# the self-test's compiled-in REGISTER proofs (ffi/build.rs): every set's proof_<sys>.json (the context's allowlist,
# Dockerfile.dockerignore; n2048-kmax1024's at the top of smartcontracts/vectors/pqz/)
COPY --from=ffisrc /smartcontracts/vectors/pqz smartcontracts/vectors/pqz
# op 15's pairs (ffi/build.rs, PQP-0051): each pool set's selftest.json and its two RAGEQUIT-PUB proofs (L0 review V-1)
COPY --from=ffisrc /smartcontracts/vectors/pqz-pool smartcontracts/vectors/pqz-pool
# falcon-rs (pqz-ffi's Falcon export, fndsa-precompile FP-15): git archive holds no vendor/ tree, so the script that makes
# the context (ffi-hashes.sh, build-image.sh with FFI_REV) installs scripts/vendor.sh's core group into it and checks it,
# and this stage checks the copy it was given again, before any cargo command: a tree that is not its pin (a changed
# byte included) stops the build here. The core group's forge libraries and their links come too: `check core` reads
# every package of the group.
COPY --from=ffisrc /scripts/vendor.sh scripts/
COPY --from=ffisrc /vendor vendor
COPY --from=ffisrc /smartcontracts/evm/lib smartcontracts/evm/lib
RUN sh scripts/vendor.sh check core

FROM rust AS ffi
ARG PQZ_SET
# the falcon-rs licence ships beside the library (vendor/falcon-rs-0.4.0/LICENSE = vendor/falcon-rs-0.3.1/LICENSE, MIT)
RUN cd pqz-core/ffi && cargo build --release --locked -j 2 --no-default-features --features pqzl-rust,set-${PQZ_SET},fndsa-multi \
 && mkdir /out && cp target/release/libpqz_ffi.so /out/ \
 && cmp /src/vendor/falcon-rs-0.4.0/LICENSE /src/vendor/falcon-rs-0.3.1/LICENSE \
 && cp /src/vendor/falcon-rs-0.4.0/LICENSE /out/LICENSE-falcon-rs.txt \
 && sha256sum /out/libpqz_ffi.so

FROM scratch AS ffi-export
COPY --from=ffi /out/ /

FROM rust AS fresh
COPY pqz-core/nethermind/fresh-proofs pqz-core/nethermind/fresh-proofs
ARG FRESH=20
# the set's proofs (pqz-fresh-proofs' set-<set> feature, as the ffi stage's library)
ARG PQZ_SET
RUN cd pqz-core/nethermind/fresh-proofs \
 && cargo build --release --locked -j 2 --no-default-features --features set-${PQZ_SET} \
 && mkdir /out && ./target/release/pqz-fresh-proofs ${FRESH} > /out/fresh.jsonl

FROM ${SDK} AS plugin
ARG PQZ_SET
WORKDIR /src/pqz-core/nethermind
COPY --from=base /nethermind ref
COPY pqz-core/nethermind/Directory.Build.props pqz-core/nethermind/Directory.Build.targets ./
COPY pqz-core/nethermind/Nethermind.Pqz Nethermind.Pqz
# the start-up R_REG probe (core-l0 CPZ-1): the csproj reads the set's statement_register.json and the REGISTER rows of
# its proof_<sys>.json in place (the context's allowlist, Dockerfile.dockerignore)
COPY smartcontracts/vectors/pqz /src/smartcontracts/vectors/pqz
# the Falcon vector file (fndsa-precompile FP-7): the plugin compiles its start-up rows in (the Merkle hash plan's Task 9a)
COPY smartcontracts/vectors/fndsa/verify.json /src/smartcontracts/vectors/fndsa/
RUN dotnet build Nethermind.Pqz/Nethermind.Pqz.csproj -c Release -m:2 -p:PqzSet=${PQZ_SET} -o /out \
 && ls -la /out

FROM plugin AS calibtool
ARG PQZ_SET
COPY pqz-core/nethermind/Calibrate Calibrate
# the plugin it references at the set (without -p:PqzSet it would rebuild the default set's)
RUN dotnet build Calibrate/Calibrate.csproj -c Release -m:2 -p:PqzSet=${PQZ_SET} -o /opt/pqz-calibrate

FROM ${BASE} AS node
ARG COMMIT=unknown
ARG FFI_SHA256
# the set's OP_SELFTEST hash (SelfTest.cs ExpectedHash of PQZ_SET; build-image.sh passes it; plan 5h Task 8d part 2b:
# was a literal, pqz4's n2304 hash, stale in pqz5)
ARG SELFTEST
COPY --from=plugin /out/Nethermind.Pqz.dll /nethermind/plugins/
COPY --from=ffi /out/libpqz_ffi.so /nethermind/plugins/
COPY pqz-core/nethermind/NOTICE-pqz.txt /nethermind/plugins/
COPY pqz-core/NOTICE /nethermind/plugins/NOTICE-pqz-core.txt
COPY pqz-core/pqzl/lazer/LICENSE /nethermind/plugins/LICENSE-lazer.txt
COPY --from=ffi /out/LICENSE-falcon-rs.txt /nethermind/plugins/
# Aerie and Akita, linked into the library by the feature fndsa-multi: both licences of each, from the vendored trees the
# rust stage checked (review B-4)
COPY --from=ffisrc /vendor/aerie-49b6c21/LICENSE-MIT /nethermind/plugins/LICENSE-aerie-MIT.txt
COPY --from=ffisrc /vendor/aerie-49b6c21/LICENSE-APACHE /nethermind/plugins/LICENSE-aerie-APACHE.txt
COPY --from=ffisrc /vendor/akita-e023b6a/LICENSE-MIT /nethermind/plugins/LICENSE-akita-MIT.txt
COPY --from=ffisrc /vendor/akita-e023b6a/LICENSE-APACHE /nethermind/plugins/LICENSE-akita-APACHE.txt
RUN echo "${FFI_SHA256}  /nethermind/plugins/libpqz_ffi.so" | sha256sum -c -
RUN echo "${SELFTEST}" | grep -Eqx '[0-9a-f]{64}' || { echo "SELFTEST build arg missing or not 64 hex digits" >&2; exit 1; }
LABEL scaas.pqz.commit="${COMMIT}" \
      scaas.pqz.ffi.sha256="${FFI_SHA256}" \
      scaas.pqz.selftest="${SELFTEST}" \
      org.opencontainers.image.title="scaas/nethermind-pqz" \
      org.opencontainers.image.description="Nethermind 2.2.0 + the SCaaS PQZ / ML-DSA precompile plugin (local only, never pushed)"

# the calib image of a set without a pool (build-image.sh picks it when smartcontracts/vectors/pqz-pool/<set>/ is absent,
# owner 2026-12-09): no pool input, the pool ops absent; calib below adds the pool inputs
FROM node AS calib-nopool
# the set's corpus (build-image.sh with CALIB=1 writes bin/calib-<set>/)
ARG PQZ_SET
COPY --from=calibtool /opt/pqz-calibrate /opt/pqz-calibrate
COPY --from=fresh /out/fresh.jsonl /opt/pqz-calibrate/data/
COPY pqz-core/nethermind/bin/calib-${PQZ_SET}/corpus.jsonl /opt/pqz-calibrate/data/
# FNDSA_MULTI's calibration corpus (plan 2026-12-13-fndsa-multi-l01 Task 14): k<k>/*.bin, 33 inputs per k = 3 .. 9
COPY pqz-core/nethermind/bin/calib-${PQZ_SET}/fndsa-multi /opt/pqz-calibrate/data/fndsa-multi
# the PQ verify rows (fndsa-precompile FP-10, FP-13 (h); the Merkle hash plan's Task 11a): Falcon's timed rows of
# verify.json and the ML-DSA rows of mldsa_rows.mjs, the same for every set
COPY smartcontracts/vectors/fndsa/verify.json pqz-core/nethermind/mldsa-rows.json /opt/pqz-calibrate/data/
COPY smartcontracts/vectors/ua/pq_external.json /opt/pqz-calibrate/data/ua/
RUN cp /nethermind/plugins/libpqz_ffi.so /opt/pqz-calibrate/
ENTRYPOINT ["dotnet", "/opt/pqz-calibrate/Calibrate.dll"]

FROM calib-nopool AS calib
# the set's pool corpus and the pool entries' per-shape ceilings
ARG PQZ_SET
COPY pqz-core/nethermind/bin/calib-${PQZ_SET}/corpus-pool.jsonl pqz-core/nethermind/pool-ceilings.json /opt/pqz-calibrate/data/
# op 13's vector file, the source of the pool corpus' merkle rows (the Merkle hash plan's Task 11; its digest checked
# against the source's after the build)
COPY smartcontracts/vectors/pqz-pool/${PQZ_SET}/merkle-op.json /opt/pqz-calibrate/data/

FROM node

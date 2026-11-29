# Upstream LaZer build image for the cross-check (recorded 2026-10-13 on ubuntu:24.04, gcc 13.3.0 / cmake 3.28.3, the
# image made with `docker commit` from this one command; RESULTS.md's numbers are from that image). Ubuntu 26.04 LTS since
# 2026-11-29 (owner: the newest LTS). Build: docker build -t p6d-lazer-build:ubuntu26.04 pqz-core/research/upstream
FROM ubuntu:26.04@sha256:d66b366dac61b575bee2aef07e9c26e8070096fbe84a3d4d3eb0da069b5d76db
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq build-essential cmake libgmp-dev \
    libmpfr-dev git unzip python3 >/dev/null && gcc --version | head -1 && cmake --version | head -1 && \
    dpkg -l libgmp-dev libmpfr-dev | tail -2

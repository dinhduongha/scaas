# SIMDe 0.8.2, vendored

- Source: <https://github.com/simd-everywhere/simde>, tag v0.8.2, commit `71fd833d9666141edcd1d3c109a80e228303d8d7`
  (2024-04-30): header-only portable implementations of x86 intrinsics, so LaBRADOR's AVX-512 code builds without
  AVX-512 (on AVX2, portable x86-64 and wasm32 SIMD128).
- License: MIT (`COPYING`).
- Fetched (group `research`): `scripts/vendor.sh install research`, `git fetch --depth 1` of that commit id alone; the
  one-commit `.git` stays. Nothing is edited.
- Pins (in `scripts/vendor.sh`): the commit; sha256 `8b80fffa8c597f5951820dc22866f9df1aae329a70158d0af1dd66e2e656e4e9`;
  git tree id `21fb1da8cc485846ddb216cc4f74ceac58eae586`.
- Use: `pqz-core/research/labrador-spike/` (`build.sh`, `xbuild.sh`, with `pqz-core/research/agg-sig-spike/avx512shim.h`).
- Status: **UNAUDITED** (third-party; no SCaaS audit round covers it).

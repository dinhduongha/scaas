/* SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0 */
/* Portable build (build.sh AGG_PORTABLE=1): every intrinsic comes from SIMDe with -DSIMDE_NO_NATIVE, so the
 * compiler's own immintrin.h must not declare the native vector types first. */

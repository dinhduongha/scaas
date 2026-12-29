/* SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0 */
/* libFuzzer target `tax_op16` (op 16, R_TX_TAX, the taxed confidential payment; UNAUDITED): see pool_op.h. The split id's
 * forms, which the precompile never serves, are the target `offchain`'s. */
#define POOL_OP 16
#define OP_TARGET "tax_op16"
#include "pool_op.h"

# dachshund.c: the squared norm requirement of an approximate vector exceeds 2^32 (wasm32 size_t)
s/size_t idx_approx, napprox, \*approx_nparts, normsq_req, len_total, idx_part;/size_t idx_approx, napprox, *approx_nparts, len_total, idx_part; uint64_t normsq_req;/

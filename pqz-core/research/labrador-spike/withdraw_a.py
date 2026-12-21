# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Arm A statements (research only, UNAUDITED), recorded for replay.c:
#   path  the toolkit paper's Merkle membership proof (its lattice hash, SIS mod 256 over binary witnesses, LaBRADOR
#         ring degree 512 mod 2^38 - 107), one path of the given height, built by upstream's own functions
#         (LaZer b958e24 python/succinct_zkp: membership_proof.py, benchmark_membership_proof.py's generate_path);
#   +ct   the same proof plus gadget_ct.py: one PQZ ciphertext at the set's q lifted into the proof's modulus.
# A pool withdraw (op 9: path, note, nullifier, the key chain) is modelled as one path of height 32 + 5: the leaf
# compression is in upstream's statement; the nullifier and four key-chain / note compressions are one level each.
# Usage: python3 withdraw_a.py <out.log> <height> <zk 0|1> <ct 0|1>
import os, random, sys

X = os.path.dirname(os.path.abspath(__file__))
Z = os.path.join(X, "lazer", "python", "succinct_zkp")
sys.path[:0] = [X, Z, os.path.dirname(Z)]
import record  # patches labrados before upstream imports it

OUT = os.path.abspath(sys.argv[1])
os.chdir(Z)
src = open("benchmark_membership_proof.py").read()
g = {"__name__": "withdraw_a"}
exec(compile(src[: src.index("\nheight_tree = 64")], "benchmark_membership_proof.py", "exec"), g)
import gadget_ct

out, height, zk, ct = OUT, int(sys.argv[2]), sys.argv[3] == "1", sys.argv[4] == "1"
random.seed(0)
dim_pk = g["dim_binary_pk"]
desc = g["proof_statement_description"]()
desc.list_degrees += [g["DEGREE_HASH"]] * dim_pk
desc.list_number_polynomials += [1] * dim_pk
desc.list_norm_constraints += [g["NORM_BINARY"]] * dim_pk
desc = g["description_knowledge_path"](dim_pk, height, desc)
inst = gadget_ct.describe(desc, 0) if ct else None
record.start(out)
PS = g["proof_statement"](
    desc.list_degrees,
    desc.list_number_polynomials,
    desc.list_norm_constraints,
    desc.number_constraints,
    g["SIZE_MODULUS_PROOF"],
    num_deg0_constraints=desc.num_deg0_constraints,
    zk=zk,
    approx_norm_list=desc.approx_norm_list,
)
binary_pk, root, siblings, path = g["generate_path"](height)
trace = g["compute_path_trace"](binary_pk, siblings, path, height)
for p in range(len(binary_pk)):
    PS.append_witness_pointer(g["ffi"].cast("int64_t*", binary_pk[p]), g["DEGREE_HASH"])
nxt = len(binary_pk)
PS, nxt = g["knowledge_path_only"](PS, nxt, list(range(len(binary_pk))), trace, root, height)
if ct:
    nxt = gadget_ct.append(PS, nxt, inst)
assert nxt == len(desc.list_degrees), (nxt, len(desc.list_degrees))
PS.smpl_verify()
err = PS.gen_params(PS.params, PS.statement, 1 if zk else 0, 1)
record.stop()
print("gen_params error:", err, "witness vectors:", nxt, "constraints:", desc.number_constraints)

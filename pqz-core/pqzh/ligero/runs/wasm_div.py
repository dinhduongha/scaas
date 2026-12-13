import re, subprocess, sys

# per function of a wasm32 `--emit=asm` listing: the 64-bit divisions / remainders (variable-latency on the engines)
#   python3 -I runs/wasm_div.py <listing.s> [--check]
# --check (gate.sh step cth; early audit 2026-12-02 Fable PQH-2): exit 1 if a function outside PUBLIC has one; PUBLIC are
# the functions of public operands only (research/code-review-2026-10-19/O-pqzh-constant-time.md, "Generated code").
PUBLIC = ("::fft::Domain>::pw", "::fft::Domain>::new", "::fft::Domain>::try_new")
fn, out = None, {}
for line in open(sys.argv[1]):
    m = re.match(r"^([A-Za-z_$.][\w$.]*):\s*$", line)
    if m and not m.group(1).startswith(".L"):
        fn = m.group(1)
        continue
    m = re.search(r"\b(i64\.(?:div|rem)_[su])\b", line)
    if m and fn:
        out.setdefault(fn, {}).setdefault(m.group(1), 0)
        out[fn][m.group(1)] += 1
names = list(out)
dem = subprocess.run(["c++filt"], input="\n".join(names), capture_output=True, text=True).stdout.split("\n")
bad = []
for n, d in zip(names, dem):
    d = re.sub(r"::h[0-9a-f]{16}$", "", d)
    d = re.sub(r"\[[0-9a-f]{16}\]", "", d)
    print(d, out[n])
    if not d.endswith(PUBLIC):
        bad.append(d)
if "--check" in sys.argv[2:]:
    print(f"wasm_div: {len(out)} function(s) with a 64-bit div / rem, {len(bad)} outside the public list")
    sys.exit(1 if bad or not out else 0)

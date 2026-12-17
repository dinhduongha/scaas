> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# Giải thích PQZ anonymity: LaZer (PQZL), Ligero (PQZH) và hash pool ghép với nhau thế nào (2026-12-17)

Bản tiếng Việt của [2026-12-17-pqz-anonymity-explained.md](2026-12-17-pqz-anonymity-explained.md). Bản tiếng Anh là bản
tham chiếu; khi hai bản khác nhau, bản tiếng Anh đúng.

Yêu cầu của chủ dự án (2026-12-17): PQZ anonymity hoạt động thế nào, và LaZer, Ligero cùng hash pool (Cauchy MDS hoặc
ma trận Poseidon2) kết hợp ra sao. Trạng thái: **nghiên cứu**. Ghi chú này không quyết định gì. Nó giải thích thiết kế
theo đúng các spec. Mọi relation, hash và statement nêu ở đây đều **UNAUDITED**.

- Nguồn quy chuẩn: [pq-zero-knowledge.md](../contracts/pq-zero-knowledge.md) (§1 token, §8
  [proof engine](../contracts/pq-zero-knowledge.md#proof-engine)); spec anonymity, phần tổng quan
  [2026-11-30-pqz-anonymity.md](../superpowers/specs/2026-11-30-pqz-anonymity.md) (các phán quyết ở §1), và tầng core
  [2026-11-30-pqz-anonymity-core.md](../superpowers/specs/2026-11-30-pqz-anonymity-core.md) (§5 hash và note, §7 các
  relation).
- Bối cảnh: [2026-11-28-pqz-anonymity.md](2026-11-28-pqz-anonymity.md) (các relation),
  [2026-11-30-pqz-pool-hash.md](2026-11-30-pqz-pool-hash.md) (hash),
  [2026-12-09-pqzh-p2-verify-profile.md](2026-12-09-pqzh-p2-verify-profile.md) (chi phí verify của hai ma trận).
- PQZ ≠ Zether: Zether anonymity là thiết kế riêng, không có gì ở đây áp dụng cho nó.

## 1. Tóm tắt

- PQZ anonymity là một **pool** theo mô hình Privacy Pools, gắn cố định vào token PQZ lúc tạo. Mỗi lần gửi tiền thành
  một **note**, là một lá của Merkle tree. Khi rút, người dùng chứng minh "tôi sở hữu một note nào đó trong cây" mà
  không nói note nào, và công bố một **nullifier** để note không bị tiêu hai lần.
- Ba thành phần chia việc:
  - **PQZL**, bản fork LaZer (LNP22) của mình: proof cho một giao dịch chuyển PQZ thường. Dùng ở bước 1 của gửi tiền
    khi proof system của token là PQZL.
  - **PQZH**, Ligero: proof cho mọi thao tác trong pool.
  - **Hash pool**, một permutation kiểu Poseidon2 trên trường PQZ `F_q`, với ma trận Cauchy MDS hoặc ma trận
    Poseidon2: dựng cây, note và nullifier, và được chứng minh bên trong mạch Ligero.
- **Chỗ nối:** hash chạy trên cùng trường `F_q` với modulus của ciphertext PQZ. Nên một mạch Ligero kiểm được cả "ciphertext
  này mã hóa số tiền `v`" lẫn "lá `cm = H(v, …)` nằm trong cây", không cần đổi trường.

## 2. Ai lo việc gì

| Thành phần | Là gì | Dùng ở đâu |
|---|---|---|
| **PQZL**: fork LaZer (LNP22); lõi C viết lại chỉ dùng số nguyên, crate Rust `pqzl` cho kết quả từng byte giống hệt | Proof lattice chuyên cho quan hệ MLWE-BFV: key, mã hóa, giải mã, carry số nguyên, norm chính xác. Proof 42,762 B (transfer, `n2048-kmax1024`), verify nhanh | Các op PQZ thường (op 1 transfer, burn, rollover, …). **Bước 1** của gửi tiền là một op 1 bình thường vào pool sink |
| **PQZH**: Ligero, dựa trên hash (commitment Keccak-256) | Proof mạch tổng quát trên `F_q`: phương trình lattice tuyến tính, kiểm khoảng giá trị **và** permutation hash trong một mạch. Proof lớn hơn: khoảng 231 KB cho một transfer; trần `MAX_PROOF_PQZH` 327,680 B | **Mọi op của pool**: 8 `NOTE-IN`, 9 `WITHDRAW`, 10 `WITHDRAW-HIDDEN`, 11 `NOTE-OUT`, 12 `RAGEQUIT`, 14 `LINK`; proof system id riêng là `poolPsid` của token |
| **Hash pool**: rộng 16, S-box `x³`, khung Poseidon2 | Hash trên **cùng trường `F_q`** với ciphertext PQZ (46 bit ở set thiết kế `n2304-kmax4096`) | Lá, nút cây, nullifier, commitment, chuỗi key |

**Vì sao cần hai hệ chứng minh.** LNP22 mạnh ở quan hệ lattice nhưng không chứng minh hash hiệu quả được. Pool cần Merkle
path và nullifier, tức là hash. Ligero chứng minh được cả hai trong một mạch; chọn một hash tự nhiên trên `F_q` là điều
cho phép phương trình ciphertext và cây nằm chung một mạch.

## 3. Hai ma trận (`hashMatrix`, chốt khi tạo token)

| `hashMatrix` | Lớp tuyến tính | `(R_F, R_P)` ở `n2304-kmax4096` | Số S-box |
|---|---|---|---|
| **0**: Cauchy MDS | ma trận Cauchy MDS, đã kiểm không có không gian con bất biến | (10, 35) | 195 |
| **1**: ma trận Poseidon2 | ma trận của chính Poseidon2 | (14, 35) | 259 |

- Cả hai dùng khung Poseidon2: lớp ngoài đầu tiên, lớp trong `J + diag(μ)`. Hằng số sinh từ SHAKE256 theo nhãn của set,
  bằng rejection sampling; bộ sinh chỉ nhận ma trận và `μ` khi đa thức đặc trưng của mọi lũy thừa `M^i`,
  `i ≤ max(2t, R_P)`, bất khả quy bậc 16 (PQP-0010 của spec core).
- Ma trận Poseidon2 cần `R_F` 14 thay vì 10, nên mạch lớn hơn: mỗi tầng verify chậm hơn khoảng 20–22% trên cùng hình
  dạng ([2026-12-09-pqzh-p2-verify-profile.md](2026-12-09-pqzh-p2-verify-profile.md)).
- Hidden withdraw gộp một giao dịch bắt buộc `hashMatrix = 0` và đường `PRECOMPILE`. Token dùng ma trận Poseidon2 vẫn
  được, và dùng dạng hai bước.
- `n2816-kmax65536` không có hash pool: ở đó `gcd(3, q − 1) = 3`, nên `x³` không phải hoán vị của `F_q`.

## 4. Các chế độ và công dụng của hash

Theo PQP-0011 của spec core (`π` là hằng số của từng pool; mọi word `< q`):

| Công dụng | Dạng | Đầu vào |
|---|---|---|
| Nút cây | `C(l, r) = 8 word đầu của P(l ‖ r) + l` | hai con 8 word |
| Ảnh chi tiêu | `ak = H_13(ask)` | secret chi tiêu `ask` |
| Giá trị xem incoming | `o = C_14(ak, nk)` | `ak` và key nullifier `nk` |
| Địa chỉ | `a_k = C_3(o, d_k)` | `o` và diversifier `d_k` của địa chỉ |
| Precommitment | `p = C_7(a, ρ)` | địa chỉ và secret của note `ρ` |
| Lá | `cm = H_1(v_lo, v_hi, β, label, p)` | số tiền thành hai limb 32 bit, cờ chuyển `β`, label của lần gửi, `p` |
| Nullifier (`LINEAGE`) | `nf = C_10(ρ, nk)` | chỉ số lá cộng vào `π` |
| Nullifier (`CREATOR`) | `nf = H_2(ρ)` | chỉ số lá cộng vào `π` |
| Commitment bước 1 | `c = C_11(p, (β, 0^7))` | ràng buộc `(β, p)` của lá mới mà vẫn che chúng |

`H_tag` là sponge (word capacity 8 là tag, word 9 là độ dài); `C_tag` là **tagged compression**, một permutation trên
input 16 word. Một permutation giữ mức preimage một khối, khoảng 183 bit lượng tử ở set thiết kế, còn sponge hai khối chỉ
khoảng 122 (review hash, CF-1).

## 5. Một lần gửi và một lần rút

```mermaid
flowchart TD
  D1["Bước 1: op 1 (PQZL hoặc PQZH, theo psid của token)<br/>UA người gửi ký<br/>số tiền đã mã hóa vào pool sink<br/>pqzAuth ràng buộc c = C_11(p, β)"]
  D2["Bước 2: op 8 NOTE-IN (Ligero), không chữ ký<br/>credit mã hóa các chữ số của v<br/>c mở ra (β, p); cm = H_1(v, β, label, p)"]
  T["Merkle tree, độ sâu 32<br/>chèn bằng hash Solidity hoặc OP_POOL_MERKLE_HASH"]
  W9["op 9 WITHDRAW (Ligero), số tiền công khai<br/>chuỗi key ask → ak → o → a; Merkle path tới một root gần đây<br/>nullifier nf; note thối v′; ctx ràng buộc người nhận, số tiền, relayer, phí"]
  W10["op 10 WITHDRAW-HIDDEN (Ligero), số tiền ẩn<br/>đầu ra: ciphertext PQZ cho key người nhận, chứng minh trong mạch"]
  D1 --> D2 --> T
  T --> W9
  T --> W10
```

**Gửi: hai giao dịch, một thao tác SDK.**

1. **Bước 1:** một op 1 bình thường vào **pool sink**, một key sinh từ seed công khai mà không ai có secret. UA người gửi
   ký; `pqzAuth` ràng buộc commitment ẩn `c` của lá mới. Credit `(u, v_t)` được lưu trong state.
2. **Bước 2:** op 8 `NOTE-IN`, không cần chữ ký (ai gửi cũng được). Nó chứng minh credit đã lưu mã hóa các chữ số
   `d_i ∈ [0, 16)` của `v` dưới key sink (`u = Aᵀr + e1`, `v_t = pk_poolᵀr + e2 + Δ·d`, với cận norm chính xác của bước 1),
   rằng `c` mở ra `(β, p)`, và `cm = H_1(v_lo, v_hi, β, label, p)`. Token chèn `cm` vào cây. Mọi input công khai lấy từ
   state của token, không bao giờ từ calldata.

**Rút.**

- **op 9 `WITHDRAW`, số tiền công khai:** biết chuỗi key `ask → ak → o → a`; `cm` nằm trong cây (Merkle path tới một
  trong 30 root gần nhất); nullifier `nf`; note thối `v′` cho phần dư; `ctx` ràng buộc người nhận, số tiền, relayer và phí.
  Quyền rút là proof về secret chi tiêu, không phải chữ ký UA.
- **op 10 `WITHDRAW-HIDDEN`, số tiền ẩn:** đầu ra là một ciphertext PQZ cho key người nhận, chứng minh ngay trong mạch.
  Một giao dịch ở `n2304-kmax4096` (mạch gộp); hai giao dịch (bước A, rồi op 11 `NOTE-OUT` làm bước B) ở
  `n2560-kmax16384`, khi dùng ma trận Poseidon2, hoặc khi bật auditor link.

**Các tùy chọn đi kèm.**

- **Association set** (cờ `A`, như Privacy Pools): chứng minh `label` của note nằm trong một tập do association-set
  provider công bố. Tùy chọn, mặc định tắt.
- **Ragequit** (op 12): người gửi rút note về một cách công khai. Chế độ `LINEAGE` (mặc định): note thối giữ chủ cũ. Chế
  độ `CREATOR`: người gửi còn ragequit được note tạo cho người khác; một note chỉ được chuyển tiếp một lần.
- **Auditor link** (op 14): liên kết gửi và rút, mã hóa cho key auditor và có proof. Tùy chọn; khi bật, khoản chi chờ giao
  dịch link.
- **Delivery:** khi note dành cho người khác, phần mở note được niêm phong bằng payment KEM key của người nhận
  (ML-KEM-1024 cộng X25519, chỉ ở client), và bản ghi nằm trong state của contract.

## 6. Bảo mật và trạng thái

- Mã hóa: block size primal-uSVP β ≈ 476, core-SVP 139 bit cổ điển và 126 bit lượng tử (pq-zero-knowledge.md §1).
- Hash: mức preimage một permutation của tagged compression, khoảng 183 bit lượng tử ở set thiết kế. Một vòng
  cryptanalysis bên ngoài cho cả hai ma trận là điều kiện trước `scaas-mainnet`.
- Trạng thái:
  - L0 (core) và L1 (verify) đã **BUILT**; full gate xanh ở 4 set ngày 2026-12-13.
  - L2 (contract) là PQZ L2, đang xây.
  - L3 (`ua-rs`) là PQZ L3, làm tiếp theo.
  - Mọi relation, hash và statement đều **UNAUDITED**.

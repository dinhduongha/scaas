> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# Gộp chữ ký Falcon: so sánh LaZer, Orthus, Akita và Aerie, cách Aerie dùng Akita, và hướng dựa trên hash (leanXMSS, leanSTARK) (2026-12-17)

Bản tiếng Việt của [2026-12-17-aerie-akita-explained.md](2026-12-17-aerie-akita-explained.md). Bản tiếng Anh là bản
tham chiếu; khi hai bản khác nhau, bản tiếng Anh đúng.

Yêu cầu của chủ dự án (2026-12-17): sự khác nhau giữa bản gộp của LaZer, Orthus, Akita và Aerie; cách Akita và Aerie
kết hợp thành proof mà `fndsa512-multi` kiểm; và so sánh với hướng dựa trên hash của Ethereum (leanXMSS, leanSTARK).
Trạng thái: **nghiên cứu**. Ghi chú này không quyết định gì. Nó gom các số đã đo trong hai ghi chú trước, giải thích
giao thức của Aerie theo đúng đặc tả của Aerie, và đọc hướng dựa trên hash từ các repository gốc.

- Số đo: [2026-12-10-aggregate-signatures-spike.md](2026-12-10-aggregate-signatures-spike.md) (LaZer, Orthus) và
  [2026-12-12-lattice-aggregation-candidates.md](2026-12-12-lattice-aggregation-candidates.md) (Akita, Aerie). Mọi số
  "đo ở đây" trong đó là lần chạy chức năng khi máy đang có tải: chỉ để tham khảo, không phải hiệu chuẩn.
- Quy tắc của `fndsa512-multi`: [pq-zero-knowledge.md §9.8](../contracts/pq-zero-knowledge.md#fndsa-multi),
  `CTR-PQZ-0046` đến `CTR-PQZ-0055`; spec
  [2026-12-13-fndsa-multi-l01.md](../superpowers/specs/2026-12-13-fndsa-multi-l01.md).
- Nhãn: [pin] = đọc trong `specs/falcon.md` của Aerie tại `49b6c212c209286c536196f53618823ffdf0e899`; [published] = số
  của chính các bài báo; [functional] = đo trong repository này khi máy có tải; [repo] = code hoặc quy tắc của
  repository này; [web] = đọc trong repository gốc tại commit ghi ở §7.

## 1. Tóm tắt

- **Bản gộp của LaZer và Orthus** đều dựng trên LaBRADOR. Proof nhỏ, nhưng mỗi lần verify mất **vài giây**, không
  giao dịch nào trả nổi. Chủ dự án đã đóng cả hai (2026-12-12).
- **Akita không phải bộ gộp chữ ký.** Nó là **lược đồ cam kết đa thức** (PCS) trên lattice: cam kết các đa thức và
  chứng minh giá trị của chúng tại một điểm.
- **Aerie là bộ gộp chữ ký Falcon.** Nó là một interactive oracle proof (PIOP) cho mệnh đề "N chữ ký Falcon đều hợp
  lệ", được biên dịch với Akita làm lược đồ cam kết. Verify mất **mili giây**. Đây là ứng viên chủ dự án chọn
  (2026-12-12), và `fndsa512-multi` là Aerie đã chỉnh sang Falcon round-3 của registry.
- Cặp này có cùng hình dạng với Plonk + KZG: Aerie đóng vai Plonk, Akita đóng vai KZG. Cả hai dựa trên giả thiết
  lattice, nên cặp này hướng tới kháng lượng tử.
- **leanXMSS và leanSTARK là con đường khác** (§7): chữ ký dựa trên hash của Ethereum, gộp bằng một zkVM dựa trên
  hash (leanVM). Chỉ cần hash, nhưng proof lớn gấp khoảng bốn lần của Aerie, và mức giá 30,000 gas của leanSTARK
  trong EIP-8288 dựa vào một thay đổi giao thức (builder verify ngoài chuỗi) mà chuỗi khách hàng không có.

## 2. Bốn hệ đặt cạnh nhau

| | Bản gộp LaZer | Orthus | Akita | Aerie |
|---|---|---|---|---|
| Là gì | Demo gộp chữ ký của thư viện LaZer, dùng proof LaBRADOR | LaBRADOR cải tiến cho việc gộp (ePrint 2026/398, Crypto 2026) | PCS trên lattice (ePrint 2026/1983, LayerZero Labs) | Bộ gộp Falcon dựng trên Akita (ePrint 2026/2501, a16z) |
| Gộp chữ ký Falcon thật | Demo **không**: một key, một target cố định, không message, không salt, không `HashToPoint`; `agg_sig_dec_all.py` chứng minh norm nới lỏng (khoảng 1.44·β). Chế độ `real` của spike thì có. | Có: N key, N message, N salt | **Không**: chỉ cam kết đa thức | Có: Falcon-512 và Falcon-1024 |
| Code | C và Python | C, trong LaBRADOR `18b6814` (submodule của LaZer) | Rust; kernel AVX-512, AVX2, NEON, scalar; back-end Metal | Rust; MIT hoặc Apache-2.0 |
| Kích thước proof | Khoảng 104–111 KiB [functional]; 74 KB [published] | 111–113 KiB, 2.4 GB bộ nhớ ở N = 10,000 [functional] | 58–68 KB [published] | Khoảng 61–66 KiB, cộng 40 B salt mỗi chữ ký [functional] |
| Verify | **Giây**: 2.65 s ở 10,000 [published]; 2.3 s ngay ở N = 1 [functional] | **Giây**: tốt nhất 1.05 s ở 16K trên một nhân AVX-512 [published] | 7.5 ms ở 2^22 và 32.5 ms ở 2^30 hệ số [published] | **Mili giây**: 6.5 / 10.1 / 12.3 / 41.3 ms ở N = 64 / 512 / 1,024 / 10,000, một luồng AVX2 [functional] |
| Giá on-chain (quy tắc PQZ, 375,000 gas mỗi ms) | Khoảng 994 M gas, gấp 59 lần trần 2^24 mỗi giao dịch; không có điểm hòa vốn | Chỉ có lời ở hàng nghìn chữ ký, và chỉ khi verify nhanh như native [giả định] | Không áp dụng | Hòa vốn ở N ≈ 130; 10,013 gas mỗi chữ ký ở N = 512, so với 28,336 cho một lần verify đơn |
| Tính di động | | Build được wasm32 nhưng trap khi chạy | | NEON và wasm32 chạy được (wasm chậm hơn native khoảng 8–9×) |
| Điểm yếu | Khoảng 14% proof hợp lệ bị từ chối ở N = 512 | Appendix F của Akita ghi binding của Orthus trước bản sửa chỉ khoảng 27.4 bit [chưa kiểm] | Tự nó không phải bộ gộp | "Research release": bộ tham số chưa đạt tiêu chí production của chính tác giả; không có zero knowledge |

**Phán quyết của chủ dự án (2026-12-12).** Chọn Aerie; đóng LaZer và Orthus. Aerie được chỉnh sang Falcon round-3 của
registry (`HashToPoint(salt ‖ msg)`, như `smartcontracts/evm/src/ua/FnDsa.sol`). Không thêm kind FN-DSA.

## 3. Phân vai: Aerie là PIOP, Akita là PCS

| | Aerie (PIOP) | Akita (PCS) |
|---|---|---|
| Việc | Biến "N chữ ký Falcon hợp lệ" thành các bảng đa thức, rồi chứng minh các ràng buộc trên chúng bằng sumcheck | Cam kết các bảng đó, rồi chứng minh "đa thức đã cam kết có giá trị X tại điểm r" |
| Toán | Trường F_p với p = 2^64 − 59, challenge trong F_{p²}, mở rộng đa tuyến [pin] | Cam kết Ajtai hai tầng (độ khó SIS), folding, opening dựa trên sumcheck |
| Biết về Falcon | Biết hết: phương trình ring, norm, encoding | Không biết gì; chỉ thấy đa thức |

## 4. Proof, từng bước

**Bước 0. Đầu vào công khai.** Key `h_i`, message `m_i` và salt. Verifier tự tính mọi target
`c_i = HashToPoint(salt_i ‖ m_i)`. Phép hash nằm ngoài quan hệ được chứng minh, và "không thứ gì có dạng target
được tin từ prover" [pin, spec §0].

**Bước 1. Witness thành bảng.** Mỗi bảng chạy trên (hệ số × chữ ký); số chữ ký được pad lên lũy thừa của 2, tối
thiểu 8 hàng [pin §3.2]:

| Bảng | Chứa |
|---|---|
| `S1` | các hệ số của `s1_i` |
| `e` | bốn giá trị bù mỗi chữ ký, sao cho `‖s1‖² + ‖s2‖² + Σ e² = ⌊β²⌋` chính xác |
| `a0, a1, a2, σ` | các chữ số cân bằng và dấu của `s2`, cho `S2 = σ·(a0 + 8·a1 + 128·a2 + 1,092)` |
| `u0, u1, u2` | các chữ số "budget" chứng minh encoding nén vừa 666 byte của Falcon |
| `C`, `h` | công khai: các target và các key |

**Bước 2. Akita cam kết, trước mọi challenge.** Bốn nhóm, mỗi nhóm một commitment [pin §5]:

| Nhóm | Độ rộng (bit) | Mở tại |
|---|---|---|
| `[S1]` | 14 | `r⁽³⁾` |
| `[e]` | 14 | `r⁽³⁾_e` |
| `[a0, a1, a2, σ]` | 4 | `r⁽³⁾` |
| `[u0, u1, u2]` | 4 | `r⁽³⁾_sig` |

Cả bốn commitment vào transcript trước projection seed. Độ rộng chỉ để định cỡ tham số cam kết: đặc tả ghi
"a PCS width alone MUST NOT be used as an extracted range guarantee". Khoảng giá trị do PIOP chứng minh.

**Bước 3. PIOP của Aerie.** Phép chiếu ngẫu nhiên có cấu trúc (cho norm) và sumcheck ba tầng chứng minh [pin §6–§8]:

- **phương trình ring** `s1_i + h_i·s2_i − c_i ≡ 0 (mod q)`. Verifier tự tính trọng số negacyclic của `h_i` từ key
  công khai (§8), nên không cam kết `s2` cũng không cam kết phần dư;
- **norm bằng chính xác**, không nới lỏng;
- khoảng giá trị của các chữ số, dấu, và budget encoding.

Sumcheck dồn mọi ràng buộc về **chín giá trị** của các đa thức đã cam kết, tại điểm ngẫu nhiên `r⁽³⁾`
(phương trình 7.16).

**Bước 4. Một Akita opening.** Một opening duy nhất, gộp bốn nhóm với một điểm mỗi nhóm, chứng minh chín giá trị đó
khớp với bốn commitment. Verifier thay chúng vào phương trình cuối và chấp nhận hoặc từ chối [pin §7.5].

```mermaid
flowchart TD
  P[key h_i, message m_i, salt] --> T[verifier tự tính c_i = HashToPoint]
  W[chữ ký s1_i, s2_i] --> X[bảng S1, e, a0..a2, sigma, u0..u2]
  X --> C[Akita: cam kết 4 nhóm]
  C --> S[Aerie: phép chiếu + sumcheck 3 tầng]
  T --> S
  S --> E[chín giá trị tại r3]
  E --> O[một Akita opening]
  O --> V{chấp nhận / từ chối}
```

## 5. Vì sao verify chỉ mất mili giây và proof gần như không lớn theo N

- Chữ ký không bao giờ tới verifier. Proof gồm bốn commitment, kết quả phép chiếu, các vòng sumcheck, chín giá trị
  và một opening.
- Opening gộp của Akita gần như phẳng theo N [pin §5, ước lượng của planner]: 58,926 B ở batch pad 8, 60,877 B ở
  1,024, 64,842 B ở 65,536 (Falcon-512).
- Verify của Akita ngắn gọn: 7.5 ms ở 2^22 hệ số [published]. Ở 2^30, Greyhound (PCS của LaBRADOR) mất 1,423 ms,
  Akita 32.5 ms. Đây là chỗ hướng LaBRADOR, tức LaZer và Orthus, thua.
- Phần việc của verifier trong sumcheck tăng theo số biến, tức theo log N, không theo N. Phần việc theo từng bản ghi
  còn lại cho verifier là hash: các target `c_i` và digest của key `hpk_i`.

## 6. Trong repository này [repo]

- Akita `e023b6a` được vendor với feature `dev-protocol`; catalog chọn chiều ring ở mỗi mức fold. Aerie `49b6c21`
  được vendor cạnh nó (CTR-PQZ-0049).
- Các patch chạm phía Akita:
  - `0001-integer-min-entropy`: phép kiểm min-entropy bằng `f64` của Akita được thay bằng số nguyên chính xác, để mọi
    validator ra cùng một kết quả (CTR-PQZ-0051);
  - nối hai workspace, để không build nào lấy gói `akita-*` từ git;
  - catalog audit chấp nhận Akita đã vendor qua pin check (`0003-audit-vendored-akita`).
- `pqz-ffi` giữ một setup Akita cho mỗi `k` (3 đến 10); ở `k` ≤ 9 lần gọi lạnh đầu tiên mất 71.5–85.9 ms và
  175–185 MiB.
- Bản chỉnh round-3 (CTR-PQZ-0046) **không chạm** Akita, các commitment, PIOP hay opening. Nó chỉ đổi framing của
  target `c_i` (ba chỗ trong `preprocess.rs`) và đổi tên gốc transcript cùng magic của frame (`aerie/falcon/r3`,
  `aerie/falcon/r3p`).
- Trạng thái: code là **UNAUDITED**. Tham số là của Aerie, với knowledge soundness 128 bit trong mô hình random
  oracle cổ điển và không có claim QROM (CTR-PQZ-0048). Dùng ở nơi có giá trị thật cần qua mốc mainnet của
  [CTR-UA-0076](../decisions/CTR-UA-0076.md).

## 7. Hướng dựa trên hash: leanXMSS, leanVM và leanSTARK [web]

Lộ trình Lean của Ethereum gộp chữ ký **dựa trên hash** bằng một proof **dựa trên hash**. Các tên:

- **leanXMSS** ([lean-xmss](https://github.com/ethereum/lean-xmss) tại `58a2b86`): chữ ký dựa trên hash **có trạng
  thái**. Một cây Merkle cao 32 trên WOTS+C; 2^32 chữ ký, mỗi lá một chữ ký, không bao giờ ký hai lần ở một lá.
  Chữ ký 2,260 B, public key 40 B; SUF-CMA 159 bit trong mô hình random permutation; chứng minh an toàn bằng Lean 4.
  Verify trực tiếp trên EVM tối đa 19,983 gas (warm). Repository gốc ghi "under audit, do not use in production".
  Nó dành cho validator, vốn chỉ ký một lần mỗi slot.
- **leanSPHINCS** ([lean-sphincs](https://github.com/ethereum/lean-sphincs) tại `27c690a`): bản không trạng thái cho
  người dùng. Chữ ký 6,772 B; verify trực tiếp tối đa 91,330 gas; cũng "under audit".
- **leanVM**, trước đây là leanMultisig ([leanEthereum/leanVM](https://github.com/leanEthereum/leanVM) tại
  `1dc254984`): một zkVM tối giản dựa trên hash, việc đầu tiên là gộp các chữ ký trên. PCS WHIR (còn gọi Ligerito)
  trên trường tháp nhị phân 192 bit, Keccak-256 chứng minh bằng GKR, ring switching kiểu Binius. Tuyên bố soundness
  128 bit trong ROM (64 bit trong QROM), không dựa vào giả thuyết proximity gap; đang kiểm chứng hình thức bằng Lean.
  README ghi: "not (yet) production ready".
- **leanSTARK**: verifier STARK của Lean Ethereum, theo cách
  [EIP-8288](https://github.com/ethereum/EIPs/blob/master/EIPS/eip-8288.md) (Draft, tại `7188434ff`) gọi tên. EIP-8288
  cho một frame transaction (EIP-8141) khai báo dependency (một chữ ký leanSPHINCS hoặc một proof leanSTARK); node
  mempool và builder gộp chúng thành **một STARK đệ quy cho mỗi block**, đi kèm cạnh block. Mỗi dependency trả giá
  cố định: 3,000 gas cho một chữ ký leanSPHINCS, 30,000 gas cho một proof leanSTARK. Đó không phải chi phí verify
  on-chain: "the actual STARK verification is performed off-chain by the builder". Chế độ leanSTARK vẫn đang
  **reserved**: frame dùng nó là không hợp lệ cho tới khi EIP định nghĩa.

**Số của leanVM** (README gốc, M4 Max, chỉ CPU; benchmark của chính leanVM):

| Lần chạy | Proof | Prove | Verify | Bộ nhớ đỉnh |
|---|---|---|---|---|
| 1,300 chữ ký leanXMSS (rate 1/4) | 252.2 KiB | 0.746 s (khoảng 1,743 chữ ký/s) | 7.8 ms | 4.8 GiB |
| 500 chữ ký leanSPHINCS (rate 1/2) | 362.0 KiB | 1.238 s (khoảng 404/s) | 8.3 ms | 7.4 GiB |
| Đệ quy 2-thành-1 trên hai lá leanXMSS | 321.4 KiB | 0.158 s | 12.3 ms | 1.1 GiB |

**So với Aerie.**

| | Aerie / Akita (`fndsa512-multi`) | leanVM / leanXMSS / leanSTARK |
|---|---|---|
| Chữ ký được gộp | Falcon-512 / -1024, không trạng thái; dạng round-3 của registry sau patch | leanXMSS (có trạng thái) và leanSPHINCS; về nguyên tắc mọi chương trình zkVM chạy được |
| Giả thiết | Lattice (SIS cho Akita, NTRU của Falcon) cộng Fiat–Shamir trong ROM; không claim QROM | Chỉ hash (Keccak-256); claim 64 bit QROM |
| Proof ở khoảng 1,000 chữ ký | Khoảng 102 KiB kể cả salt (khoảng 61 KiB không có salt) [functional] | 252.2 KiB ở 1,300 |
| Verify ở khoảng 1,000 chữ ký, M4 Max | 5.5 ms ở 1K, một luồng [published] | 7.8 ms ở 1,300 (không ghi số luồng) |
| Đệ quy | Không | 2-thành-1 trong 0.158 s |
| Kiểm chứng hình thức | Không | Đang làm (Lean) |
| Trạng thái gốc | "Research release"; bộ tham số chưa đạt tiêu chí production của tác giả | "Not (yet) production ready"; các chữ ký đang được audit |
| Kiểm ở đâu | Precompile trên mọi chuỗi cài nó (CTR-PQZ-0051) | EIP-8288: trong điều kiện hợp lệ của block Ethereum, sau EIP-8141 |

**Hệ quả cho SCaaS** [suy luận, chưa quyết định gì]:

- 30,000 gas của leanSTARK là giá của một con đường **giao thức**: builder verify một proof đệ quy cho cả block. Hợp
  đồng SCaaS không dùng được nó trên chuỗi không có EIP-8141 và EIP-8288, và quy tắc của repository là không giả
  định gì về chuỗi. Muốn hợp đồng kiểm một proof leanVM thì cần precompile riêng, giống `fndsa512-multi`.
- Chỉ riêng calldata cho proof 252.2 KiB đã khoảng 16.5 M gas ở mức sàn 64 gas mỗi byte của EIP-7976, khoảng 98%
  trần 2^24 mỗi giao dịch [ước lượng]. Proof của Aerie ở cùng quy mô chỉ khoảng một phần tư.
- leanXMSS có trạng thái. Ví ký hai lần ở một lá là hỏng, điều mà các kind không trạng thái của registry tránh được.
  Nó hợp với bên ký giữ trạng thái chặt (validator, key dịch vụ), không hợp với ví người dùng cuối.
- Kind dựa trên hash duy nhất của registry là `slhdsa128s` (SPECIFIED, CTR-UA-0023); bối cảnh về các bản nháp
  Ethereum: [pq-eips-vs-scaas.md](pq-eips-vs-scaas.md).
- Đáng theo dõi: claim QROM của leanVM, kiểm chứng hình thức, đệ quy, và việc leanSTARK có đặc tả cuối hay không. Một
  bản gộp leanVM cho chữ ký `slhdsa128s` sẽ là quan hệ mới và kind mới, nên là quyết định của chủ dự án.

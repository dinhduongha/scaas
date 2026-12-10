| Falcon | N | source | load | verify ms | verify gas (PQZ rule) | proof + salts B | calldata gas 16/B (floor 40/B) | aggregate total | per sig | N single verifies (per sig) | ratio | fits 2^24 | verify ms for break-even |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 512 | 1 | measured, AVX2 x86-64, AVX-512 emulated by SIMDe, functional under load | 3.05 | 2,339 | 877,142,000 | 106,556 | 1,704,896 (4,262,240) | 878,846,896 | 878,846,896 | 28,336 (28,336) | 31015.2 | no | 0.0 |
| 1024 | 8 | measured, AVX2 x86-64, AVX-512 emulated by SIMDe, functional under load | 2.97 | 2,575 | 965,741,000 | 106,867 | 1,709,872 (4,274,680) | 967,450,872 | 120,931,359 | 473,280 (59,160) | 2044.1 | no | 0.0 |
| 1024 | 64 | measured, AVX2 x86-64, AVX-512 emulated by SIMDe, functional under load | 2.97 | 6,334 | 2,375,281,000 | 114,299 | 1,828,784 (4,571,960) | 2,377,109,784 | 37,142,340 | 3,786,240 (59,160) | 627.8 | no | 5.22 |
| 512 | 8 | measured, AVX2 x86-64, AVX-512 emulated by SIMDe, functional under load | 12.24 | 8,256 | 3,095,833,000 | 106,836 | 1,709,376 (4,273,440) | 3,097,542,376 | 387,192,797 | 226,688 (28,336) | 13664.3 | no | 0.0 |
| 512 | 64 | measured, AVX2 x86-64, AVX-512 emulated by SIMDe, functional under load | 19.1 | 12,670 | 4,751,180,000 | 116,060 | 1,856,960 (4,642,400) | 4,753,036,960 | 74,266,202 | 1,813,504 (28,336) | 2620.9 | no | 0.0 |
| 512 | 512 | measured, AVX2 x86-64, AVX-512 emulated by SIMDe, functional under load | 21.02 | 10,822 | 4,058,178,000 | 129,577 | 2,073,232 (5,183,080) | 4,060,251,232 | 7,930,178 | 14,508,032 (28,336) | 279.9 | no | 33.16 |
| 512 | 10,000 | published, native AVX-512 (ethresear.ch 22282) | - | 2,650 | 993,750,000 | 474,070 | 7,585,120 (18,962,800) | 1,001,335,120 | 100,134 | 283,360,000 (28,336) | 3.5 | no | 735.4 |
calldata-only break-even fndsa512, proof 74,070 B: N >= 119
calldata-only break-even fndsa512, proof 109,000 B: N >= 175
fndsa512: at most 592 single verifies fit one 2^24 transaction
calldata-only break-even fndsa1024, proof 74,070 B: N >= 60
calldata-only break-even fndsa1024, proof 109,000 B: N >= 88
fndsa1024: at most 283 single verifies fit one 2^24 transaction

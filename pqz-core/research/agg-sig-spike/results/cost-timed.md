| Falcon | N | source | load | verify ms | verify gas (PQZ rule) | proof + salts B | calldata gas 16/B (floor 40/B) | aggregate total | per sig | N single verifies (per sig) | ratio | fits 2^24 | verify ms for break-even |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 512 | 1 | measured timed, AVX2 (SIMDe) | 0.82 | 2,299 | 861,997,000 | 106,556 | 1,704,896 (4,262,240) | 863,701,896 | 863,701,896 | 28,336 (28,336) | 30480.7 | no | 0.0 |
| 512 | 8 | measured timed, AVX2 (SIMDe) | 0.92 | 2,389 | 895,818,000 | 106,836 | 1,709,376 (4,273,440) | 897,527,376 | 112,190,922 | 226,688 (28,336) | 3959.3 | no | 0.0 |
| 512 | 64 | measured timed, AVX2 (SIMDe) | 1.0 | 4,976 | 1,866,077,000 | 116,060 | 1,856,960 (4,642,400) | 1,867,933,960 | 29,186,468 | 1,813,504 (28,336) | 1030.0 | no | 0.0 |
| 512 | 256 | measured timed, AVX2 (SIMDe) | 1.15 | 7,111 | 2,666,514,000 | 123,802 | 1,980,832 (4,952,080) | 2,668,494,832 | 10,423,808 | 7,254,016 (28,336) | 367.9 | no | 14.06 |
| 512 | 512 | measured timed, AVX2 (SIMDe), verify FAILED | 1.09 | 10,457 | 3,921,221,000 | 129,577 | 2,073,232 (5,183,080) | 3,923,294,232 | 7,662,684 | 14,508,032 (28,336) | 270.4 | no | 33.16 |
| 1024 | 1 | measured timed, AVX2 (SIMDe) | 1.54 | 2,303 | 863,444,000 | 106,556 | 1,704,896 (4,262,240) | 865,148,896 | 865,148,896 | 59,160 (59,160) | 14623.9 | no | 0.0 |
| 1024 | 8 | measured timed, AVX2 (SIMDe) | 1.66 | 2,555 | 958,172,000 | 106,867 | 1,709,872 (4,274,680) | 959,881,872 | 119,985,234 | 473,280 (59,160) | 2028.1 | no | 0.0 |
| 1024 | 64 | measured timed, AVX2 (SIMDe) | 2.84 | 6,277 | 2,353,834,000 | 114,299 | 1,828,784 (4,571,960) | 2,355,662,784 | 36,807,231 | 3,786,240 (59,160) | 622.2 | no | 5.22 |
| 1024 | 256 | measured timed, AVX2 (SIMDe) | 2.85 | 14,515 | 5,443,073,000 | 123,095 | 1,969,520 (4,923,800) | 5,445,042,520 | 21,269,697 | 15,144,960 (59,160) | 359.5 | no | 35.13 |
| 512 | 10,000 | published, native AVX-512 (ethresear.ch 22282) | - | 2,650 | 993,750,000 | 474,070 | 7,585,120 (18,962,800) | 1,001,335,120 | 100,134 | 283,360,000 (28,336) | 3.5 | no | 735.4 |
| 512 | 10,000 | hypothetical: published native / 9 (Orthus claim at 2^17, unverified at 10,000) | - | 294 | 110,417,000 | 515,354 | 8,245,664 (20,614,160) | 118,662,664 | 11,866 | 283,360,000 (28,336) | 0.4 | no | 733.64 |
calldata-only break-even fndsa512, proof 74,070 B: N >= 119
calldata-only break-even fndsa512, proof 109,000 B: N >= 175
fndsa512: at most 592 single verifies fit one 2^24 transaction
calldata-only break-even fndsa1024, proof 74,070 B: N >= 60
calldata-only break-even fndsa1024, proof 109,000 B: N >= 88
fndsa1024: at most 283 single verifies fit one 2^24 transaction

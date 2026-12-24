# RT-P10 summary

| Step | Offered /s | Served /s | Outcomes not ok | Exchange p99 ms | Opens in read | Daemon CPU ‰ | Tunnel CPU ‰ | Client busy max ‰ |
|---|---:|---:|---|---:|---:|---:|---:|---:|
| S 1/s | 1 | 1.00 | none | 4.609 | 0 | 2 | 1 | 3 |
| S 2/s | 2 | 2.00 | none | 3.235 | 0 | 3 | 2 | 2 |
| S 5/s | 5 | 5.00 | none | 3.158 | 0 | 7 | 6 | 1 |
| S 10/s | 10 | 10.00 | none | 2.872 | 0 | 13 | 10 | 4 |
| S 20/s | 20 | 20.00 | none | 2.694 | 0 | 24 | 20 | 7 |
| S 50/s | 50 | 50.00 | none | 2.478 | 0 | 55 | 47 | 15 |
| S 100/s | 100 | 100.00 | none | 2.353 | 0 | 102 | 91 | 11 |
| S 200/s | 200 | 200.00 | none | 6.325 | 1 | 186 | 310 | 86 |
| S 250/s | 250 | 250.00 | none | 5.189 | 0 | 220 | 297 | 84 |
| S 500/s | 500 | 499.98 | none | 4.940 | 2 | 382 | 746 | 143 |
| S 1000/s | 1000 | 999.95 | none | 4.237 | 0 | 601 | 838 | 208 |
| L 1/s | 1 | 1.00 | none | 6.034 | 0 | 3 | 2 | 3 |
| L 2/s | 2 | 2.00 | none | 4.686 | 0 | 6 | 3 | 2 |
| L 5/s | 5 | 5.00 | none | 4.337 | 0 | 13 | 7 | 4 |
| L 10/s | 10 | 10.00 | none | 4.225 | 0 | 24 | 12 | 6 |
| L 20/s | 20 | 20.00 | none | 3.784 | 0 | 44 | 20 | 4 |
| L 50/s | 50 | 50.00 | none | 3.675 | 0 | 102 | 52 | 11 |
| L 100/s | 100 | 100.00 | none | 5.813 | 0 | 190 | 103 | 32 |
| L 200/s | 200 | 200.00 | none | 6.915 | 0 | 337 | 267 | 83 |
| L 250/s | 250 | 249.98 | none | 6.458 | 0 | 402 | 329 | 134 |
| L 500/s | 500 | 499.95 | none | 6.067 | 0 | 688 | 768 | 140 |
| L 1000/s | 1000 | 999.95 | none | 4.501 | 0 | 1151 | 918 | 177 |
| S two keys 200/s | 200 | 199.98 | none | 6.514 | 0 | 187 | 143 / 139 | 95 |
| S two keys 500/s | 500 | 499.98 | none | 4.492 | 1 | 384 | 272 / 269 | 143 |
| L two keys 200/s | 200 | 200.00 | none | 7.465 | 0 | 338 | 141 / 142 | 108 |
| L two keys 500/s | 500 | 499.95 | none | 5.515 | 0 | 682 | 310 / 307 | 142 |

## Strangers

| Cap | N | Held min | Held median | RSS before kB | RSS max kB | Descriptors max | Descriptors read | Probe ok |
|---|---:|---:|---:|---:|---:|---:|---|---|
| default | 25 | 21 | 24 | 279532 | 280512 | 61 | 60 of 60 | 60 of 60 |
| default | 50 | 45 | 47 | 280384 | 280804 | 61 | 60 of 60 | 60 of 60 |
| raised | 100 | 92 | 97 | 280892 | 283068 | 125 | 60 of 60 | 60 of 60 |
| raised | 200 | 177 | 192 | 281828 | 285384 | 235 | 60 of 60 | 60 of 60 |
| raised | 25 | 20 | 24 | 279016 | 280472 | 59 | 60 of 60 | 60 of 60 |
| raised | 50 | 44 | 47 | 280456 | 281340 | 85 | 60 of 60 | 60 of 60 |

## Pass lines

Knees: S None, L None. One session open: 3.491 ms (the handshake's daemon p99 plus two round trips of 0.536 ms).

| Line | Arm | Verdict | Reading |
|---|---|---|---|
| 1 | S | PASS | at 500/s two keys serve 499.98/s, one key 499.98/s; client busy max 143‰ |
| 2 | S | PASS | at 250/s the wait's p99 is 2.225 ms against one session open, 3.491 ms |
| 3 | S | FAIL | sessions opened in the steady steps' read windows: S 1/s 0, S 2/s 0, S 5/s 0, S 10/s 0, S 20/s 0, S 50/s 0, S 100/s 0, S 200/s 1, S 250/s 0, S 500/s 2, S two keys 200/s 0, S two keys 500/s 1 |
| 4 | S | PASS | requests not ok at or below the knee: S 1/s 0, S 2/s 0, S 5/s 0, S 10/s 0, S 20/s 0, S 50/s 0, S 100/s 0, S 200/s 0, S 250/s 0, S 500/s 0, S two keys 200/s 0, S two keys 500/s 0, churn gap 10 s #1 0, churn gap 10 s #2 0, churn gap 10 s #3 0, churn gap 20 s #1 0, churn gap 20 s #2 0, churn gap 20 s #3 0, churn gap 29 s #1 0, churn gap 29 s #2 0, churn gap 29 s #3 0, churn gap 31 s #1 0, churn gap 31 s #2 0, churn gap 31 s #3 0, churn gap 45 s #1 0, churn gap 45 s #2 0, churn gap 45 s #3 0, churn gap 60 s #1 0, churn gap 60 s #2 0, churn gap 60 s #3 0 |
| 1 | L | PASS | at 500/s two keys serve 499.95/s, one key 499.95/s; client busy max 142‰ |
| 2 | L | PASS | at 250/s the wait's p99 is 2.276 ms against one session open, 3.491 ms |
| 3 | L | PASS | sessions opened in the steady steps' read windows: L 1/s 0, L 2/s 0, L 5/s 0, L 10/s 0, L 20/s 0, L 50/s 0, L 100/s 0, L 200/s 0, L 250/s 0, L 500/s 0, L two keys 200/s 0, L two keys 500/s 0 |
| 4 | L | PASS | requests not ok at or below the knee: L 1/s 0, L 2/s 0, L 5/s 0, L 10/s 0, L 20/s 0, L 50/s 0, L 100/s 0, L 200/s 0, L 250/s 0, L 500/s 0, L two keys 200/s 0, L two keys 500/s 0 |
| 3 | churn a | PASS | 18 closes, own idle 30.018 to 30.882 s; 0 under 30 s |
| 3 | churn b | PASS | 18 closes, own idle 30.018 to 30.882 s; 0 over 31.003 s; at most 1 silent past it at once; open at the 10 checks: 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 |
| 3 | churn cost | PASS | gap 10 s #1: idle 10.000 s, 0 opened, 0.0000% of a core; gap 10 s #2: idle 10.057 s, 0 opened, 0.0000% of a core; gap 10 s #3: idle 10.019 s, 0 opened, 0.0000% of a core; gap 20 s #1: idle 20.034 s, 0 opened, 0.0000% of a core; gap 20 s #2: idle 20.022 s, 0 opened, 0.0000% of a core; gap 20 s #3: idle 20.020 s, 1 opened, 0.0048% of a core; gap 29 s #1: idle 29.031 s, 0 opened, 0.0000% of a core; gap 29 s #2: idle 29.024 s, 0 opened, 0.0000% of a core; gap 29 s #3: idle 29.024 s, 0 opened, 0.0000% of a core; gap 31 s #1: idle 31.022 s, 0 opened, 0.0000% of a core; gap 31 s #2: idle 31.026 s, 1 opened, 0.0040% of a core; gap 31 s #3: idle 31.022 s, 0 opened, 0.0000% of a core; gap 45 s #1: idle 45.025 s, 3 opened, 0.0097% of a core; gap 45 s #2: idle 45.036 s, 3 opened, 0.0097% of a core; gap 45 s #3: idle 45.024 s, 2 opened, 0.0064% of a core; gap 60 s #1: idle 60.024 s, 3 opened, 0.0081% of a core; gap 60 s #2: idle 60.029 s, 2 opened, 0.0054% of a core; gap 60 s #3: idle 60.034 s, 2 opened, 0.0054% of a core |
| 4 | any | PASS | 0 session_cap at any rate |
| 5 | bursts | PASS | idle 16 #1: 0 reset or eof; idle 16 #2: 0 reset or eof; idle 16 #3: 0 reset or eof; idle 5 #1: 0 reset or eof; idle 5 #2: 0 reset or eof; idle 5 #3: 0 reset or eof; idle 8 #1: 0 reset or eof; idle 8 #2: 0 reset or eof; idle 8 #3: 0 reset or eof; warm 16 #1: 0 reset or eof; warm 16 #2: 0 reset or eof; warm 16 #3: 0 reset or eof; warm 5 #1: 0 reset or eof; warm 5 #2: 0 reset or eof; warm 5 #3: 0 reset or eof; warm 8 #1: 0 reset or eof; warm 8 #2: 0 reset or eof; warm 8 #3: 0 reset or eof |

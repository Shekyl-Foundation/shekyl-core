# RT-P10 summary

| Step | Offered /s | Served /s | Outcomes not ok | Exchange p99 ms | Opens in read | Daemon CPU ‰ | Tunnel CPU ‰ | Client busy max ‰ |
|---|---:|---:|---|---:|---:|---:|---:|---:|
| S 1/s | 1 | 1.00 | none | 5.983 | 0 | 2 | 2 | 666 |
| S 2/s | 2 | 2.00 | none | 3.386 | 0 | 4 | 3 | 69 |
| S 5/s | 5 | 5.00 | none | 3.124 | 0 | 7 | 6 | 69 |
| S 10/s | 10 | 10.00 | none | 3.005 | 0 | 13 | 12 | 458 |
| S 20/s | 20 | 20.00 | none | 2.819 | 0 | 24 | 23 | 68 |
| S 50/s | 50 | 50.00 | none | 2.684 | 3 | 55 | 50 | 782 |
| S 100/s | 100 | 100.00 | none | 5.151 | 0 | 100 | 102 | 92 |
| S 200/s | 200 | 200.00 | none | 6.669 | 0 | 181 | 248 | 912 |
| S 250/s | 250 | 250.00 | none | 2.344 | 0 | 216 | 219 | 142 |
| S 500/s | 500 | 499.98 | none | 3.866 | 0 | 376 | 425 | 193 |
| S 1000/s | 1000 | 999.97 | none | 3.404 | 0 | 606 | 701 | 709 |
| L 1/s | 1 | 1.00 | none | 6.789 | 0 | 4 | 2 | 815 |
| L 2/s | 2 | 2.00 | none | 5.117 | 0 | 6 | 3 | 71 |
| L 5/s | 5 | 5.00 | none | 4.512 | 0 | 13 | 8 | 81 |
| L 10/s | 10 | 10.00 | none | 4.311 | 0 | 24 | 13 | 73 |
| L 20/s | 20 | 20.00 | none | 4.107 | 0 | 45 | 24 | 70 |
| L 50/s | 50 | 50.00 | none | 4.034 | 2 | 102 | 57 | 935 |
| L 100/s | 100 | 100.00 | none | 7.846 | 0 | 190 | 111 | 114 |
| L 200/s | 200 | 200.00 | none | 7.464 | 0 | 335 | 307 | 805 |
| L 250/s | 250 | 249.98 | none | 6.305 | 0 | 403 | 260 | 165 |
| L 500/s | 500 | 499.98 | none | 5.022 | 0 | 678 | 454 | 155 |
| L 1000/s | 1000 | 999.97 | none | 169.532 | 0 | 1152 | 874 | 758 |
| S two keys 200/s | 200 | 200.00 | none | 9.047 | 0 | 180 | 95 / 94 | 667 |
| S two keys 500/s | 500 | 499.98 | none | 37.244 | 0 | 366 | 222 / 226 | 218 |
| L two keys 200/s | 200 | 200.00 | none | 17.479 | 0 | 333 | 111 / 112 | 159 |
| L two keys 500/s | 500 | 499.97 | none | 92.937 | 0 | 663 | 239 / 237 | 971 |

## Strangers

| Cap | N | Held min | Held median | RSS before kB | RSS max kB | Descriptors max | Descriptors read | Probe ok |
|---|---:|---:|---:|---:|---:|---:|---|---|
| default | 25 | 19 | 24 | 278904 | 280460 | 60 | 60 of 60 | 60 of 60 |
| default | 50 | 24 | 48 | 280352 | 280628 | 61 | 60 of 60 | 60 of 60 |
| raised | 100 | 81 | 97 | 281116 | 283108 | 135 | 60 of 60 | 60 of 60 |
| raised | 200 | 172 | 195 | 282348 | 285292 | 222 | 60 of 60 | 60 of 60 |
| raised | 25 | 20 | 24 | 278960 | 280660 | 59 | 60 of 60 | 60 of 60 |
| raised | 50 | 44 | 48 | 280596 | 281388 | 84 | 60 of 60 | 60 of 60 |

## Pass lines

Knees: S None, L None. One session open: 3.346 ms (the handshake's daemon p99 plus two round trips of 0.464 ms).

| Line | Arm | Verdict | Reading |
|---|---|---|---|
| 1 | S | PASS | at 500/s two keys serve 499.98/s, one key 499.98/s; client busy max 218‰ |
| 2 | S | PASS | at 250/s the wait's p99 is -0.528 ms against one session open, 3.346 ms |
| 3 | S | FAIL | sessions opened in the steady steps' read windows: S 1/s 0, S 2/s 0, S 5/s 0, S 10/s 0, S 20/s 0, S 50/s 3, S 100/s 0, S 200/s 0, S 250/s 0, S 500/s 0, S two keys 200/s 0, S two keys 500/s 0 |
| 4 | S | PASS | requests not ok at or below the knee: S 1/s 0, S 2/s 0, S 5/s 0, S 10/s 0, S 20/s 0, S 50/s 0, S 100/s 0, S 200/s 0, S 250/s 0, S 500/s 0, S two keys 200/s 0, S two keys 500/s 0, churn gap 10 s #1 0, churn gap 10 s #2 0, churn gap 10 s #3 0, churn gap 20 s #1 0, churn gap 20 s #2 0, churn gap 20 s #3 0, churn gap 29 s #1 0, churn gap 29 s #2 0, churn gap 29 s #3 0, churn gap 31 s #1 0, churn gap 31 s #2 0, churn gap 31 s #3 0, churn gap 45 s #1 0, churn gap 45 s #2 0, churn gap 45 s #3 0, churn gap 60 s #1 0, churn gap 60 s #2 0, churn gap 60 s #3 0 |
| 1 | L | NOT COUNTED | at 500/s two keys serve 499.97/s, one key 499.98/s; client busy max 971‰ |
| 2 | L | PASS | at 250/s the wait's p99 is 1.752 ms against one session open, 3.346 ms |
| 3 | L | FAIL | sessions opened in the steady steps' read windows: L 1/s 0, L 2/s 0, L 5/s 0, L 10/s 0, L 20/s 0, L 50/s 2, L 100/s 0, L 200/s 0, L 250/s 0, L 500/s 0, L two keys 200/s 0, L two keys 500/s 0 |
| 4 | L | PASS | requests not ok at or below the knee: L 1/s 0, L 2/s 0, L 5/s 0, L 10/s 0, L 20/s 0, L 50/s 0, L 100/s 0, L 200/s 0, L 250/s 0, L 500/s 0, L two keys 200/s 0, L two keys 500/s 0 |
| 3 | churn a | PASS | 30 closes, own idle 30.044 to 30.985 s; 0 under 30 s |
| 3 | churn b | PASS | 30 closes, own idle 30.044 to 30.985 s; 0 over 31.003 s; at most 1 silent past it at once; open at the 10 checks: 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 |
| 3 | churn cost | PASS | gap 10 s #1: idle 10.000 s, 0 opened, 0.0000% of a core; gap 10 s #2: idle 10.020 s, 0 opened, 0.0000% of a core; gap 10 s #3: idle 10.034 s, 0 opened, 0.0000% of a core; gap 20 s #1: idle 20.042 s, 0 opened, 0.0000% of a core; gap 20 s #2: idle 20.024 s, 0 opened, 0.0000% of a core; gap 20 s #3: idle 20.023 s, 0 opened, 0.0000% of a core; gap 29 s #1: idle 29.017 s, 0 opened, 0.0000% of a core; gap 29 s #2: idle 29.028 s, 1 opened, 0.0041% of a core; gap 29 s #3: idle 29.025 s, 1 opened, 0.0041% of a core; gap 31 s #1: idle 31.030 s, 3 opened, 0.0119% of a core; gap 31 s #2: idle 31.019 s, 3 opened, 0.0119% of a core; gap 31 s #3: idle 31.023 s, 3 opened, 0.0119% of a core; gap 45 s #1: idle 45.021 s, 2 opened, 0.0064% of a core; gap 45 s #2: idle 45.017 s, 2 opened, 0.0064% of a core; gap 45 s #3: idle 45.027 s, 3 opened, 0.0097% of a core; gap 60 s #1: idle 60.040 s, 3 opened, 0.0081% of a core; gap 60 s #2: idle 60.029 s, 3 opened, 0.0081% of a core; gap 60 s #3: idle 60.026 s, 3 opened, 0.0081% of a core |
| 4 | any | PASS | 0 session_cap at any rate |
| 5 | bursts | PASS | idle 16 #1: 0 reset or eof; idle 16 #2: 0 reset or eof; idle 16 #3: 0 reset or eof; idle 5 #1: 0 reset or eof; idle 5 #2: 0 reset or eof; idle 5 #3: 0 reset or eof; idle 8 #1: 0 reset or eof; idle 8 #2: 0 reset or eof; idle 8 #3: 0 reset or eof; warm 16 #1: 0 reset or eof; warm 16 #2: 0 reset or eof; warm 16 #3: 0 reset or eof; warm 5 #1: 0 reset or eof; warm 5 #2: 0 reset or eof; warm 5 #3: 0 reset or eof; warm 8 #1: 0 reset or eof; warm 8 #2: 0 reset or eof; warm 8 #3: 0 reset or eof |

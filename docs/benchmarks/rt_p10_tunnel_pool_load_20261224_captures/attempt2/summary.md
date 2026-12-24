# RT-P10 summary

| Step | Offered /s | Served /s | Outcomes not ok | Exchange p99 ms | Opens in read | Daemon CPU ‰ | Tunnel CPU ‰ | Client busy max ‰ |
|---|---:|---:|---|---:|---:|---:|---:|---:|
| S 1/s | 1 | 1.00 | none | 5.204 | 0 | 2 | 2 | 6 |
| S 2/s | 2 | 2.00 | none | 3.323 | 0 | 4 | 3 | 4 |
| S 5/s | 5 | 5.00 | none | 3.161 | 0 | 7 | 6 | 3 |
| S 10/s | 10 | 10.00 | none | 3.082 | 0 | 13 | 12 | 6 |
| S 20/s | 20 | 20.00 | none | 2.930 | 0 | 24 | 21 | 9 |
| S 50/s | 50 | 50.00 | none | 2.624 | 1 | 55 | 46 | 11 |
| S 100/s | 100 | 100.00 | none | 3.686 | 2 | 101 | 93 | 35 |
| S 200/s | 200 | 200.00 | none | 5.560 | 0 | 183 | 245 | 68 |
| S 250/s | 250 | 250.00 | none | 6.154 | 0 | 218 | 252 | 113 |
| S 500/s | 500 | 499.98 | none | 3.439 | 0 | 375 | 435 | 103 |
| S 1000/s | 1000 | 999.97 | none | 5.203 | 0 | 606 | 694 | 131 |
| L 1/s | 1 | 1.00 | none | 5.361 | 0 | 4 | 2 | 4 |
| L 2/s | 2 | 2.00 | none | 4.909 | 0 | 6 | 3 | 2 |
| L 5/s | 5 | 5.00 | none | 4.504 | 0 | 13 | 7 | 2 |
| L 10/s | 10 | 10.00 | none | 4.252 | 0 | 24 | 12 | 6 |
| L 20/s | 20 | 20.00 | none | 4.166 | 0 | 36 | 22 | 7 |
| L 50/s | 50 | 50.00 | none | 3.739 | 0 | 103 | 52 | 12 |
| L 100/s | 100 | 100.00 | none | 8.781 | 2 | 192 | 115 | 53 |
| L 200/s | 200 | 200.00 | none | 5.734 | 0 | 338 | 212 | 56 |
| L 250/s | 250 | 249.98 | none | 4.628 | 0 | 402 | 257 | 60 |
| L 500/s | 500 | 499.98 | none | 9.340 | 0 | 682 | 502 | 170 |
| L 1000/s | 1000 | 999.93 | none | 20.491 | 0 | 1152 | 830 | 152 |
| S two keys 200/s | 200 | 200.00 | none | 4.989 | 0 | 183 | 95 / 97 | 71 |
| S two keys 500/s | 500 | 499.98 | none | 3.308 | 0 | 382 | 226 / 223 | 110 |
| L two keys 200/s | 200 | 200.00 | none | 6.095 | 0 | 338 | 108 / 110 | 68 |
| L two keys 500/s | 500 | 499.97 | none | 5.811 | 0 | 683 | 283 / 284 | 139 |

## Strangers

| Cap | N | Held min | Held median | RSS before kB | RSS max kB | Descriptors max | Descriptors read | Probe ok |
|---|---:|---:|---:|---:|---:|---:|---|---|
| default | 25 | 21 | 24 | 278904 | 280568 | 59 | 60 of 60 | 60 of 60 |
| default | 50 | 46 | 48 | 280444 | 280608 | 61 | 60 of 60 | 60 of 60 |
| raised | 100 | 95 | 98 | 280888 | 282360 | 132 | 60 of 60 | 60 of 60 |
| raised | 200 | 192 | 198 | 281484 | 286312 | 209 | 60 of 60 | 60 of 60 |
| raised | 25 | 21 | 24 | 278892 | 280580 | 59 | 60 of 60 | 60 of 60 |
| raised | 50 | 45 | 48 | 280384 | 281240 | 84 | 60 of 60 | 60 of 60 |

## Pass lines

Knees: S None, L None. One session open: 3.404 ms (the handshake's daemon p99 plus two round trips of 0.493 ms).

| Line | Arm | Verdict | Reading |
|---|---|---|---|
| 1 | S | PASS | at 500/s two keys serve 499.98/s, one key 499.98/s; client busy max 110‰ |
| 2 | S | PASS | at 250/s the wait's p99 is 3.185 ms against one session open, 3.404 ms |
| 3 | S | FAIL | sessions opened in the steady steps' read windows: S 1/s 0, S 2/s 0, S 5/s 0, S 10/s 0, S 20/s 0, S 50/s 1, S 100/s 2, S 200/s 0, S 250/s 0, S 500/s 0, S two keys 200/s 0, S two keys 500/s 0 |
| 4 | S | PASS | requests not ok at or below the knee: S 1/s 0, S 2/s 0, S 5/s 0, S 10/s 0, S 20/s 0, S 50/s 0, S 100/s 0, S 200/s 0, S 250/s 0, S 500/s 0, S two keys 200/s 0, S two keys 500/s 0, churn gap 10 s #1 0, churn gap 10 s #2 0, churn gap 10 s #3 0, churn gap 20 s #1 0, churn gap 20 s #2 0, churn gap 20 s #3 0, churn gap 29 s #1 0, churn gap 29 s #2 0, churn gap 29 s #3 0, churn gap 31 s #1 0, churn gap 31 s #2 0, churn gap 31 s #3 0, churn gap 45 s #1 0, churn gap 45 s #2 0, churn gap 45 s #3 0, churn gap 60 s #1 0, churn gap 60 s #2 0, churn gap 60 s #3 0 |
| 1 | L | PASS | at 500/s two keys serve 499.97/s, one key 499.98/s; client busy max 170‰ |
| 2 | L | PASS | at 250/s the wait's p99 is -0.005 ms against one session open, 3.404 ms |
| 3 | L | FAIL | sessions opened in the steady steps' read windows: L 1/s 0, L 2/s 0, L 5/s 0, L 10/s 0, L 20/s 0, L 50/s 0, L 100/s 2, L 200/s 0, L 250/s 0, L 500/s 0, L two keys 200/s 0, L two keys 500/s 0 |
| 4 | L | PASS | requests not ok at or below the knee: L 1/s 0, L 2/s 0, L 5/s 0, L 10/s 0, L 20/s 0, L 50/s 0, L 100/s 0, L 200/s 0, L 250/s 0, L 500/s 0, L two keys 200/s 0, L two keys 500/s 0 |
| 3 | churn a | PASS | 35 closes, own idle 30.005 to 30.999 s; 0 under 30 s |
| 3 | churn b | PASS | 35 closes, own idle 30.005 to 30.999 s; 0 over 31.003 s; at most 1 silent past it at once; open at the 10 checks: 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 |
| 3 | churn cost | PASS | gap 10 s #1: idle 10.000 s, 0 opened, 0.0000% of a core; gap 10 s #2: idle 10.028 s, 0 opened, 0.0000% of a core; gap 10 s #3: idle 10.021 s, 0 opened, 0.0000% of a core; gap 20 s #1: idle 20.022 s, 1 opened, 0.0048% of a core; gap 20 s #2: idle 20.022 s, 0 opened, 0.0000% of a core; gap 20 s #3: idle 20.024 s, 0 opened, 0.0000% of a core; gap 29 s #1: idle 29.021 s, 2 opened, 0.0082% of a core; gap 29 s #2: idle 29.029 s, 2 opened, 0.0082% of a core; gap 29 s #3: idle 29.034 s, 2 opened, 0.0082% of a core; gap 31 s #1: idle 31.026 s, 3 opened, 0.0119% of a core; gap 31 s #2: idle 31.041 s, 3 opened, 0.0119% of a core; gap 31 s #3: idle 31.041 s, 3 opened, 0.0119% of a core; gap 45 s #1: idle 45.031 s, 2 opened, 0.0064% of a core; gap 45 s #2: idle 45.034 s, 2 opened, 0.0064% of a core; gap 45 s #3: idle 45.034 s, 3 opened, 0.0097% of a core; gap 60 s #1: idle 60.025 s, 3 opened, 0.0081% of a core; gap 60 s #2: idle 60.022 s, 3 opened, 0.0081% of a core; gap 60 s #3: idle 60.029 s, 3 opened, 0.0081% of a core |
| 4 | any | PASS | 0 session_cap at any rate |
| 5 | bursts | PASS | idle 16 #1: 0 reset or eof; idle 16 #2: 0 reset or eof; idle 16 #3: 0 reset or eof; idle 5 #1: 0 reset or eof; idle 5 #2: 0 reset or eof; idle 5 #3: 0 reset or eof; idle 8 #1: 0 reset or eof; idle 8 #2: 0 reset or eof; idle 8 #3: 0 reset or eof; warm 16 #1: 0 reset or eof; warm 16 #2: 0 reset or eof; warm 16 #3: 0 reset or eof; warm 5 #1: 0 reset or eof; warm 5 #2: 0 reset or eof; warm 5 #3: 0 reset or eof; warm 8 #1: 0 reset or eof; warm 8 #2: 0 reset or eof; warm 8 #3: 0 reset or eof |

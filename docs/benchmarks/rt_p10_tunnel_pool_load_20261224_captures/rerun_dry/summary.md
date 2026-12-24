# RT-P10 dry run summary

| Step | Offered /s | Served /s | Outcomes not ok | Exchange p99 ms | Opens in read | Daemon CPU ‰ | Tunnel CPU ‰ | Client busy max ‰ |
|---|---:|---:|---|---:|---:|---:|---:|---:|
| S 1/s | 1 | 1.00 | none | 5.203 | 0 | 2 | 2 | 2 |
| S 2/s | 2 | 2.00 | none | 3.176 | 0 | 3 | 3 | 1 |

## Strangers

| Cap | N | Held min | Held median | RSS before kB | RSS max kB | Descriptors max | Descriptors read | Probe ok |
|---|---:|---:|---:|---:|---:|---:|---|---|
| default | 25 | 21 | 23 | 279932 | 280392 | 59 | 15 of 15 | 15 of 15 |

## Dry run

| Line | Arm | Verdict | Reading |
|---|---|---|---|
| 4 | any | PASS | 0 session_cap at any rate |
| 5 | bursts | PASS | idle 5 #1: 0 reset or eof |
| 3 | extras a | PASS | 3 closes, own idle 30.267 to 30.269 s; 0 under 30 s |
| 3 | extras b | PASS | 3 closes, own idle 30.267 to 30.269 s; 0 over 31.001 s; at most 1 silent past it at once; open at the 1 checks: 1 |

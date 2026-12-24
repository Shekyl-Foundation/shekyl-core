# The load driver against a stub that answers at once: how far behind its schedule it calls connect

On the client host, 2026-12-24. Read windows only. Lateness is connect_call_ns less scheduled_ns.

## The driver at 531dbe7b40 (rows written on a runtime thread), 100 requests a second, 100 s

| Rows go to | Trial | Requests | p99 ms | Max ms | Over 20 ms |
|---|---:|---:|---:|---:|---:|
| the disk | 1 | 10,000 | 1.99 | 121.8 | 23 |
| the disk | 2 | 10,000 | 1.72 | 20.2 | 1 |
| the disk | 3 | 10,000 | 1.72 | 48.7 | 3 |
| the disk | 4 | 10,000 | 1.49 | 39.4 | 2 |
| memory (`/dev/shm`) | 1 | 10,000 | 2.65 | 4.1 | 0 |
| memory (`/dev/shm`) | 2 | 10,000 | 1.43 | 3.1 | 0 |
| memory (`/dev/shm`) | 3 | 10,000 | 2.11 | 3.7 | 0 |
| memory (`/dev/shm`) | 4 | 10,000 | 2.03 | 3.6 | 0 |

## The driver with its rows written on a thread of their own, rows to the disk, 60 s

| Rate /s | Trial | Requests | p99 ms | Max ms | Over 20 ms |
|---:|---:|---:|---:|---:|---:|
| 50 | 1 | 3,000 | 2.25 | 3.0 | 0 |
| 50 | 2 | 3,000 | 2.15 | 2.9 | 0 |
| 50 | 3 | 3,000 | 1.31 | 2.2 | 0 |
| 100 | 1 | 6,000 | 2.00 | 3.7 | 0 |
| 100 | 2 | 6,000 | 1.32 | 2.1 | 0 |
| 100 | 3 | 6,000 | 1.98 | 2.7 | 0 |
| 250 | 1 | 15,000 | 2.90 | 4.1 | 0 |
| 250 | 2 | 15,000 | 1.98 | 3.1 | 0 |
| 250 | 3 | 15,000 | 2.79 | 4.7 | 0 |
| 500 | 1 | 30,000 | 2.68 | 4.3 | 0 |
| 500 | 2 | 30,000 | 2.42 | 4.8 | 0 |
| 500 | 3 | 30,000 | 2.45 | 3.9 | 0 |
| 1000 | 1 | 60,000 | 1.44 | 3.0 | 0 |
| 1000 | 2 | 60,000 | 1.56 | 4.0 | 0 |
| 1000 | 3 | 60,000 | 1.36 | 3.2 | 0 |

342,000 requests; the most, 4.8 ms.

# pill.link relay benchmark

Commit `e83115cc78779da947e797e0ca1897550471072d` · 2026-12-29T15:46:43.511Z · full · 4 × AMD EPYC · 7.8 GiB · node v24.23.0

RTT is device to hub and back, half on each leg. What each number means: [README](../README.md).

Each number is the middle one of 5 rounds; a range is the lowest and highest round.

## Cloudflare relay (workerd)

### 0 ms

| Metric | Unit | p50 | p50 range | p95 | p99 | p99 range | n | Notes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `connect.cold.ws_open` | ms | 16.8 | 7.98 – 23.54 | 18.8 | 18.89 | 14.1 – 74.24 | 25 |  |
| `connect.cold.plk2_handshake` | ms | 2.91 | 2.11 – 5.07 | 3.17 | 3.25 | 2.68 – 10.83 | 25 |  |
| `connect.cold.first_app_byte` | ms | 23.97 | 12.61 – 33.92 | 24.64 | 24.66 | 17.2 – 89.35 | 25 |  |
| `connect.warm.ws_open` | ms | 6.23 | 4.18 – 8.24 | 11.74 | 13.16 | 6.89 – 27.27 | 100 |  |
| `connect.warm.plk2_handshake` | ms | 2.5 | 1.73 – 3.22 | 3.89 | 3.9 | 2.93 – 9.52 | 100 |  |
| `connect.warm.first_app_byte` | ms | 10.46 | 7.27 – 14.9 | 19.69 | 22.31 | 10.63 – 38.03 | 100 |  |
| `interactive.idle` | ms | 3.01 | 1.98 – 3.69 | 7.16 | 23.23 | 19 – 135.33 | 3,000 |  |
| `interactive.under_download` | ms | 151.58 | 143.9 – 182.8 | 285.57 | 338.42 | 306.03 – 431.65 | 3,000 | load_MBps 32.44 · p99_over_idle 13.17 |
| `interactive.under_upload` | ms | 5.49 | 2.93 – 6.44 | 25.62 | 43.01 | 21.18 – 62.5 | 3,000 | load_MBps 148.25 · p99_over_idle 0.91 |
| `bulk.download` | MB/s | 30.9 | 26.41 – 38.44 | 34.56 | 34.96 | 28.37 – 41.48 | 35 | fragment 524,288 · first_transfer_MBps 30.65 · sustained_MBps 33.7 |
| `bulk.upload` | MB/s | 150.4 | 86.83 – 221.85 | 181.75 | 189.22 | 100.15 – 267.89 | 35 | fragment 524,288 · first_transfer_MBps 124.62 · sustained_MBps 187.83 |
| `hop.direct.rtt` | ms | 0.64 | 0.343 – 0.823 | 2.856 | 6.37 | 6.159 – 14.656 | 7,500 | no relay: what the two ends cost |
| `hop.direct.frames_per_s` | frames/s | 32,994 | 27,614 – 42,966 | – | – | – | 5 | no relay: the most this harness can ask for |
| `hop.1_tunnels.overhead` | ms | 1.743 | 0.873 – 2.315 | – | 14.725 | 4.02 – 117.845 | 7,500 |  |
| `hop.1_tunnels.frames_per_s` | frames/s | 5,214 | 4,058 – 9,738 | – | – | – | 5 |  |
| `hop.10_tunnels.overhead` | ms | 1.719 | 0.821 – 2.612 | – | 92.164 | 8.115 – 103.587 | 7,500 |  |
| `hop.10_tunnels.frames_per_s` | frames/s | 5,817 | 5,722 – 10,809 | – | – | – | 5 |  |
| `hop.50_tunnels.overhead` | ms | 1.556 | 0.999 – 2.583 | – | 33.08 | 13.648 – 40.259 | 7,500 |  |
| `hop.50_tunnels.frames_per_s` | frames/s | 7,195 | 5,744 – 9,654 | – | – | – | 5 |  |

### 80 ms

| Metric | Unit | p50 | p50 range | p95 | p99 | p99 range | n | Notes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `connect.cold.ws_open` | ms | 134.73 | 133.07 – 156.32 | 142.78 | 143.47 | 135.68 – 232.56 | 25 |  |
| `connect.cold.plk2_handshake` | ms | 87.56 | 86.66 – 97.67 | 90.44 | 90.59 | 88.12 – 101.89 | 25 |  |
| `connect.cold.first_app_byte` | ms | 311.64 | 306.89 – 355.45 | 352.2 | 356.33 | 308.89 – 404.25 | 25 |  |
| `connect.warm.ws_open` | ms | 130.03 | 128.34 – 133.5 | 154.29 | 166.56 | 139.92 – 173.04 | 100 |  |
| `connect.warm.plk2_handshake` | ms | 88.39 | 86.93 – 92.22 | 98.46 | 107.53 | 102.63 – 141.9 | 100 |  |
| `connect.warm.first_app_byte` | ms | 306.92 | 301.54 – 318.83 | 352.66 | 368.15 | 361.02 – 414.32 | 100 |  |
| `interactive.idle` | ms | 86.18 | 84.83 – 89.82 | 95.38 | 132.99 | 100.68 – 172.76 | 3,000 |  |
| `interactive.under_download` | ms | 233.16 | 209.81 – 287.12 | 375.02 | 445.2 | 385.16 – 541.18 | 3,000 | load_MBps 24.91 · p99_over_idle 3.58 |
| `interactive.under_upload` | ms | 89.37 | 85.54 – 95.17 | 114.92 | 202.43 | 148.74 – 224.87 | 3,000 | load_MBps 46.22 · p99_over_idle 1.42 |
| `bulk.download` | MB/s | 26.36 | 22.57 – 27.75 | 27.61 | 27.69 | 24.19 – 29.12 | 35 | fragment 524,288 · first_transfer_MBps 24.27 · sustained_MBps 35.33 |
| `bulk.upload` | MB/s | 49.08 | 34.18 – 51.19 | 52 | 52.25 | 46.17 – 53.71 | 35 | fragment 524,288 · first_transfer_MBps 47.73 · sustained_MBps 81.24 |

### 250 ms

| Metric | Unit | p50 | p50 range | p95 | p99 | p99 range | n | Notes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `connect.cold.ws_open` | ms | 391.43 | 386.79 – 398.21 | 395.91 | 396.58 | 387.93 – 518.78 | 25 |  |
| `connect.cold.plk2_handshake` | ms | 257.09 | 256.71 – 259.2 | 260.79 | 261.05 | 258.32 – 268.21 | 25 |  |
| `connect.cold.first_app_byte` | ms | 908.42 | 900.45 – 915.4 | 913.25 | 913.34 | 909.92 – 1,033.97 | 25 |  |
| `connect.warm.ws_open` | ms | 383.81 | 382.99 – 387.12 | 394.08 | 452.91 | 393.67 – 856.66 | 100 |  |
| `connect.warm.plk2_handshake` | ms | 257.92 | 257.56 – 258.95 | 261.73 | 268.22 | 260.22 – 275.68 | 100 |  |
| `connect.warm.first_app_byte` | ms | 900.12 | 898.76 – 905.45 | 935.94 | 979.21 | 920.06 – 1,377.34 | 100 |  |
| `interactive.idle` | ms | 255.6 | 255.11 – 257.88 | 276.25 | 320.36 | 278.19 – 399.82 | 3,000 |  |
| `interactive.under_download` | ms | 354.22 | 325.48 – 358.62 | 532.73 | 597.44 | 527.1 – 658.38 | 3,000 | load_MBps 17.83 · p99_over_idle 1.65 |
| `interactive.under_upload` | ms | 257.06 | 255.37 – 257.88 | 300.51 | 347.99 | 287.61 – 405.79 | 3,000 | load_MBps 18.05 · p99_over_idle 1.03 |
| `bulk.download` | MB/s | 18.69 | 17.58 – 19.5 | 19.05 | 19.14 | 18.66 – 20.14 | 35 | fragment 524,288 · first_transfer_MBps 12.6 · sustained_MBps 36.75 |
| `bulk.upload` | MB/s | 18.82 | 18.63 – 19.13 | 19.56 | 19.62 | 19.12 – 19.74 | 35 | fragment 524,288 · first_transfer_MBps 18.82 · sustained_MBps 34.21 |

## Self-hosted relay (Rust)

### 0 ms

| Metric | Unit | p50 | p50 range | p95 | p99 | p99 range | n | Notes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `connect.cold.ws_open` | ms | 2.78 | 1.67 – 6.3 | 3.27 | 3.36 | 1.95 – 9.21 | 25 |  |
| `connect.cold.plk2_handshake` | ms | 2.1 | 1.55 – 4.95 | 2.57 | 2.72 | 2.32 – 5.53 | 25 |  |
| `connect.cold.first_app_byte` | ms | 4.99 | 4.17 – 12.95 | 6.46 | 6.61 | 4.79 – 20.05 | 25 |  |
| `connect.warm.ws_open` | ms | 1.83 | 1.11 – 2.19 | 2.9 | 3.3 | 2.9 – 15.95 | 100 |  |
| `connect.warm.plk2_handshake` | ms | 2.01 | 1.87 – 2.18 | 3.02 | 3.16 | 2.87 – 3.97 | 100 |  |
| `connect.warm.first_app_byte` | ms | 4.81 | 4.11 – 6.48 | 6.75 | 7.48 | 5.94 – 19.87 | 100 |  |
| `interactive.idle` | ms | 1.31 | 1.03 – 1.58 | 3.53 | 20.09 | 3.94 – 26.7 | 3,000 |  |
| `interactive.under_download` | ms | 1.01 | 0.8 – 1.35 | 4.49 | 12.46 | 8.07 – 60.19 | 3,000 | load_MBps 84.44 · p99_over_idle 0.79 |
| `interactive.under_upload` | ms | 1 | 0.9 – 1.37 | 4.57 | 13.65 | 9.53 – 45.35 | 3,000 | load_MBps 83.3 · p99_over_idle 2.18 |
| `bulk.download` | MB/s | 78.43 | 64.44 – 112.54 | 96.34 | 100.02 | 84.51 – 136.25 | 35 | fragment 16,384 · first_transfer_MBps 88.85 · sustained_MBps 79.67 |
| `bulk.upload` | MB/s | 81.83 | 70.14 – 107.51 | 89.17 | 89.74 | 79.63 – 140.33 | 35 | fragment 16,384 · first_transfer_MBps 78.89 · sustained_MBps 85.88 |
| `hop.direct.rtt` | ms | 0.548 | 0.508 – 0.607 | 1.834 | 5.201 | 2.651 – 23.328 | 7,500 | no relay: what the two ends cost |
| `hop.direct.frames_per_s` | frames/s | 31,594 | 27,547 – 38,586 | – | – | – | 5 | no relay: the most this harness can ask for |
| `hop.1_tunnels.overhead` | ms | 0.512 | 0.325 – 0.667 | – | 13.594 | 2.177 – 24.458 | 7,500 |  |
| `hop.1_tunnels.frames_per_s` | frames/s | 33,870 | 26,053 – 39,354 | – | – | – | 5 |  |
| `hop.10_tunnels.overhead` | ms | 0.382 | 0.209 – 0.697 | – | 2.451 | 0 – 67.546 | 7,500 |  |
| `hop.10_tunnels.frames_per_s` | frames/s | 32,367 | 27,937 – 34,043 | – | – | – | 5 |  |
| `hop.50_tunnels.overhead` | ms | 0.479 | 0.308 – 0.762 | – | 7.468 | -9.007 – 18.486 | 7,500 |  |
| `hop.50_tunnels.frames_per_s` | frames/s | 24,494 | 22,631 – 25,998 | – | – | – | 5 |  |

### 80 ms

| Metric | Unit | p50 | p50 range | p95 | p99 | p99 range | n | Notes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `connect.cold.ws_open` | ms | 124.8 | 124.22 – 125.48 | 126.43 | 126.84 | 125.64 – 154.41 | 25 |  |
| `connect.cold.plk2_handshake` | ms | 86.45 | 86.14 – 87.06 | 90.96 | 91.5 | 87.95 – 157.08 | 25 |  |
| `connect.cold.first_app_byte` | ms | 298.24 | 295.42 – 299.18 | 323.08 | 327.67 | 299.52 – 418.87 | 25 |  |
| `connect.warm.ws_open` | ms | 124.46 | 123.98 – 126.01 | 130.81 | 136.29 | 126.2 – 175.92 | 100 |  |
| `connect.warm.plk2_handshake` | ms | 86.52 | 85.58 – 88.57 | 95.85 | 125.72 | 98.1 – 166.42 | 100 |  |
| `connect.warm.first_app_byte` | ms | 297.27 | 294.16 – 302.63 | 329.67 | 352.97 | 347.41 – 451.86 | 100 |  |
| `interactive.idle` | ms | 84.5 | 84.06 – 85.12 | 88.63 | 107.23 | 86.17 – 141.42 | 3,000 |  |
| `interactive.under_download` | ms | 84.69 | 84.22 – 85.23 | 103.47 | 126.81 | 114.61 – 204.32 | 3,000 | load_MBps 1.12 · p99_over_idle 1.18 |
| `interactive.under_upload` | ms | 84.48 | 84 – 85.33 | 100.15 | 116.75 | 105.47 – 136.85 | 3,000 | load_MBps 1.13 · p99_over_idle 1.2 |
| `bulk.download` | MB/s | 1.13 | 1.11 – 1.15 | 1.13 | 1.14 | 1.12 – 1.16 | 35 | fragment 16,384 · first_transfer_MBps 1.12 · sustained_MBps 1.14 |
| `bulk.upload` | MB/s | 1.13 | 1.12 – 1.15 | 1.14 | 1.14 | 1.13 – 1.15 | 35 | fragment 16,384 · first_transfer_MBps 1.13 · sustained_MBps 1.14 |

### 250 ms

| Metric | Unit | p50 | p50 range | p95 | p99 | p99 range | n | Notes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `connect.cold.ws_open` | ms | 378.98 | 378.72 – 380.97 | 379.62 | 379.74 | 379.1 – 385.69 | 25 |  |
| `connect.cold.plk2_handshake` | ms | 254.89 | 254.02 – 258.83 | 256.83 | 256.97 | 255.74 – 265.16 | 25 |  |
| `connect.cold.first_app_byte` | ms | 889.15 | 886.88 – 901.26 | 908.88 | 912.53 | 891.67 – 1,026.79 | 25 |  |
| `connect.warm.ws_open` | ms | 379.02 | 378.94 – 380.05 | 384.55 | 394.12 | 380.88 – 411.42 | 100 |  |
| `connect.warm.plk2_handshake` | ms | 256.29 | 255.9 – 258.33 | 261.87 | 263.23 | 257.94 – 301.63 | 100 |  |
| `connect.warm.first_app_byte` | ms | 891.23 | 890.46 – 895.47 | 911.83 | 914.95 | 893.58 – 948.6 | 100 |  |
| `interactive.idle` | ms | 254.38 | 253.53 – 256.67 | 268.38 | 295.03 | 261.79 – 351.32 | 3,000 |  |
| `interactive.under_download` | ms | 254.08 | 253.49 – 256.72 | 262.5 | 279.62 | 268.17 – 303.46 | 3,000 | load_MBps 0.38 · p99_over_idle 0.95 |
| `interactive.under_upload` | ms | 254.14 | 253.57 – 256.86 | 277.04 | 285.75 | 260.22 – 343.14 | 3,000 | load_MBps 0.38 · p99_over_idle 0.99 |
| `bulk.download` | MB/s | 0.38 | 0.38 – 0.38 | 0.38 | 0.38 | 0.38 – 0.38 | 35 | fragment 16,384 · first_transfer_MBps 0.38 · sustained_MBps 0.38 |
| `bulk.upload` | MB/s | 0.38 | 0.38 – 0.38 | 0.38 | 0.38 | 0.38 – 0.38 | 35 | fragment 16,384 · first_transfer_MBps 0.38 · sustained_MBps 0.38 |

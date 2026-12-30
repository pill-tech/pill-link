# pill.link relay benchmark

Commit `e83115cc78779da947e797e0ca1897550471072d` · 2026-12-29T15:46:45.723Z · full · 4 × AMD EPYC · 7.8 GiB · node v24.23.0

RTT is device to hub and back, half on each leg. What each number means: [README](../README.md).

Each number is the middle one of 5 rounds; a range is the lowest and highest round.

## Cloudflare relay (workerd)

### 0 ms

| Metric | Unit | p50 | p50 range | p95 | p99 | p99 range | n | Notes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `connect.cold.ws_open` | ms | 16.52 | 10.05 – 26.46 | 18.17 | 18.45 | 12.14 – 44.77 | 25 |  |
| `connect.cold.plk2_handshake` | ms | 3.04 | 2.21 – 5.84 | 4.49 | 4.71 | 2.41 – 15.5 | 25 |  |
| `connect.cold.first_app_byte` | ms | 23.69 | 14.56 – 36.34 | 24.3 | 24.41 | 15.85 – 53.83 | 25 |  |
| `connect.warm.ws_open` | ms | 8.47 | 4.01 – 9.25 | 12.44 | 18.53 | 8.2 – 29.16 | 100 |  |
| `connect.warm.plk2_handshake` | ms | 3.29 | 1.74 – 3.71 | 6.32 | 7.05 | 3.51 – 9.54 | 100 |  |
| `connect.warm.first_app_byte` | ms | 15.16 | 7.37 – 16.71 | 25.05 | 27.17 | 17.8 – 41.27 | 100 |  |
| `interactive.idle` | ms | 3.11 | 1.91 – 3.54 | 9 | 86.99 | 10.27 – 141.77 | 3,000 |  |
| `interactive.under_download` | ms | 164.46 | 134.73 – 184.28 | 297.63 | 349.21 | 276.3 – 438.26 | 3,000 | load_MBps 31.79 · p99_over_idle 5.04 |
| `interactive.under_upload` | ms | 6.03 | 3.24 – 7.39 | 29.81 | 138.2 | 40.61 – 159.01 | 3,000 | load_MBps 142.46 · p99_over_idle 1.75 |
| `bulk.download` | MB/s | 31.42 | 28.56 – 40.18 | 34.22 | 34.39 | 31.14 – 40.66 | 35 | fragment 524,288 · first_transfer_MBps 27.85 · sustained_MBps 34.77 |
| `bulk.upload` | MB/s | 139.27 | 88.12 – 229.14 | 184.41 | 191.91 | 129.28 – 292.09 | 35 | fragment 524,288 · first_transfer_MBps 135.99 · sustained_MBps 177.8 |
| `hop.direct.rtt` | ms | 0.681 | 0.338 – 0.8 | 2.794 | 7.166 | 2.054 – 33.209 | 7,500 | no relay: what the two ends cost |
| `hop.direct.frames_per_s` | frames/s | 32,186 | 28,838 – 43,948 | – | – | – | 5 | no relay: the most this harness can ask for |
| `hop.1_tunnels.overhead` | ms | 1.8 | 0.956 – 2.316 | – | 93.301 | 27.857 – 196.759 | 7,500 |  |
| `hop.1_tunnels.frames_per_s` | frames/s | 5,256 | 3,773 – 9,019 | – | – | – | 5 |  |
| `hop.10_tunnels.overhead` | ms | 1.901 | 0.909 – 2.405 | – | 51.312 | 4.411 – 89.784 | 7,500 |  |
| `hop.10_tunnels.frames_per_s` | frames/s | 6,206 | 5,774 – 10,672 | – | – | – | 5 |  |
| `hop.50_tunnels.overhead` | ms | 1.535 | 0.844 – 2.598 | – | 16.823 | 4.656 – 70.1 | 7,500 |  |
| `hop.50_tunnels.frames_per_s` | frames/s | 7,723 | 5,544 – 9,733 | – | – | – | 5 |  |

### 80 ms

| Metric | Unit | p50 | p50 range | p95 | p99 | p99 range | n | Notes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `connect.cold.ws_open` | ms | 135 | 133.46 – 169.71 | 139.72 | 140.36 | 133.96 – 184.51 | 25 |  |
| `connect.cold.plk2_handshake` | ms | 87.62 | 86.85 – 94.29 | 91.98 | 92.29 | 87.38 – 110.07 | 25 |  |
| `connect.cold.first_app_byte` | ms | 310.88 | 306.5 – 354.74 | 318.22 | 319.02 | 307.35 – 389.13 | 25 |  |
| `connect.warm.ws_open` | ms | 129.7 | 128 – 134.78 | 149.06 | 164.5 | 136.94 – 167.12 | 100 |  |
| `connect.warm.plk2_handshake` | ms | 87.97 | 86.84 – 94.18 | 95.93 | 98.14 | 95.06 – 158.23 | 100 |  |
| `connect.warm.first_app_byte` | ms | 305.13 | 301.67 – 325.14 | 344.71 | 351.81 | 336.67 – 412.57 | 100 |  |
| `interactive.idle` | ms | 86.11 | 84.83 – 89.93 | 94.42 | 140.39 | 101.05 – 232.02 | 3,000 |  |
| `interactive.under_download` | ms | 240.8 | 208.98 – 268.6 | 398.81 | 506.86 | 360.27 – 592.07 | 3,000 | load_MBps 23.97 · p99_over_idle 3.75 |
| `interactive.under_upload` | ms | 89.57 | 85.75 – 100.7 | 120 | 212.73 | 104.13 – 358.1 | 3,000 | load_MBps 45.71 · p99_over_idle 1.46 |
| `bulk.download` | MB/s | 26.56 | 21.75 – 28.8 | 28.37 | 28.4 | 23.24 – 29.41 | 35 | fragment 524,288 · first_transfer_MBps 23.47 · sustained_MBps 35.99 |
| `bulk.upload` | MB/s | 48.34 | 42.19 – 51.98 | 51.19 | 51.31 | 44.93 – 53.81 | 35 | fragment 524,288 · first_transfer_MBps 46.89 · sustained_MBps 79.7 |

### 250 ms

| Metric | Unit | p50 | p50 range | p95 | p99 | p99 range | n | Notes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `connect.cold.ws_open` | ms | 392.41 | 388.05 – 401.46 | 397.07 | 397.86 | 388.89 – 501.67 | 25 |  |
| `connect.cold.plk2_handshake` | ms | 257.42 | 256.78 – 259.46 | 263.23 | 263.93 | 258.78 – 278.16 | 25 |  |
| `connect.cold.first_app_byte` | ms | 907.38 | 901.76 – 917.44 | 923.57 | 926.11 | 906.6 – 1,038.59 | 25 |  |
| `connect.warm.ws_open` | ms | 383.76 | 383.15 – 384.3 | 392.28 | 405.14 | 390.06 – 409.63 | 100 |  |
| `connect.warm.plk2_handshake` | ms | 258.47 | 257.12 – 258.67 | 262.82 | 268.77 | 260.41 – 307.12 | 100 |  |
| `connect.warm.first_app_byte` | ms | 900.45 | 897.3 – 902.15 | 921.79 | 929.2 | 918.43 – 956.89 | 100 |  |
| `interactive.idle` | ms | 256.03 | 255.08 – 258.13 | 283.35 | 306.71 | 271.8 – 387.25 | 3,000 |  |
| `interactive.under_download` | ms | 351.26 | 321.87 – 373.64 | 519.87 | 567.54 | 521.25 – 661.1 | 3,000 | load_MBps 17.85 · p99_over_idle 1.7 |
| `interactive.under_upload` | ms | 257.24 | 255.36 – 257.58 | 293.07 | 342.57 | 280.4 – 373.06 | 3,000 | load_MBps 18.29 · p99_over_idle 1.03 |
| `bulk.download` | MB/s | 18.33 | 17.86 – 19.7 | 19.03 | 19.08 | 18.63 – 19.98 | 35 | fragment 524,288 · first_transfer_MBps 12.94 · sustained_MBps 34.93 |
| `bulk.upload` | MB/s | 19.27 | 18.86 – 19.31 | 19.54 | 19.54 | 19.25 – 19.68 | 35 | fragment 524,288 · first_transfer_MBps 18.24 · sustained_MBps 34.97 |

## Self-hosted relay (Rust)

### 0 ms

| Metric | Unit | p50 | p50 range | p95 | p99 | p99 range | n | Notes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `connect.cold.ws_open` | ms | 2.17 | 1.22 – 3 | 3.3 | 3.51 | 2.38 – 4.84 | 25 |  |
| `connect.cold.plk2_handshake` | ms | 1.95 | 1.52 – 2.27 | 2.58 | 2.72 | 2.37 – 6.12 | 25 |  |
| `connect.cold.first_app_byte` | ms | 5.24 | 4.39 – 6.83 | 6.48 | 6.65 | 4.78 – 12.3 | 25 |  |
| `connect.warm.ws_open` | ms | 1.47 | 0.97 – 1.99 | 2.68 | 3.36 | 1.8 – 7.25 | 100 |  |
| `connect.warm.plk2_handshake` | ms | 2.25 | 1.9 – 2.58 | 2.7 | 2.95 | 2.39 – 6.59 | 100 |  |
| `connect.warm.first_app_byte` | ms | 4.51 | 3.52 – 5.91 | 5.7 | 5.86 | 4.48 – 11.78 | 100 |  |
| `interactive.idle` | ms | 1.33 | 1.01 – 1.6 | 6.37 | 12.92 | 9.26 – 27.86 | 3,000 |  |
| `interactive.under_download` | ms | 1.01 | 0.68 – 1.34 | 4.97 | 8.02 | 5.66 – 40.81 | 3,000 | load_MBps 86.7 · p99_over_idle 0.79 |
| `interactive.under_upload` | ms | 1.05 | 0.92 – 1.18 | 5.49 | 26.64 | 20.52 – 48.61 | 3,000 | load_MBps 77.83 · p99_over_idle 2.06 |
| `bulk.download` | MB/s | 83.44 | 64.02 – 109.84 | 92.45 | 94.42 | 74.1 – 124.57 | 35 | fragment 16,384 · first_transfer_MBps 88.53 · sustained_MBps 83.78 |
| `bulk.upload` | MB/s | 88.71 | 50.01 – 101.52 | 93.39 | 93.41 | 70.75 – 113.83 | 35 | fragment 16,384 · first_transfer_MBps 76.9 · sustained_MBps 90.37 |
| `hop.direct.rtt` | ms | 0.533 | 0.48 – 0.64 | 2.656 | 9.218 | 3.042 – 17.751 | 7,500 | no relay: what the two ends cost |
| `hop.direct.frames_per_s` | frames/s | 31,481 | 26,565 – 34,708 | – | – | – | 5 | no relay: the most this harness can ask for |
| `hop.1_tunnels.overhead` | ms | 0.478 | 0.372 – 0.699 | – | 4.053 | -2.962 – 6.04 | 7,500 |  |
| `hop.1_tunnels.frames_per_s` | frames/s | 31,427 | 26,822 – 39,573 | – | – | – | 5 |  |
| `hop.10_tunnels.overhead` | ms | 0.447 | 0.236 – 0.837 | – | 4.575 | -0.582 – 55.482 | 7,500 |  |
| `hop.10_tunnels.frames_per_s` | frames/s | 31,373 | 26,758 – 36,794 | – | – | – | 5 |  |
| `hop.50_tunnels.overhead` | ms | 0.49 | 0.258 – 0.624 | – | 5.414 | -6.574 – 12.323 | 7,500 |  |
| `hop.50_tunnels.frames_per_s` | frames/s | 23,642 | 20,893 – 28,443 | – | – | – | 5 |  |

### 80 ms

| Metric | Unit | p50 | p50 range | p95 | p99 | p99 range | n | Notes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `connect.cold.ws_open` | ms | 124.63 | 124.2 – 125.91 | 126.08 | 126.31 | 124.84 – 134.98 | 25 |  |
| `connect.cold.plk2_handshake` | ms | 86.85 | 85.69 – 89.06 | 89.27 | 89.71 | 86.19 – 166.94 | 25 |  |
| `connect.cold.first_app_byte` | ms | 297.63 | 295.06 – 301.51 | 300.33 | 300.83 | 296.29 – 408.04 | 25 |  |
| `connect.warm.ws_open` | ms | 124.7 | 123.78 – 124.87 | 125.94 | 131.32 | 125.69 – 163.3 | 100 |  |
| `connect.warm.plk2_handshake` | ms | 86.35 | 85.16 – 89.55 | 89.72 | 95.94 | 91.38 – 124.52 | 100 |  |
| `connect.warm.first_app_byte` | ms | 297.41 | 293.74 – 308.97 | 305.82 | 351.62 | 312.86 – 399.9 | 100 |  |
| `interactive.idle` | ms | 84.58 | 83.73 – 85.12 | 90.34 | 119.98 | 86.1 – 185.7 | 3,000 |  |
| `interactive.under_download` | ms | 84.66 | 84.31 – 85.45 | 104.46 | 138.96 | 121 – 183.82 | 3,000 | load_MBps 1.12 · p99_over_idle 1.06 |
| `interactive.under_upload` | ms | 84.41 | 84.06 – 84.98 | 93.11 | 129.05 | 105.71 – 161.89 | 3,000 | load_MBps 1.12 · p99_over_idle 1.08 |
| `bulk.download` | MB/s | 1.12 | 1.1 – 1.15 | 1.14 | 1.14 | 1.12 – 1.16 | 35 | fragment 16,384 · first_transfer_MBps 1.12 · sustained_MBps 1.13 |
| `bulk.upload` | MB/s | 1.13 | 1.11 – 1.15 | 1.14 | 1.14 | 1.13 – 1.15 | 35 | fragment 16,384 · first_transfer_MBps 1.14 · sustained_MBps 1.14 |

### 250 ms

| Metric | Unit | p50 | p50 range | p95 | p99 | p99 range | n | Notes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `connect.cold.ws_open` | ms | 379.32 | 378.6 – 382.16 | 385.55 | 386.13 | 378.91 – 387.96 | 25 |  |
| `connect.cold.plk2_handshake` | ms | 255.82 | 254.75 – 256.16 | 257.36 | 257.42 | 255.71 – 377.87 | 25 |  |
| `connect.cold.first_app_byte` | ms | 889.1 | 887.89 – 896.9 | 895.21 | 896.61 | 889.95 – 1,022.4 | 25 |  |
| `connect.warm.ws_open` | ms | 379.06 | 378.43 – 379.93 | 384.26 | 396.96 | 381.04 – 420.94 | 100 |  |
| `connect.warm.plk2_handshake` | ms | 256.26 | 255.86 – 256.57 | 261.65 | 267.13 | 257.83 – 282.2 | 100 |  |
| `connect.warm.first_app_byte` | ms | 891.29 | 889.7 – 894.03 | 913.45 | 924.15 | 892.86 – 939.17 | 100 |  |
| `interactive.idle` | ms | 254.29 | 253.47 – 256.59 | 267.23 | 285.29 | 260.29 – 301.96 | 3,000 |  |
| `interactive.under_download` | ms | 254.16 | 253.63 – 257.07 | 268.22 | 286.26 | 272.07 – 334.26 | 3,000 | load_MBps 0.38 · p99_over_idle 1.1 |
| `interactive.under_upload` | ms | 254.23 | 253.5 – 256.27 | 265.41 | 289.66 | 257.42 – 356.52 | 3,000 | load_MBps 0.38 · p99_over_idle 1.01 |
| `bulk.download` | MB/s | 0.38 | 0.38 – 0.38 | 0.38 | 0.38 | 0.38 – 0.38 | 35 | fragment 16,384 · first_transfer_MBps 0.38 · sustained_MBps 0.38 |
| `bulk.upload` | MB/s | 0.38 | 0.38 – 0.38 | 0.38 | 0.38 | 0.38 – 0.38 | 35 | fragment 16,384 · first_transfer_MBps 0.38 · sustained_MBps 0.38 |

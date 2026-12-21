# 0.4 M1 · Results by tier

[中文](../../04-m1/summary.md) · [Documentation](../README.md)

3 batches per line, with 1000 operations per batch. Throughput is calculated based on the total processing time. For latency and memory usage, the maximum values among the statistics of three batches are used. CPU usage and context switching are calculated based on the total processing time and the total number of requests, respectively. Details about preheating and single-batch performance can be found in [the original table](../../04-m1/batches.csv).

| Transmission | Bytes | Concurrency | Times/second | P50 ms | P95 ms | P99 ms | Maximum ms | Upper bound of RSS in KiB | CPU % | Switching rate per task |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| unix | 64 | 1 | 1377 | 0.555 | 0.909 | 1.193 | 3.124 | 5560 | 118.8 | 6.38 |
| unix | 64 | 8 | 2912 | 2.049 | 4.392 | 5.254 | 6.539 | 5564 | 150.5 | 1.6 |
| unix | 64 | 32 | 3738 | 6.649 | 15.205 | 17.589 | 19.905 | 5568 | 172.0 | 0.71 |
| unix | 1024 | 1 | 1315 | 0.568 | 0.924 | 1.241 | 3.150 | 5576 | 114.4 | 6.57 |
| unix | 1024 | 8 | 2847 | 2.614 | 4.498 | 5.341 | 6.537 | 5596 | 149.0 | 1.65 |
| unix | 1024 | 32 | 3152 | 7.451 | 17.678 | 19.723 | 22.315 | 5624 | 160.8 | 0.87 |
| unix | 65536 | 1 | 736 | 1.057 | 1.985 | 3.610 | 11.950 | 5780 | 118.1 | 7.53 |
| unix | 65536 | 8 | 1044 | 4.610 | 6.928 | 7.978 | 10.336 | 6040 | 147.2 | 3.23 |
| unix | 65536 | 32 | 1335 | 3.198 | 5.682 | 7.324 | 9.557 | 7704 | 161.1 | 2.67 |
| bus | 64 | 1 | 276 | 3.228 | 5.301 | 15.794 | 117.455 | 11740 | 106.2 | 9.62 |
| bus | 64 | 8 | 765 | 9.715 | 14.147 | 17.937 | 19.312 | 11756 | 164.5 | 4.71 |
| bus | 64 | 32 | 1013 | 29.752 | 43.124 | 56.457 | 66.881 | 11780 | 178.9 | 2.92 |
| bus | 1024 | 1 | 274 | 3.269 | 7.020 | 15.019 | 47.344 | 11788 | 107.0 | 9.61 |
| bus | 1024 | 8 | 721 | 10.318 | 15.441 | 20.398 | 76.186 | 11800 | 169.4 | 5.19 |
| bus | 1024 | 32 | 875 | 35.994 | 46.213 | 50.533 | 55.351 | 11860 | 180.5 | 3.73 |
| bus | 65536 | 1 | 102 | 9.205 | 12.780 | 16.820 | 49.903 | 12400 | 106.2 | 10.82 |
| bus | 65536 | 8 | 175 | 31.450 | 42.428 | 56.487 | 92.019 | 12876 | 155.5 | 10.48 |
| bus | 65536 | 32 | 174 | 36.811 | 47.200 | 63.785 | 119.143 | 14364 | 153.5 | 10.66 |

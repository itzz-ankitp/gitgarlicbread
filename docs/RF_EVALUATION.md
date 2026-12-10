# RF evaluation (seed 2026, dataset sha256 0879b0c9c56357b7)

All data SIMULATED (1039 records, 24 sessions). Splits by session/device/location.

## Detection
- precision 1.0, recall 0.6384, F1 0.7793
- missed-event rate 0.4005
- false alarms: 0 in 0.00031 h observed (0.0 / observed hour; 95 % upper bound 9557.5 / h - Zero observed false alarms over a short observation only bounds the rate (rule of three); it does not show it is zero.)
- Single-dwell detection latency is one dwell (5 ms). With sweeping, expected latency for a continuous emitter is about half the revisit interval (~0.20 s for the default plan); short bursts may never be observed.

| SNR | detected | missed | recall |
|---|---|---|---|
| -3..3 dB | 0 | 151 | 0.0 |
| 3..6 dB | 0 | 51 | 0.0 |
| 6..10 dB | 13 | 67 | 0.163 |
| 10..20 dB | 205 | 24 | 0.895 |
| 20..31 dB | 222 | 1 | 0.996 |

## Classification
- model selection (session-grouped 4-fold CV, macro-F1 by max_depth): {'4': 0.8264, '8': 0.8542, '16': 0.8454, 'None': 0.8454} -> 8
- unseen_device_D3: n=111, Random Forest macro-F1 0.8751, heuristic macro-F1 0.4282
- unseen_location_L2: n=151, Random Forest macro-F1 0.8941, heuristic macro-F1 0.3822

## Anomaly (Isolation Forest)
- baseline ['CW_TONE', 'NARROWBAND_FSK', 'WIDEBAND_OFDM']: precision 0.8333, recall 0.3738, F1 0.5161 (n=262)
- An anomaly is 'unlike this site's baseline', not 'malicious'.

## Neural model
- Random Forest macro-F1 on the unseen device is 0.88; a compact 1D CNN is only justified if classical features plateau well below operational needs or raw-IQ structure is required. Not trained; no epochs chosen.

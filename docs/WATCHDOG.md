# Hall Watchdog: RF and wireless intrusion monitor

A desktop console (Python, PySide6 + pyqtgraph) that watches an exam hall for transmitting devices: Bluetooth earpieces, phone hotspots, handsets on 2G/4G, and covert 433 MHz links. It fuses three sensors:

| Sensor | Hardware | Sees | Can't |
|---|---|---|---|
| Swept spectrum | dspR-A100 SDR (LMS7002M, 100 MHz–3.8 GHz) on the RX port | *any* transmitter's energy, including non-standard radios | name the device |
| Wi-Fi scan | laptop Wi-Fi (`nmcli`) | SSID, BSSID, channel, signal; phone-hotspot heuristics | see non-Wi-Fi devices |
| Bluetooth scan | laptop Bluetooth (`bluetoothctl`) | named devices, RSSI | reliably count BLE devices (addresses rotate) |

Alerts go into a **hash-chained, Ed25519-signed ledger** using the centre device key, in its own domain (`GP-WATCHDOG-EVT-v1`). The ledger syncs to Ghost Paper (`POST /api/centre/watchdog/sync`). Attribution reports then show watchdog alerts for the implicated centre during the release window, excluding red-team tests.

## Run
Double-click **Ghost Paper Watchdog** on the Desktop (installed by `watchdog/install_desktop.sh`), or run `watchdog/run.sh` (add `--simulate` to run without the SDR). Plug the SDR in before starting; if it isn't found, the app falls back to the simulated radio and says so.

Operating procedure: collect phones, then **Calibrate empty hall** (about 25 s: automatic gain per chunk, 20 sweeps, Wi-Fi/Bluetooth inventory), then **Arm** once candidates are seated, then **Export evidence pack** (signed manifest) at the end.

## Band plan
| Band | Range | Alerts? | Why |
|---|---|---|---|
| 433 MHz ISM | 424–440 MHz | yes | spy-earpiece transmitters, cheap radio links |
| GSM/LTE 900 uplink | 880–912 MHz | yes | handset transmitting |
| LTE 1800 uplink (B3) | 1710–1790 MHz | yes | handset transmitting |
| 2.4 GHz ISM | 2396–2492 MHz | yes | Bluetooth/BLE, Wi-Fi hotspots; BLE advertising channels 37/38/39 tracked separately |
| LTE B40 TDD | 2300–2396 MHz | **observe only** | uplink and tower downlink share the band |
| 5G n78 | 3300–3604 MHz | **observe only** | same reason |

Downlink bands are not swept; base stations are always present and say nothing about the hall.

## Detection method
1. Each chunk is 20 MS/s, with the middle 16 MHz used. A 1280-point FFT gives exactly 16 FFT bins per 250 kHz coarse bin. The output is mean (Welch) and max-hold power, input-referred (dBFS minus the chunk's gain), so chunks captured at different gains are comparable.
2. **Retune hygiene:** after each retune, samples are discarded by *hardware timestamp* until 2 ms past the retune. Measured on this board, the USB FIFO holds about 13 stale buffers (~21 ms). Discarding a fixed count gave 30 dB noise-floor jumps.
3. **Automatic gain per chunk:** the highest gain from {40 … 4} dB whose peak stays below 0.3 FS over 3 captures.
4. **Baseline:** per bin, the 95th percentile of max-hold, the median of mean power, and a robust σ (MAD). The threshold is `baseline + max(margin, 3σ)`, so bursty bins such as venue Wi-Fi earn a higher bar (CFAR-style).
5. Contiguous hot bins form detections, which are tracked across sweeps. An alert needs **3 of the last 4 sweeps**. Three or more narrow 2.4 GHz hits in one sweep are folded into one frequency-hopping (Bluetooth-like) emitter.
6. **Fusion:** independent sensors (SDR + Wi-Fi/Bluetooth) firing within 60 s raise a CORROBORATED alert.

## Red-team test transmitter
The same SDR transmits a continuous on-off-keyed tone at 433.92 MHz from its TX port (low-band path **BAND2**) while RX sweeps.
- It must stream at the **same 20 MS/s as RX**. The LMS7002M shares one sample clock, and setting a different TX rate silently changed the RX rate; we found this during bring-up.
- TX gain is capped at 20 dB on the chip's [−12, 64] dB range, tens of dB below the +10 dBm maximum. That keeps the power coupled into the RX port far below its 0 dBm absolute maximum.
- Tests are logged as `RED_TEAM_TX`, and alerts raised during a test carry `red_team_tx_active: true`, so they are excluded from findings.
- 433.05–434.79 MHz is licence-exempt at low power in India. Operators remain responsible for local rules.

## Measured on the real hardware (this laptop, crowded hackathon venue)
- The SDR enumerates as `dspR-A100` (FT601, USB 3.0) via SoapySDR `lime`; sweep time is 1.03 s for 2,496 bins across 6 bands.
- Test transmitter at the lowest gain: detected at **433.875 MHz** (the bin containing the true 433.97 MHz), +19.5 dB over baseline. At gain 10: +27.7 dB.
- Quiet period after calibration: 1 alert in 25 sweeps, a Bluetooth-like hopper at 2.4 GHz. In a venue full of phones and headsets (the Bluetooth scan listed a JBL headset and several phones) this is plausibly a real device, not noise. In a hall with phones collected it should not occur.
- During a GUI run, a phone hotspot ("vivo T2x 5G") switched on nearby. It was flagged as a likely hotspot and corroborated with SDR activity.

## Limitations (stated in every evidence export)
- RF energy indicates *a* transmitter, not a person or a specific device. Signal strength gives only rough proximity.
- Phones outside the hall that transmit strongly can trigger uplink alerts. Calibrate in situ and use the persistence and margin controls.
- Classification is heuristic (band, bandwidth, hopping). BLE devices rotate addresses, so anonymous BLE devices only raise alerts when very close (≥ −65 dBm).
- A single SDR sweeps sequentially (~1 s revisit), so very short or rare bursts can be missed. The BLE duty metric and max-hold reduce but don't remove this.

## Tests
`cd watchdog && ../backend/.venv/bin/python -m pytest` runs 14 tests: band coverage of BLE channels, frequency-axis exactness, no false alerts in a simulated quiet hall, detection and classification of each device type, single-spike rejection, BLE activity, and ledger chain and signature. Backend: `test_watchdog_events_sync_separately_and_feed_attribution` (domain separation, idempotent sync, attribution context).

## Identity, integrity and privacy (remediation P2-8)
* **Dedicated key.** The watchdog signs with its own Ed25519 key (key file `kind: "watchdog"`), enrolled separately: the administrator issues a one-time code (`POST /api/admin/centres/{id}/watchdog-enrollment`), and the watchdog machine generates its key and proves possession (`python -m ghostwatch.enroll …`). The ledger refuses a centre paper-unlocking key, and the server accepts watchdog events only under an enrolled, active watchdog key (`/api/centre/watchdog/sync` with `device_pk`). Demo keys: `backend/data/demo_keys/watchdog/C005-watchdog.json`, `C010-watchdog.json`.
* **No unsigned monitoring.** Arming is refused until the watchdog key is loaded. Events recorded before that stay unsigned, local, and are never synchronised.
* **Bystander privacy.** Wi-Fi SSID/BSSID and Bluetooth address/name are replaced by keyed HMAC-SHA256 pseudonyms (per-installation key `data/pseudonym.key`) before anything is written to the ledger or an evidence export, including inside alert messages. The same device keeps the same pseudonym within an installation, so corroboration still works, but raw identifiers never reach disk or the server. (The live on-screen tables show raw names transiently for the invigilator.)
* **Red-team windows.** A `red_team_tx_active` flag on an alert is honoured by investigations only inside a window bounded by the same device's **signed** `RED_TEAM_TX on`/`off` records (an unclosed window ends after 30 min). A flag outside such a window cannot hide an alert and is counted separately.
* `watchdog/data/` is git-ignored. The ledger previously committed in `37644f2` contains raw identifiers in history; see the remediation report for the clean-up recommendation.

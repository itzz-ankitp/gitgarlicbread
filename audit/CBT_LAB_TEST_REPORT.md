# CBT Lab Edition: design notes and test report

Date: 11 Dec 2026. Code: `lab/` (packages built by `lab/packaging/build_deb.sh`).

## 1. Why a CBT edition, and what stays the same

It is not yet confirmed whether NEET 2027 will be pen-and-paper or computer-based. Ghost Paper does not depend on that decision.

These steps are identical in both modes:
- question setting and review
- generation of equal-difficulty papers per centre
- sealing
- the 3-of-5 trustee release after time T
- the release token, online or as a 148-byte SMS code
- leak investigation

Only the last step at the centre differs:

| | Pen-and-paper centre | CBT lab |
|---|---|---|
| Who opens the paper | Centre terminal (browser) | Lab master (this edition) |
| What it needs | Centre device key + release token | The same. The lab master uses the same `unlock_package()` code, shipped unmodified |
| Output | Printed pages with signed serials | Questions on locked-down stations; station-signed answers |

## 2. The lab master's two keys (pendrive + passphrase)

```
KEK   = HKDF-SHA256( usb_secret[32 B random] || scrypt(passphrase, salt, N=2^17, r=8, p=1),  salt, "ghostpaper/lab/kek/v1" )
vault = AES-256-GCM( KEK, {centre device keys, master signing key, TLS key, data key, server credentials}, aad = vault header )
```

- Both factors are full strength; this is not one key cut in half. The pendrive alone, or the PC's disk plus the passphrase, reveals nothing.
- Five wrong passphrases lock unlocking for 5 minutes. A pendrive from another lab is recognised as such and refused.
- Removing the pendrive locks the console within 2 seconds. A running exam continues.
- **Design choice:** the vault opens the console and the centre identity, **not the paper**. If the pendrive and passphrase could open the paper, the lab administrator would become a single point of leakage, which is exactly the insider risk Ghost Paper removes. The paper still needs the trustees' 3-of-5 release token, which exists only after T.

All primitives come from the `cryptography` library through Ghost Paper's existing module. Nothing cryptographic was written from scratch.

## 3. Tests that were run

### 3.1 Python tests: `lab/tests/` (13/13 passed)

These run against a **real Ghost Paper server** in a private, throwaway environment, with its own database, its own time beacon and a real HTTP port. That server generates, seals and releases an exam with three trustee signatures. Nothing here touches the demo database.

| Test | Result |
|---|---|
| Vault needs both factors; wrong pendrive / passphrase / weak passphrase / overwrite refused; no secret in clear | pass |
| Lockout after 5 failed unlocks (even the right passphrase waits) | pass |
| Roster: DOB formats, seat binding, access code, 5-attempt lock, duplicate rolls | pass |
| Ledger detects an edited entry | pass |
| Lockdown apply / revert restores every file byte-for-byte; double apply refused | pass |
| Full exam over HTTPS: online provisioning, online release via signed challenge, per-candidate shuffle, answer / change / clear, network blip, submit, export sealed to the release service, board-side verification of every station signature | pass |
| SMS release; another centre's code refused | pass |
| No release before 3 trustees: no token, paper stays closed, exam cannot start | pass |
| Attacks: unapproved station, console without token, cross-origin request, `rm -rf` as a "command", replayed signed request, wrong pinned certificate, pendrive pulled | pass |
| Forged answer (wrong station key) rejected and alerted | pass |
| Integrity alert per station, not repeated | pass |
| Local-only listeners (127.0.0.53 resolver) not flagged; real open ports flagged | pass |
| Station re-syncs from its signed journal after the master restarts behind it | pass |

### 3.2 Ubuntu 24.04 lab: `lab/e2e/run_e2e.py` (42/42 checks passed)

The setup:
- Five machines, all stock `ubuntu:24.04` (24.04.5 LTS, Python 3.12, python3-cryptography 41.0.7), on one virtual LAN: a master, three stations and an "outsider" host.
- The packages were installed with `apt install ./*.deb`.
- The released-exam fixture (encrypted package and genuine SMS codes) was produced by the real server code.

What was verified:
- **Setup:**
  - init writes the key file to the pendrive with mode 0600
  - no secret appears in clear
  - a wrong passphrase is refused
  - the console finds the pendrive by itself
- **Discovery and pairing:**
  - all 3 stations found the master by signed broadcast, with no address typed in
  - for each station, the code on its screen matched the code on the console
- **Lockdown (real nftables):**
  - before lockdown the station reached the outsider
  - after lockdown it reached **only** the master; the outsider and the internet (1.1.1.1:443) were blocked
  - kiosk session, Firefox policy and USB rules were written
  - the lockdown was honestly reported as **PARTIAL**, because the container has no systemd, udev or rfkill, and the console raised that alert
- **Release:**
  - the exam cannot start before release
  - another centre's SMS code is refused (WRONG_CENTRE)
  - a tampered code is refused (BAD_SIGNATURE)
  - the genuine code opened the 90-question paper
- **Candidates:**
  - a candidate at the wrong seat is refused
  - roll number + DOB works
  - 5 wrong DOBs lock the roll and alert the invigilator; an invigilator reset lets the candidate in
  - three candidates saw the same questions in three different orders
- **Failures:**
  - **Cable pulled** on a station: 4 answers were kept locally and delivered when the cable returned
  - **Master killed mid-exam** and restarted: the paper was re-opened from the stored token, the exam was still RUNNING, and answers continued
  - **Pendrive pulled**: the console locked and could not be unlocked, while the stations kept working
- **Real integrity events:**
  - a process named `anydesk` started on a station gave a CRITICAL alert, "A3: AnyDesk running"
  - a new network interface gave "phone tethering or USB adapter?"
- **End of exam:**
  - submission is final
  - the export opens only with the release-service key
  - the master signature, every station signature and every answer chain verified: 13, 8 and 6 answers
  - the ledger chain was VALID (84 entries)
- **Afterwards:**
  - releasing the lockdown restored the network and the files
  - **uninstalling the station package reverts the lockdown**, so a station is never left locked

### 3.3 Screens

`lab/e2e/test_screens.py` drives the same flow and captures the console and station screens in headless Chromium:
- locked console
- pairing code
- new stations
- waiting
- sign-in
- exam
- submit dialog
- running console with alerts

There were no page errors.

### 3.4 Found during testing and fixed

- `init` did not create the data folder.
- The master grouped findings by type only, so a second remote tool would not have raised an alert. It now keys on type plus details.
- The local-listener check treated only 127.0.0.1 as local. Real Ubuntu runs its resolver on 127.0.0.53, which would have raised a false alert on every station.
- The lockdown reported "on" even when a step such as rfkill failed. It now reports PARTIAL and alerts.
- After a master crash, answers acknowledged but not yet in the master's snapshot would have looked like a broken chain. Answers are now forced to disk before acknowledgement, and stations resend from their signed journal.
- Console state was readable without the session token.
- When a station was given the master's address by hand, it showed the code the master sent instead of computing it itself.

**On the development laptop itself,** the integrity monitor found RustDesk, a remote-desktop tool, running as a system service. That is legitimate on a developer machine, but it is exactly what the monitor exists to catch on an exam station.

## 4. Does the SDR give an upper hand in a CBT lab?

Evidence: 100 minutes of real dspR-A100 monitoring on one bench (20,083 detections; dBFS, uncalibrated), plus the A100's frequency range.

| Band | Detections (new vs baseline survey) | Meaning in a CBT hall |
|---|---|---|
| LTE B3 uplink, 1.7 GHz | 4,358 (2,834 new) | A phone transmitting to a tower. Routers never use these bands, so this is the clearest signal of an active phone near the sensor |
| LTE B8 uplink, 900 MHz | 814 (781 new) | The same |
| 2.4 GHz | 14,783 (10,479 new) | Busy with neighbouring Wi-Fi and Bluetooth: weak evidence unless the hall is radio-quiet |
| 5 GHz Wi-Fi / hotspots | **not visible** | The A100 tunes to about 3.8 GHz. The laptop's own Wi-Fi (5.22 GHz, channel 44) is outside its range |

**Verdict:** the SDR gives a real but **secondary** advantage. It is optional and not required.

- **What it adds that software cannot:** a phone actively transmitting in the hall during the exam, and Bluetooth-earpiece-type activity when the hall's own radios are switched off. The lockdown switches the stations' Wi-Fi and Bluetooth off, which makes the 2.4 GHz picture cleaner.
- **What it cannot do:**
  - see the main CBT threat, remote control of a station over the wire (the firewall and integrity monitor handle that)
  - see 5 GHz
  - tell which candidate is responsible
  - prove that data was sent: RF energy is not proof of cheating
- **If used:** put one A100 per hall, record the baseline in the empty hall before candidates enter, and treat alerts as a prompt for the invigilator to walk the room. The existing RF Sentinel runs on the master PC alongside the lab console. Feeding its alerts into the lab console is a small, not-yet-built integration.

## 5. Not tested yet; do this before rollout

- The **GNOME Kiosk auto-login on a real Ubuntu 24.04 desktop** with GDM, Wayland and snap Firefox. The files are written and checked, but containers have no display manager. Test on one lab PC and reboot.
- `rfkill`, `udevadm`, `sysctl` and `systemctl` on real hardware. In containers they were reported as missing (PARTIAL), not silently ignored.
- Scale: tested with 3 stations. Expected fine for a 60–100-seat lab (each station sends a heartbeat every 3 s plus small answer messages), but not measured.
- The central server does not yet import the sealed response file. The format and its verification are implemented and tested on the lab side.

## 6. Can the lab master tamper with or delete the response file? (added in 1.0.2)

| What a dishonest lab master does | What happens | Test |
|---|---|---|
| Changes any byte of the sealed file | It no longer opens (authenticated encryption) | pass |
| Builds a brand-new file (possible, because sealing uses the board's *public* key) with one answer changed, re-signing everything with keys it made up | Signatures and chains check out, but the candidate's **receipt code** from the signed attendance sheet does not match: REJECT | pass |
| Leaves a candidate out | Candidate is on the attendance sheet but missing from the file: REJECT | pass |
| Quietly drops a candidate's last answer | Receipt mismatch: REJECT | pass |
| Deletes the file | Cannot be prevented by software. Every station's own signed journal (`gp-lab-node export-journal`) rebuilds that candidate's answers, and they reproduce the same receipt code | pass |

Before 1.0.2, a fabricated file re-signed with invented station keys would have passed, because the master itself writes the list of station keys into the file. The receipt code closes that gap: it is anchored outside the lab software, on paper the candidate signs. The board-side check is `gp-lab-master verify-export FILE --release-key KEY --exam-id N --centre-id N --sheet receipts.csv`.

Still to do: the station public keys could also be registered with the board at pairing time, and the export hash could be sent to the board automatically when the lab is online.

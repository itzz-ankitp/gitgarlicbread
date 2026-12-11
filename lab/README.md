# Ghost Paper · CBT Lab Edition

Ghost Paper runs a computer-based test (CBT) lab on Ubuntu 24.04. One PC is the **lab master**, the invigilator's console. Every other PC is an **exam station**. They talk over the lab's own LAN or Wi-Fi; the internet is optional.

The question paper is still generated, sealed and released by Ghost Paper exactly as in pen-and-paper mode. Only the last step changes: the decrypted paper goes to locked-down screens instead of a printer. So the same system works whichever way NEET 2027 is held.

## Install

| Computer | Command |
|---|---|
| Lab master (1 per lab) | `sudo apt install ./ghostpaper-lab-common_1.0.2_all.deb ./ghostpaper-lab-master_1.0.2_all.deb` |
| Every exam station | `sudo apt install ./ghostpaper-lab-common_1.0.2_all.deb ./ghostpaper-lab-node_1.0.2_all.deb` |

The packages need only `python3` and `python3-cryptography`, which ship with Ubuntu 24.04, plus `nftables`. On stations, `gnome-kiosk-script-session` and `firefox` are recommended; they provide the kiosk screen.

## One-time setup of the lab master

1. Insert a pendrive. Ubuntu mounts it at `/media/<you>/<LABEL>`.
2. Run `gp-lab-master init --usb /media/$USER/<LABEL> --lab-name "Lab 1" --portable`. It asks for a passphrase of at least 12 characters. With `--portable`, the encrypted vault also goes onto the pendrive: any PC with the master package installed becomes this lab's master the first time the pendrive is inserted and the passphrase typed.
3. The pendrive now holds the file `ghostpaper-lab.usbkey`. Give the pendrive and the passphrase to **different people**.

The pendrive holds a random 256-bit secret; the passphrase is stretched with scrypt. The lab vault is encrypted with a key derived from **both** (HKDF-SHA256 → AES-256-GCM). Neither one alone opens anything, and neither is "half a key" that weakens the other. Five wrong passphrases lock unlocking for 5 minutes.

## Exam day

1. **Master:** open *Ghost Paper Lab Master* from the app menu. Insert the pendrive, type the passphrase, and click **Unlock console**.
2. **Stations:** switch them on. Each finds the master automatically by a signed broadcast and shows a 6-digit code.
   - If your network blocks broadcasts (routed or VLAN), run `sudo gp-lab-node config --master <master-ip>` on each station instead.
3. **Pair the stations.** Each new station appears on the console with its code. Type a seat label (A1, A2…) and click **Approve**, but only if the code on the console matches the code on that station's screen.
4. Click **Lock down all**, then reboot the stations. Each one now:
   - talks only to the master (firewall)
   - refuses pendrives, Bluetooth dongles and phone tethering
   - turns Wi-Fi and Bluetooth off
   - boots straight into the exam screen, with no desktop, terminal or other websites
5. **Load candidates:** a CSV with `roll,dob`, and optionally `name,seat,access_code`.
6. **Centre identity:** click **Enrol** with the one-time code from the exam authority. For the demo, **Import key file** with a centre key.
7. **Encrypted paper:** click **Download** before exam day, or **Import file** from a pendrive. It cannot be opened yet.
8. **At time T:** click **Fetch release** (online), or **Enter SMS code** (offline, 148 bytes). The paper opens only if 3 of 5 trustees signed the release.
9. **Start the examination.** Candidates sign in with their roll number and date of birth (plus the access code if you issued one), at their own seat.
10. **End**, then **Export to pendrive**. The export is a sealed file only the Ghost Paper release service can open, together with the lab ledger. Send its SHA-256 (shown on screen) to the exam board straight away, by SMS or phone, so a lost or swapped file is noticed. Collect the attendance sheet with every candidate's receipt code.
11. After the exam, click **Release lockdown**. Every file the lockdown changed is restored.

## What protects what

| Threat | Control |
|---|---|
| Lab staff read the paper early | The master cannot open it. It needs the trustees' 3-of-5 token, which exists only after T |
| Stolen pendrive, or a leaked passphrase | Both are needed. Pulling the pendrive locks the console |
| Rogue PC pretends to be a station, or a rogue master | 6-digit pairing code on both screens; pinned TLS certificate; every request signed (Ed25519), replay-proof |
| Remote "solver" (AnyDesk, TeamViewer, RustDesk, VNC…) | Firewall allows only the master; integrity monitor raises a CRITICAL alert if such a tool runs |
| Second screen, capture device, phone tethering, pendrive | Alerts for an extra display, a new USB device or a new network interface; USB storage and network classes refused |
| Candidate impersonation, sitting at another seat | Roll + DOB (+ access code), seat binding, 5-attempt lock, one station per roll |
| Answers edited on the master afterwards | Every answer is signed by its station and hash-chained. At submission each candidate sees a **receipt code** (a fingerprint of their whole answer chain) and writes it on the signed attendance sheet. The board runs `gp-lab-master verify-export`: a changed, dropped or added answer, a missing candidate or a fabricated file shows as a mismatch |
| Response file deleted or lost | Every station keeps its own signed journal: `sudo gp-lab-node export-journal DIR` rebuilds each candidate's answers, which must match the same receipt code |
| Power or network cut | Answers are journalled on the station first and re-sent; a candidate can move to another station (invigilator action, logged) |
| Copying from neighbours | Question order and option order are shuffled per candidate (same paper, same marks) |
| Master compromised | Stations obey only 3 fixed commands (lock down, release lockdown, show message), with no remote command execution |

## Honest limits

- The lockdown files, the firewall, the packages and the full exam flow are tested; see `audit/CBT_LAB_TEST_REPORT.md` for details. **The GNOME kiosk login has not yet been tested on a real Ubuntu 24.04 desktop with GDM.** Test it on one lab PC before rollout.
- Integrity checks are signals for the invigilator, not proof.
  - An HDMI splitter is invisible to software.
  - A phone camera pointed at the screen is not a computer event at all.
  - Room monitoring (invigilators, CCTV, and optionally the RF Sentinel) covers what software cannot.
- Date of birth is printed on admit cards. Use the `access_code` column, handed out at the gate after ID checks, for high-stakes exams.
- The exam board needs an import endpoint for the sealed response file. The format and its verification are implemented and tested, but the central server does not ingest it yet.

## Commands

```
gp-lab-master init --usb DIR --lab-name NAME [--portable]   # one-time
gp-lab-master change-passphrase                  # pendrive inserted; asks old + new
gp-lab-master [run] [--no-beacon]                # console at http://127.0.0.1:7700
gp-lab-master verify-ledger [FILE]

gp-lab-node status
sudo gp-lab-node config --master HOST[:7701]    # when broadcasts do not reach
sudo gp-lab-node config --keep-wifi yes         # if the lab network itself is Wi-Fi
sudo gp-lab-node lockdown plan|apply|revert|status
sudo gp-lab-node unpair
```

Ports: 7701/tcp (master: station API, TLS) and 47811/udp (discovery broadcast). The console (7700) and the exam screen (7702) listen on localhost only.

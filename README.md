# LinScan-536

A lightweight, native Linux Computer-Aided Scanning (CAS) control panel, activity logger, UID alias manager, and USB/Wi-Fi audio recorder for the **Uniden Bearcat BCD536HP** digital scanner.

![LinScan-536 Dashboard](screenshot.png)

## What's New

- **Authentic BCD536HP Hardware Faceplate:** Redesigned DIN-style gunmetal faceplate with brushed-silver trim, chrome-framed backlit LCD (28 selectable backlit & night-mode themes matching LinScan-OP25 via left-click or right-click on `● LCD`), live multi-color agency **ALERT LED** bar, machined knurled `SCROLL / PUSH FUNC` knob, left-of-screen hardware keys (`MENU`, `REPLAY`, `RANGE`, `ZIP`, `SERV`, `FUNC`), contoured `SYSTEM / DEPT / CHAN / AVOID / CLOSE CALL` softkeys, and a compact, non-clipping software control dock.
- **Rock-Solid USB & Wi-Fi Transport:** Eliminated Linux CDC-ACM write-timeout stalls via safe buffer-flushing serial teardown, added `select`-based low-CPU serial reads, truncated UDP XML frame recovery, source-IP verification, exponential retry backoff, and rate-limited logging to prevent log spam when the scanner is powered off.
- **Non-Blocking RTSP & USB Audio Engines:** Per-call MP3 clip finalization and live speaker monitoring (`ffplay`) now close/flush off the GUI thread so the interface never stalls. Includes pre-roll isolation between back-to-back calls, auto-recovering live monitor, collision-safe filenames, ALSA fallback for USB recording, and active-file protection in retention pruning.
- **Accurate Call State Machine & GSI Fusion:** Combines `STS` display frames with structured `GSI` XML telemetry without dropping initial call metadata, splits back-to-back calls cleanly on talkgroup/channel changes, and avoids false `MENU` triggers on channel names.
- **Hardened Embedded Web Server (`WEB`):** Eliminated HTML injection (`innerHTML` replaced with DOM `textContent`), added `Content-Length` validation and `X-LinScan-Key` CSRF protection on `/api/key`, and enabled clean socket reuse/daemon threads.
- **Faster SQLite History, Sorting & Filtering:** Thread-safe `CallStore` with WAL mode, batched indexed pruning, chronological 12-hour timestamp & numeric frequency sorting, debounced live `FLT:` search that stays consistent across new calls and `CLEAR`, and instant full-history restore (up to 2,500 calls).
- **Safer Packaging & Automated Tests:** Scoped the udev rule strictly to Uniden USB VID `1965`, added a clean `~/.local/bin/linscan-536` launcher and desktop menu entry in `install.sh`, and added a 16-test headless `unittest` suite (`tests/test_linscan.py`) run automatically by `./rebuild.sh`.

## Core Features

- **USB-First Control & Live Switching:** Defaults to USB serial (`● USB CTRL`) and switches safely to Wi-Fi UDP (`● WIFI CTRL`) with a live badge (`[USB: ttyACM0]` / `[WIFI: IP]`).
- **Wi-Fi UDP & RTSP Audio:** Built-in `WIFI SETUP` diagnostics (`Test Wi-Fi`), UFW-friendly ports (`50538-50539`), RFC-compliant `TEARDOWN`, auto-reconnect, and a 0.5s pre-roll buffer.
- **Live Wi-Fi Speaker Monitor (`LISTEN`):** Stream real-time scanner audio over Wi-Fi via `ffplay` independently of MP3 recording.
- **Persistent SQLite History & 3 Tabs:** Saves logged calls across restarts (`~/.config/linscan/history.db`) across **Summary / Channel Hits**, **Chronological Call History & Audio** (double-click to play, `■ STOP` to halt), and **UID Database & Aliases** (double-click to tag with live cross-tab sync).
- **Sorting, Live Search & Kerchunk Filter:** Click any column header to sort, type in `FLT:` to filter live, and toggle `MIN2S` to skip calls under 2 seconds.
- **Interactive LAN Web Server (`WEB`):** View live LCD and history in any browser on your local network with remote keypad controls.

## Installation (Debian / Ubuntu / Mint / BunsenLabs)

Requires `python3`, `python3-tk`, `python3-serial`, and `ffmpeg` (includes `ffplay`).

```bash
git clone https://github.com/UPMI-Scanner/LinScan-536.git
cd LinScan-536
./install.sh
```

`install.sh` installs dependencies, adds a Uniden-scoped udev rule (`idVendor=="1965"`), installs the app to `~/.local/share/linscan-536`, and creates both `~/.local/bin/linscan-536` and a desktop application menu entry.

Or run directly from the project folder:

```bash
python3 linscan_536.py
```

## Validation & Unit Tests

Run syntax checks and the automated headless unit test suite:

```bash
./rebuild.sh
```

## Hardware & Wi-Fi Setup

- **USB Serial (Default):** Plug a data-capable Mini-USB cable into the front port of the BCD536HP and press `. / NO` for **Serial Port** mode.
- **USB Audio Recording (`USB REC`):** Connect a 3.5mm audio cable from the scanner to your PC audio input.
- **Optional Wi-Fi Control & Audio:** Recommended BC-WF1 firmware is **v7.28**. Click **WIFI SETUP**, enter your scanner IP, and click **Test Wi-Fi**. If using `ufw`, allow your scanner IP:

```bash
sudo ufw allow from SCANNER_IP port 50536 proto udp
sudo ufw allow from SCANNER_IP proto udp to any port 50538:50539
```

## Disclaimer & License

Independent open-source project; not affiliated with or endorsed by Uniden.
Distributed under the **MIT License**.

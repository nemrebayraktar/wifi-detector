# Wi-Fi Detector + Sentinel Console

[![CI](https://github.com/nemrebayraktar/wifi-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/nemrebayraktar/wifi-detector/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A **wireless intrusion detection sensor** (WIDS) for 802.11 networks and a
**live alert dashboard** that pops up desktop notifications with sound on
**macOS, Windows and Linux** and forwards alerts to **Telegram**.

It detects nine attack patterns, grades the security of the networks around
you, and runs on a cheap USB Wi-Fi adapter in a Kali VM. **Everything is
bilingual, English and Turkish**: alerts, Telegram messages, desktop popups,
reports, the audit and the dashboard (`--lang tr`, or automatic from the
system language). The dashboard also
receives alerts from [Flood Detector](https://github.com/nemrebayraktar/flood-detector),
so Wi-Fi attacks and network floods appear on one screen.

![Sentinel Console](docs/img/dashboard.png)

> 🇹🇷 **Türkçe:** tüm alarmlar, Telegram mesajları, bildirimler, rapor ve panel Türkçe
> de çalışır (`--lang tr`; sistem dili Türkçeyse otomatik). Kurulum ve test rehberi:
> **[docs/KURULUM.md](docs/KURULUM.md)** · [Türkçe panel görüntüsü](docs/img/dashboard-tr.png)

## What it detects

| Attack | How it's recognised | Typical tool |
|---|---|---|
| 📡 **Deauth flood** | deauthentication frames per second above a threshold; reports target (one client or broadcast), sender, network, reason code, signal | `aireplay-ng -0`, `mdk4 d` |
| 🔌 **Disassociation flood** | the same for disassociation frames, alerted separately | `mdk4 d` |
| 🎭 **Spoofed BSSID (fake MAC)** | a device broadcasting a known router's MAC address with different security settings (e.g. OPEN instead of WPA2); the real router's record is never overwritten by the impostor | `airbase-ng -a`, `hostapd` with a cloned BSSID |
| 👯 **Evil twin** | a new BSSID beaconing (or answering probes) with a known network name; **high** severity when it offers weaker security (e.g. OPEN vs WPA2) or a known BSSID suddenly changes its security | `airbase-ng`, `hostapd-mana`, `wifiphisher` |
| 🎣 **Karma / MANA** | one access point answering probe requests for many different network names | `hostapd-mana`, `wifi pineapple` |
| 🔀 **Spoofed channel switch** | a Channel Switch Announcement (action frame or beacon element) for a protected network | CSA attacks used to move clients to a rogue channel |
| 🌊 **Authentication flood** | join (auth/assoc) requests per second from many random MACs | `mdk4 a` |
| 📶 **Beacon flood** | dozens of new access points appearing within one window | `mdk4 b` |
| ⛓️ **Attack chain** | correlation: a deauth/disassoc attack followed by a lure (twin / spoofed BSSID / karma / CSA) within 60 s raises **one high-priority alert**: someone is pushing devices onto a fake network | |

A **20-second learning period** records the genuine networks around you first,
so your neighbours' routers never trigger an alert.

## Wi-Fi security audit

Every genuine network heard during learning gets a grade:

| Grade | Meaning | Example findings |
|---|---|---|
| **A** | strong | WPA3, PMF required |
| **B** | good, small gaps | WPA2/WPA3 transition, PMF optional |
| **C** | weak spots | PMF (802.11w) disabled → deauth works, WPS enabled, TKIP |
| **F** | unsafe | open network, WEP |

Each finding comes with a fix (in English and Turkish). PMF matters here:
with *Protected Management Frames required*, deauth frames are cryptographically
rejected, so the attack this sensor detects most often stops working.

## Quick start

```bash
git clone https://github.com/nemrebayraktar/wifi-detector.git
cd wifi-detector
python3 -m pip install -e ".[live]"

wifi-detector demo                 # every attack, simulated: any OS, no root, no adapter
sentinel-console --open            # the dashboard (another terminal)
wifi-detector demo --console http://127.0.0.1:8787 --console-key KEY --pace 0.3
```

Live, on Linux with a monitor-mode capable adapter:

```bash
sudo airmon-ng start wlan0                       # you create wlan0mon yourself
sudo wifi-detector monitor -i wlan0mon --ssid "MyNetwork" \
     --console http://192.168.64.1:8787 --console-key KEY --telegram
```

## No permanent changes

The sensor never edits config files, never stops services and never leaves the
adapter in a different state:

- **`-i wlan0mon`** (already in monitor mode): listen only. Mode and channel are
  left exactly as you set them, so `airodump-ng` / `aireplay-ng` keep working on
  the same adapter at the same time. The channel changes only if you pass
  `--channel` or `--hop`.
- **`-i wlan0`** (normal mode): switched to monitor mode for the run and restored
  to managed mode + NetworkManager on exit, including Ctrl+C and errors. No
  `airmon-ng check kill`.

## Commands

| Command | |
|---|---|
| `wifi-detector demo [--attacks deauth,karma] [--pace 0.3]` | simulated attacks |
| `wifi-detector simulate -o demo.pcap` | export the simulation, open it in Wireshark |
| `wifi-detector replay capture.cap` | analyse an `airodump-ng` / Wireshark capture |
| `wifi-detector monitor -i IFACE [--ssid NAME] [--channel N \| --hop]` | live sensor (Linux, root) |
| `wifi-detector audit -i IFACE [--duration 30]` | scan all channels, grade networks |
| `sentinel-console [--telegram] [--open]` | dashboard + desktop alerts |

Common options: `--lang tr|en` (alerts, audit, report; default: system language),
`--report report.md`, `--log-file alerts.jsonl`
(SIEM-ready), `--telegram`, `--trust BSSID`, thresholds
(`--deauth-threshold 2`, `--disassoc-threshold 2`, `--auth-threshold 20`, `--beacon-threshold 20`,
`--karma-threshold 4`, `--learn 20`).

**Bands:** 2.4 GHz and 5 GHz are both supported; which ones you can see depends
on the adapter (e.g. a Ralink RT5370 is 2.4 GHz only). The channel list is read
from the adapter itself (`iw phy`), so a dual-band card works without any
change: `--ssid` finds your network on either band, `--hop` cycles through every
channel the adapter reports, and the audit shows the band per network.

## Sentinel Console

```
Kali VM (UTM)                           Mac / Windows / Linux
┌─────────────────────┐   HTTP POST     ┌──────────────────────────────┐
│ wifi-detector        │ ─────────────▶ │ sentinel-console             │
│ flood-detector       │  JSON + key    │  ├ web dashboard (live)       │
└─────────────────────┘                 │  ├ native popup + sound      │
                                        │  └ Telegram (one bot, all)   │
                                        └──────────────────────────────┘
```

- **Native notifications, nothing installed:** macOS Notification Center via
  `osascript`, Windows 10/11 toast via PowerShell (falls back to a message
  box), Linux `notify-send` + sound. Rate-limited per attack type.
- **In the browser too:** alarm sound (Web Audio) and browser notifications,
  so a second computer can watch by just opening the page.
- **Security:** sensors must send the shared key (`X-Sentinel-Key`, constant-time
  compare); only the browser on the console's own machine can read the dashboard
  without the key; messages are validated and size-limited; nothing is written
  to disk unless you pass `--history`.
- **Standard library only.** One Python process, no database, no CDN.

Event format (shared with Flood Detector):

```json
{"v": 1, "type": "alert", "sensor": "wifi", "host": "kali", "kind": "deauth",
 "state": "start", "severity": "high", "ts": 1764710400.0,
 "title": "📡 Deauth attack started", "text": "40 deauthentication frames/s ...",
 "title_tr": "📡 Deauth saldırısı başladı", "text_tr": "... saniyede 40 deauth çerçevesi ...",
 "details": {}}
```

## Phone mode: SMS bombing and scam messages

Sentinel Console also watches a phone. The phone forwards incoming SMS to the
console (Android: MacroDroid / Tasker; iPhone: a Shortcuts automation) and the
console:

- recognises an **SMS bomb**: many verification-code SMS from many senders in a
  few minutes, i.e. someone entered your number into lots of sign-up forms. The
  alert is written to calm people down: what is happening, what to do, what not
  to do;
- highlights the **real danger inside the flood**: a bank, e-Devlet or operator
  message about a login, a transaction or your SIM card arriving during the
  bombing (floods are used to hide exactly these);
- checks every message for **scam signs** (fake cargo, fines, prizes, look-alike
  links), while genuine one-time-code SMS are not flagged.

Codes are masked (`••••••`) before anything is stored or shown, nothing is
written to disk, and the phone talks only to your own computer. The dashboard
groups devices into **📱 Phone**, **💻 Computer** and **📡 Network**, and
`/phone?key=...` is a mobile page for checking a message by pasting it.

```bash
sentinel-console --open --lang tr --demo-sms   # simulated SMS bomb, no real SMS
```

Setup for Android and iPhone (Turkish): **[docs/TELEFON.md](docs/TELEFON.md)**

## Architecture

| Module | Role |
|---|---|
| `wifi_detector/frames.py` | 802.11 parsing: radiotap signal/channel, RSN/WPA/WPS/CSA elements → `FrameRecord` |
| `wifi_detector/wids.py` | the detector: learning period, windows, nine attack checks, correlation |
| `wifi_detector/audit.py` | network grading A–F with fixes (EN/TR) |
| `wifi_detector/iface.py` | monitor mode without permanent changes, channel discovery and hopping |
| `wifi_detector/capture.py` | live sniffing (kernel BPF filter `type mgt`), pcap read/write |
| `wifi_detector/alerts.py` | start/end incidents, console, JSONL, Telegram, console sender |
| `wifi_detector/simulator.py` | realistic scenario: home network, neighbours, every attack |
| `sentinel_console/server.py` | HTTP API + state + dispatch |
| `sentinel_console/notify.py` | native notifications per OS |
| `sentinel_console/phone.py` | SMS bomb detection, important-message flagging, code masking |
| `sentinel_console/phish.py` | scam-message analyser (shared with Host Guard) |
| `sentinel_console/static/phone.html` | mobile page: paste a message, see the bombing status |
| `sentinel_console/static/index.html` | the dashboard (vanilla JS, canvas charts, TR/EN) |

## Development

```bash
pip install -e ".[dev]"
pytest -q        # 62 tests: every attack, no false positives, both languages, interface restore, console auth
```

CI runs the tests on Linux, macOS and Windows with Python 3.9 and 3.12.

## Roadmap

- [ ] Rogue-AP location hints from signal strength over time
- [ ] WPA handshake / PMKID capture attempt detection (EAPOL bursts)
- [ ] MITRE ATT&CK mapping (T1498 Network DoS, T1557 Adversary-in-the-Middle)
- [ ] Packaged desktop app for the console (menu bar / tray)

## Legal

Run the sensor on networks you own or are authorised to monitor. It is passive:
it only listens.

## License

MIT

"""Synthetic Wi-Fi scenario for the demo, tests and .pcap export.

This is NOT an attack tool: it only fabricates FrameRecord objects in memory
(or writes them to a file). Nothing is ever transmitted.

The neighbourhood: your network "EvimWiFi" (WPA2, PMF optional, WPS on, so the
audit has something to say), five neighbours on 2.4 and 5 GHz including an
open café network and a hidden one, phones probing and joining, and one
innocent deauth (a phone leaving), which must NOT raise an alert.

Then, separated by quiet periods, each attack the sensor knows.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import List, Optional, Tuple

from .frames import (BROADCAST, SUBTYPE_ACTION, SUBTYPE_ASSOC_REQ, SUBTYPE_AUTH,
                     SUBTYPE_BEACON, SUBTYPE_DEAUTH, SUBTYPE_DISASSOC, SUBTYPE_PROBE_REQ,
                     SUBTYPE_PROBE_RESP, FrameRecord, Security)

HOME_SSID = "EvimWiFi"
HOME_BSSID = "a4:2b:b0:11:22:33"
PHONE = "6a:55:44:33:22:11"
ALL_ATTACKS = ("deauth", "evil_twin", "disassoc", "bssid_spoof", "karma", "csa",
               "auth_flood", "beacon_flood")

# (ssid, bssid, channel, security, signal)
NEIGHBOURS: List[Tuple[str, str, int, Security, int]] = [
    (HOME_SSID, HOME_BSSID, 6, Security("WPA2", "capable", True), -42),
    ("TurkTelekom_ZT7K2", "c8:3a:35:a1:b2:c3", 1, Security("WPA2", "none", True), -71),
    ("SUPERONLINE_8F21", "f4:6b:ef:44:55:66", 11, Security("WPA2/WPA3", "capable", False), -66),
    ("Kafe_Misafir", "9c:5c:8e:77:88:99", 11, Security("OPEN", "none", False), -78),
    ("Komsu_5G", "c8:3a:35:a1:b2:c4", 36, Security("WPA3", "required", False), -74),
    ("", "00:1d:7e:12:34:56", 6, Security("WPA2", "none", False), -80),       # hidden
]


@dataclass
class WifiScenario:
    attacks: Tuple[str, ...] = ALL_ATTACKS
    baseline_seconds: int = 25
    attack_seconds: int = 10
    quiet_seconds: int = 10
    deauth_per_sec: int = 40
    seed: int = 7
    start_ts: float = 0.0


def generate(cfg: Optional[WifiScenario] = None) -> List[FrameRecord]:
    cfg = cfg or WifiScenario()
    rng = random.Random(cfg.seed)
    out: List[FrameRecord] = []

    def rand_mac() -> str:
        return "02:" + ":".join(f"{rng.randint(0, 255):02x}" for _ in range(5))

    def background(t: float) -> None:
        for ssid, bssid, ch, sec, sig in NEIGHBOURS:
            for i in range(10):  # beacon every ~100 ms
                out.append(FrameRecord(t + i / 10 + rng.random() * 0.01, SUBTYPE_BEACON, bssid,
                                       BROADCAST, bssid, ssid=ssid, channel=ch, security=sec,
                                       signal=sig + rng.randint(-3, 3)))
        if rng.random() < 0.3:  # a phone looking for its networks; our AP answers
            ts = t + rng.random()
            out.append(FrameRecord(ts, SUBTYPE_PROBE_REQ, PHONE, BROADCAST, BROADCAST,
                                   ssid=HOME_SSID, signal=-55))
            out.append(FrameRecord(ts + 0.002, SUBTYPE_PROBE_RESP, HOME_BSSID, PHONE, HOME_BSSID,
                                   ssid=HOME_SSID, channel=6,
                                   security=NEIGHBOURS[0][3], signal=-42))

    def innocent(t: float) -> None:
        # a phone leaves and rejoins: 1 disassociation + 2 join requests. Normal.
        out.append(FrameRecord(t + 0.2, SUBTYPE_DISASSOC, PHONE, HOME_BSSID, HOME_BSSID,
                               reason=8, signal=-55))
        out.append(FrameRecord(t + 3.0, SUBTYPE_AUTH, PHONE, HOME_BSSID, HOME_BSSID, signal=-55))
        out.append(FrameRecord(t + 3.01, SUBTYPE_ASSOC_REQ, PHONE, HOME_BSSID, HOME_BSSID,
                               signal=-55))

    fake_twin = "de:ad:be:ef:00:01"
    fake_karma = "de:ad:be:ef:00:02"
    lure_names = [HOME_SSID, "Starbucks", "IST_Airport_Free", "Kafe_Misafir", "HomeNet",
                  "iPhone", "Turkcell-WiFi"]

    def attack(kind: str, t: float) -> None:
        if kind == "deauth":
            for i in range(cfg.deauth_per_sec):
                dst = BROADCAST if i % 5 < 3 else PHONE
                out.append(FrameRecord(t + i / cfg.deauth_per_sec, SUBTYPE_DEAUTH, HOME_BSSID,
                                       dst, HOME_BSSID, reason=7, signal=-28))
        elif kind == "disassoc":
            for i in range(cfg.deauth_per_sec // 2):
                out.append(FrameRecord(t + i / (cfg.deauth_per_sec / 2), SUBTYPE_DISASSOC,
                                       HOME_BSSID, PHONE, HOME_BSSID, reason=8, signal=-29))
        elif kind == "bssid_spoof":
            # an impostor using the real router's MAC, but open instead of WPA2
            for i in range(10):
                out.append(FrameRecord(t + i / 10 + 0.03, SUBTYPE_BEACON, HOME_BSSID, BROADCAST,
                                       HOME_BSSID, ssid=HOME_SSID, channel=6,
                                       security=Security("OPEN", "none", False), signal=-30))
        elif kind == "evil_twin":
            for i in range(10):
                out.append(FrameRecord(t + i / 10 + 0.05, SUBTYPE_BEACON, fake_twin, BROADCAST,
                                       fake_twin, ssid=HOME_SSID, channel=6,
                                       security=Security("OPEN", "none", False), signal=-31))
        elif kind == "karma":
            for i in range(7):
                ssid = lure_names[i % len(lure_names)]
                ts = t + i / 7
                out.append(FrameRecord(ts, SUBTYPE_PROBE_REQ, PHONE, BROADCAST, BROADCAST,
                                       ssid=ssid, signal=-55))
                out.append(FrameRecord(ts + 0.001, SUBTYPE_PROBE_RESP, fake_karma, PHONE,
                                       fake_karma, ssid=ssid, channel=6,
                                       security=Security("OPEN", "none", False), signal=-33))
        elif kind == "csa":
            for i in range(5):
                out.append(FrameRecord(t + i / 5, SUBTYPE_ACTION, HOME_BSSID, BROADCAST,
                                       HOME_BSSID, csa_channel=13, signal=-29))
        elif kind == "auth_flood":
            for i in range(60):
                src = rand_mac()
                ts = t + i / 60
                out.append(FrameRecord(ts, SUBTYPE_AUTH, src, HOME_BSSID, HOME_BSSID, signal=-30))
                out.append(FrameRecord(ts + 0.003, SUBTYPE_ASSOC_REQ, src, HOME_BSSID,
                                       HOME_BSSID, signal=-30))
        elif kind == "beacon_flood":
            for i in range(50):
                bssid = rand_mac()
                ssid = rng.choice(["FREE_WIFI", "Hotspot", "Guest", "Net", "Wifi"]) + \
                    f"_{rng.randint(100, 999)}"
                out.append(FrameRecord(t + i / 50, SUBTYPE_BEACON, bssid, BROADCAST, bssid,
                                       ssid=ssid, channel=rng.choice([1, 6, 11]),
                                       security=Security("OPEN", "none", False),
                                       signal=-35 - rng.randint(0, 10)))

    t = float(cfg.start_ts)

    def run(seconds: int, kind: Optional[str]) -> None:
        nonlocal t
        for s in range(seconds):
            background(t)
            if kind:
                attack(kind, t)
            if kind is None and s == 12 and t - cfg.start_ts < cfg.baseline_seconds:
                innocent(t)
            t += 1.0

    run(cfg.baseline_seconds, None)
    for kind in cfg.attacks:
        run(cfg.attack_seconds, kind)
        run(cfg.quiet_seconds, None)

    out.sort(key=lambda r: r.ts)
    return out

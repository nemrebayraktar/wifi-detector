"""Turning detection windows into alerts, and delivering them.

Continuous attacks (deauth, authentication flood, beacon flood) open an
incident when they start, and close it after `quiet_windows` calm windows,
with totals: one "started" and one "ended" message, not one per window.

One-off findings (evil twin, karma, spoofed channel switch, attack chain)
are already de-duplicated by the detector and go out once each.

Every alert is also a plain dict in the shared Sentinel event format, so the
Sentinel Console (and anything else) can consume events from the Wi-Fi sensor
and Flood Detector alike:

    {"v": 1, "sensor": "wifi", "host": "kali", "kind": "deauth",
     "label": "Deauth attack", "state": "start" | "update" | "end" | "event",
     "severity": "high" | "medium", "ts": 1733241600.0,
     "title": "...", "text": "...", "details": {...}}

Delivery targets ("sinks"): console, JSON Lines file, Telegram, Sentinel
Console. A failing sink only prints a warning; detection never stops.
"""

from __future__ import annotations

import json
import os
import queue
import socket
import sys
import threading
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from .timeutil import fmt_datetime, fmt_time
from .wids import Finding, WifiWindow, label

EVENT_VERSION = 1
CONTINUOUS = ("deauth", "disassoc", "auth_flood", "beacon_flood")
ONE_OFF = ("evil_twin", "bssid_spoof", "karma", "csa", "attack_chain")
ICONS = {"deauth": "📡", "disassoc": "🔌", "auth_flood": "🌊", "beacon_flood": "📶",
         "evil_twin": "👯", "bssid_spoof": "🎭", "karma": "🎣", "csa": "🔀",
         "attack_chain": "⛓️"}


def default_lang() -> str:
    """Turkish if the system language is Turkish, else English."""
    for var in ("WD_LANG", "LC_ALL", "LC_MESSAGES", "LANG"):
        v = os.environ.get(var, "")
        if v:
            return "tr" if v.lower().startswith("tr") else "en"
    return "en"


def _host() -> str:
    try:
        return socket.gethostname()
    except OSError:  # pragma: no cover
        return "sensor"


# --------------------------------------------------------------------------- #
# Building events (every event carries English AND Turkish text)
# --------------------------------------------------------------------------- #
def _event(kind: str, state: str, ts: float, severity: str, title: Tuple[str, str],
           text: Tuple[str, str], details: dict, host: str) -> dict:
    return {"v": EVENT_VERSION, "type": "alert", "sensor": "wifi", "host": host,
            "kind": kind, "label": label(kind), "label_tr": label(kind, "tr"),
            "state": state, "severity": severity, "ts": ts,
            "title": title[0], "text": text[0], "title_tr": title[1], "text_tr": text[1],
            "details": details}


def _finding_text(kind: str, f: Finding) -> Tuple[str, str]:
    en = f"BSSID {f.bssid}"
    tr = f"BSSID {f.bssid}"
    if f.channel is not None:
        en += f", channel {f.channel}"
        tr += f", kanal {f.channel}"
    if f.signal is not None:
        en += f", {f.signal} dBm"
        tr += f", {f.signal} dBm"
    name = f'"{f.ssid}" ' if f.ssid and kind != "karma" else ""
    return f"{name}{en}: {f.reason}", f"{name}{tr}: {f.reason_tr or f.reason}"


@dataclass
class _Open:
    kind: str
    started: float
    last_seen: float
    windows: int = 0
    frames: int = 0
    peak: float = 0.0
    quiet: int = 0
    targets: Dict[str, int] = field(default_factory=dict)
    networks: set = field(default_factory=set)


def _who(mac: str, tr: bool) -> str:
    if mac == "ff:ff:ff:ff:ff:ff":
        return "tüm cihazlar (broadcast)" if tr else "all devices (broadcast)"
    return mac


class WifiAlerter:
    """Window stream in, events out (start / end / one-off)."""

    def __init__(self, quiet_windows: int = 2, host: Optional[str] = None) -> None:
        self.quiet_windows = quiet_windows
        self.host = host or _host()
        self.open: Dict[str, _Open] = {}
        self._deauth_started: Optional[float] = None
        self._chain_sent_for: Optional[float] = None

    # -- continuous incidents ---------------------------------------------- #
    def _measure(self, kind: str, w: WifiWindow):
        if kind in ("deauth", "disassoc"):
            st = getattr(w, kind)
            return st.is_attack, st.frames, st.rate
        if kind == "auth_flood":
            return w.auth_flood.is_attack, w.auth_flood.frames, w.auth_flood.rate
        return w.beacon_flood.is_attack, w.beacon_flood.new_bssids, \
            w.beacon_flood.new_bssids / w.span

    def _absorb(self, inc: _Open, w: WifiWindow) -> None:
        inc.windows += 1
        inc.last_seen = w.window_end
        inc.quiet = 0
        if inc.kind in ("deauth", "disassoc"):
            d = getattr(w, inc.kind)
            for mac, n in d.top_targets:
                inc.targets[mac] = inc.targets.get(mac, 0) + n
            inc.networks.update(d.networks)
        elif inc.kind == "auth_flood" and w.auth_flood.top_target:
            inc.networks.add(w.auth_flood.top_target)

    def _start_event(self, inc: _Open, w: WifiWindow) -> dict:
        k = inc.kind
        if k in ("deauth", "disassoc"):
            d = getattr(w, k)
            nets = ", ".join(d.networks) or "?"
            what = "deauthentication" if k == "deauth" else "disassociation"
            what_tr = "deauth" if k == "deauth" else "disassociation"
            en = (f"{d.rate:.0f} {what} frames/s on {nets}. Target: "
                  f"{', '.join(_who(m, False) for m, _ in d.top_targets[:2]) or '?'}. "
                  f"Reason code {d.top_reason or '?'}.")
            tr = (f"{nets} ağında saniyede {d.rate:.0f} {what_tr} çerçevesi. Hedef: "
                  f"{', '.join(_who(m, True) for m, _ in d.top_targets[:2]) or '?'}. "
                  f"Sebep kodu {d.top_reason_tr or '?'}.")
            if d.signal is not None:
                en += f" Strongest sender {d.signal} dBm."
                tr += f" En güçlü gönderen {d.signal} dBm (yakınlık ipucu)."
            details = {"rate": round(d.rate, 1), "networks": list(d.networks),
                       "targets": [m for m, _ in d.top_targets],
                       "senders": [m for m, _ in d.top_senders], "signal": d.signal}
        elif k == "auth_flood":
            a = w.auth_flood
            en = (f"{a.rate:.0f} join requests/s from {a.unique_sources} different "
                  f"addresses, aimed at {a.top_target or '?'}. The access point may stop "
                  f"accepting real devices.")
            tr = (f"{a.top_target or '?'} hedefine {a.unique_sources} farklı adresten "
                  f"saniyede {a.rate:.0f} sahte bağlantı isteği. Modem gerçek cihazları "
                  f"kabul edemez hale gelebilir.")
            details = {"rate": round(a.rate, 1), "sources": a.unique_sources,
                       "target": a.top_target}
        else:
            b = w.beacon_flood
            ex = ", ".join(b.samples[:3]) or "-"
            en = (f"{b.new_bssids} new access points appeared in {w.span:.0f}s "
                  f"(e.g. {ex}). Fake networks are flooding the Wi-Fi list.")
            tr = (f"{w.span:.0f} saniyede {b.new_bssids} yeni erişim noktası belirdi "
                  f"(ör. {ex}). Wi-Fi listesi sahte ağlarla dolduruluyor.")
            details = {"new_bssids": b.new_bssids, "samples": list(b.samples)}
        title = (f"{ICONS[k]} {label(k)} started", f"{ICONS[k]} {label(k, 'tr')} başladı")
        return _event(k, "start", w.window_end, "high", title, (en, tr), details, self.host)

    def _end_event(self, inc: _Open) -> dict:
        dur = max(inc.last_seen - inc.started, 0)
        span = f"{fmt_time(inc.started)} - {fmt_time(inc.last_seen)}"
        en = f"Lasted {dur:.0f}s ({span}), {inc.frames} frames, peak {inc.peak:.0f}/s."
        tr = f"{dur:.0f} sn sürdü ({span}), {inc.frames} çerçeve, zirve {inc.peak:.0f}/sn."
        details = {"duration": round(dur, 1), "frames": inc.frames,
                   "peak": round(inc.peak, 1), "started": inc.started}
        if inc.networks:
            en += f" Network: {', '.join(sorted(inc.networks))}."
            tr += f" Ağ: {', '.join(sorted(inc.networks))}."
        top = sorted(inc.targets.items(), key=lambda kv: -kv[1])[:3]
        if top:
            en += " Most targeted: " + ", ".join(f"{_who(m, False)} ({n})" for m, n in top) + "."
            tr += " En çok hedeflenen: " + ", ".join(f"{_who(m, True)} ({n})"
                                                   for m, n in top) + "."
        details.update(networks=sorted(inc.networks), targets=[m for m, _ in top])
        title = (f"✅ {label(inc.kind)} ended", f"✅ {label(inc.kind, 'tr')} bitti")
        return _event(inc.kind, "end", inc.last_seen, "medium", title, (en, tr), details,
                      self.host)

    # -- main entry --------------------------------------------------------- #
    def process(self, w: WifiWindow) -> List[dict]:
        events: List[dict] = []
        for kind in CONTINUOUS:
            active, frames, rate = self._measure(kind, w)
            inc = self.open.get(kind)
            if active:
                if inc is None:
                    inc = self.open[kind] = _Open(kind, w.window_start, w.window_end)
                    self._absorb(inc, w)
                    events.append(self._start_event(inc, w))
                    if kind in ("deauth", "disassoc"):
                        self._deauth_started = inc.started
                else:
                    self._absorb(inc, w)
                inc.frames += frames
                inc.peak = max(inc.peak, rate)
            elif inc is not None:
                inc.quiet += 1
                if inc.quiet >= self.quiet_windows:
                    events.append(self._end_event(inc))
                    del self.open[kind]

        for kind in ("evil_twin", "bssid_spoof", "karma", "csa"):
            for f in getattr(w, kind).findings:
                suffix = f': "{f.ssid}"' if kind in ("evil_twin", "bssid_spoof") and f.ssid else ""
                title = (f"{ICONS[kind]} {label(kind)}{suffix}",
                         f"{ICONS[kind]} {label(kind, 'tr')}{suffix}")
                events.append(_event(kind, "event", w.window_end, f.severity, title,
                                     _finding_text(kind, f),
                                     {"ssid": f.ssid, "bssid": f.bssid,
                                      "channel": f.channel, "signal": f.signal,
                                      "reason": f.reason}, self.host))
        # one chain alert per disconnect attack, not one per lure that follows it
        if w.attack_chain.is_attack and self._chain_sent_for != self._deauth_started:
            self._chain_sent_for = self._deauth_started
            ic = ICONS["attack_chain"]
            events.append(_event(
                "attack_chain", "event", w.window_end, "high",
                (f"{ic} HIGH PRIORITY: {label('attack_chain')}",
                 f"{ic} YÜKSEK ÖNCELİK: {label('attack_chain', 'tr')}"),
                (w.attack_chain.detail, w.attack_chain.detail_tr), {}, self.host))
        return events

    def close_all(self) -> List[dict]:
        out = [self._end_event(inc) for inc in self.open.values()]
        self.open.clear()
        return out


def status_message(w: WifiWindow, host: str, networks: int,
                   audits: Optional[list] = None, channel: Optional[int] = None) -> dict:
    """Per-window heartbeat for the console's live charts."""
    msg = {"v": EVENT_VERSION, "type": "status", "sensor": "wifi", "host": host,
           "ts": w.window_end, "learning": w.learning, "channel": channel,
           "attacks": w.attacks,
           "metrics": {"deauth_rate": round(w.deauth.rate, 2),
                       "disassoc_rate": round(w.disassoc.rate, 2),
                       "join_rate": round(w.auth_flood.rate, 2),
                       "beacon_rate": round(w.beacons / w.span, 2),
                       "new_aps": w.beacon_flood.new_bssids,
                       "networks": networks, "rogues": w.rogues_active}}
    if audits is not None:
        msg["audit"] = [{"ssid": a.ssid, "grade": a.grade, "security": a.security,
                         "pmf": a.pmf, "wps": a.wps, "channels": a.channels,
                         "signal": a.signal,
                         "issues": [f.title for f in a.findings if f.severity != "good"],
                         "issues_tr": [f.title_tr for f in a.findings
                                       if f.severity != "good"]}
                        for a in audits]
    return msg


def event_to_text(ev: dict, lang: str = "en") -> str:
    tr = lang == "tr"
    names = ({"wifi": "Wi-Fi sensörü", "flood": "Flood Detector"} if tr else
             {"wifi": "Wi-Fi sensor", "flood": "Flood Detector"})
    sensor = names.get(ev.get("sensor"), "Sensör" if tr else "Sensor")
    title = (ev.get("title_tr") if tr else None) or ev.get("title", "")
    text = (ev.get("text_tr") if tr else None) or ev.get("text", "")
    return f"{title}\n{fmt_datetime(ev['ts'])} · {sensor} @ {ev.get('host', '?')}\n{text}"


# --------------------------------------------------------------------------- #
# Sinks
# --------------------------------------------------------------------------- #
class ConsoleSink:
    COLORS = {"start": "\033[1;31m", "event": "\033[1;35m", "end": "\033[1;32m"}

    def __init__(self, color: Optional[bool] = None, stream=None, lang: str = "en") -> None:
        self.lang = lang
        self.stream = stream or sys.stdout
        self.color = self.stream.isatty() if color is None else color

    def send(self, ev: dict) -> None:
        text = event_to_text(ev, self.lang)
        if self.color:
            text = f"{self.COLORS.get(ev['state'], '')}{text}\033[0m"
        try:
            print(text + "\n", file=self.stream, flush=True)
        except UnicodeEncodeError:   # old Windows consoles
            print(text.encode("ascii", "replace").decode() + "\n", file=self.stream)


class JsonlSink:
    def __init__(self, path: str) -> None:
        self.path = path
        directory = os.path.dirname(os.path.abspath(path))
        os.makedirs(directory, exist_ok=True)

    def write(self, record: dict) -> None:
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    def send(self, ev: dict) -> None:
        self.write(ev)


class _Background:
    """Deliver over the network from a worker thread, so a slow or dead
    endpoint never delays detection. With retry=True, undelivered alerts wait
    (in order) and are retried with growing pauses until the network is back."""

    def __init__(self, deliver: Callable[[dict], None], name: str, retry: bool = False) -> None:
        self._deliver = deliver
        self._name = name
        self._retry = retry
        self._closing = threading.Event()
        self._offline = False
        self.retry_delay = 5.0
        self._q: "queue.Queue[Optional[dict]]" = queue.Queue(maxsize=200)
        self._t = threading.Thread(target=self._loop, daemon=True)
        self._t.start()

    def _loop(self) -> None:
        while True:
            ev = self._q.get()
            if ev is None:
                return
            delay = self.retry_delay
            while True:
                try:
                    self._deliver(ev)
                    if self._offline:
                        print(f"[info] {self._name} reachable again, sending queued alerts.",
                              file=sys.stderr)
                        self._offline = False
                    break
                except Exception as exc:  # never stop detection
                    if not self._offline:
                        print(f"[warn] {self._name} delivery failed: {exc}"
                              + (" (queued, will retry)" if self._retry else ""),
                              file=sys.stderr)
                        self._offline = self._retry
                    stale = isinstance(ev, dict) and ev.get("type") == "status"
                    if not self._retry or stale or self._closing.wait(delay):
                        break
                    delay = min(delay * 2, 300.0)

    def send(self, ev: dict) -> None:
        try:
            self._q.put_nowait(ev)
        except queue.Full:
            if not getattr(self, "_full_warned", False):
                print(f"[warn] {self._name} queue full, newest alerts dropped", file=sys.stderr)
                self._full_warned = True

    @property
    def queued(self) -> int:
        return self._q.qsize()

    def close(self, timeout: float = 5.0) -> None:
        self._q.put(None)
        self._t.join(timeout)
        self._closing.set()


def telegram_from_env() -> Optional[tuple]:
    env = os.environ
    token = (env.get("WD_TELEGRAM_TOKEN") or env.get("FD_TELEGRAM_TOKEN") or "").strip()
    chat = (env.get("WD_TELEGRAM_CHAT_ID") or env.get("FD_TELEGRAM_CHAT_ID") or "").strip()
    return (token, chat) if token and chat else None


class TelegramSink(_Background):
    """Telegram bot. Reads WD_TELEGRAM_TOKEN / WD_TELEGRAM_CHAT_ID, or the Flood
    Detector's FD_TELEGRAM_* names, so one bot can serve both sensors."""

    api_base = "https://api.telegram.org"

    def __init__(self, token: str, chat_id: str, timeout: float = 8.0,
                 lang: str = "en") -> None:
        self.token, self.chat_id, self.timeout, self.lang = token, chat_id, timeout, lang
        super().__init__(self._post, "Telegram", retry=True)

    @classmethod
    def from_env(cls, lang: str = "en") -> "TelegramSink":
        creds = telegram_from_env()
        if creds is None:
            raise ValueError("Telegram needs WD_TELEGRAM_TOKEN and WD_TELEGRAM_CHAT_ID "
                             "(or the Flood Detector's FD_TELEGRAM_TOKEN / "
                             "FD_TELEGRAM_CHAT_ID) environment variables.")
        return cls(*creds, lang=lang)

    def _post(self, ev: dict) -> None:
        url = f"{self.api_base}/bot{self.token}/sendMessage"
        data = urllib.parse.urlencode({"chat_id": self.chat_id,
                                       "text": event_to_text(ev, self.lang)}).encode()
        with urllib.request.urlopen(url, data=data, timeout=self.timeout) as resp:
            resp.read()


class ConsoleSender(_Background):
    """POST events to the Sentinel Console (or any webhook) as JSON."""

    def __init__(self, url: str, key: str = "", timeout: float = 5.0) -> None:
        url = url.rstrip("/")
        if not url.endswith("/api/events"):
            url += "/api/events"
        if "://" not in url:
            url = "http://" + url
        self.url, self.key, self.timeout = url, key, timeout
        super().__init__(self._post, "Sentinel Console", retry=True)

    def _post(self, ev: dict) -> None:
        req = urllib.request.Request(
            self.url, data=json.dumps(ev).encode(), method="POST",
            headers={"Content-Type": "application/json", "X-Sentinel-Key": self.key})
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            resp.read()


class AlertHub:
    def __init__(self, sinks: Optional[list] = None) -> None:
        self.sinks = list(sinks or [])

    def send(self, ev: dict) -> None:
        for s in self.sinks:
            try:
                s.send(ev)
            except Exception as exc:
                print(f"[warn] alert sink failed: {exc}", file=sys.stderr)

    def close(self) -> None:
        for s in self.sinks:
            close = getattr(s, "close", None)
            if close:
                close()

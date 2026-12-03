"""Sentinel Console: one screen for every sensor.

    sentinel-console                     # dashboard on http://localhost:8787
    sentinel-console --telegram          # ...and forward alerts to Telegram

Sensors (the Wi-Fi Detector, Flood Detector) POST events to /api/events with
the shared key; the console shows them live, pops a native notification with
sound on this computer (macOS, Windows, Linux), and optionally forwards them
to Telegram, so the Telegram bot is configured in one place only.

Standard library only. Nothing is written to disk unless you pass --history.
"""

from __future__ import annotations

import argparse
import hmac
import ipaddress
import json
import os
import secrets
import socket
import sys
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Deque, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from . import __version__
from .notify import DesktopNotifier

STATIC = Path(__file__).with_name("static")
MAX_BODY = 64 * 1024
OFFLINE_AFTER = 20.0          # seconds without a message -> sensor shown offline
SENSOR_NAMES = {"wifi": "Wi-Fi Detector", "flood": "Flood Detector", "phone": "Phone",
                "host": "Host Guard (HIDS)", "console": "Console"}


def _clip(v, n: int = 300):
    return v[:n] if isinstance(v, str) else v


def _sanitize(msg: dict) -> Optional[dict]:
    """Accept only well-formed v1 messages; clip strings so a bad sender can't
    bloat memory or the page."""
    if not isinstance(msg, dict) or msg.get("v") != 1:
        return None
    if msg.get("type") not in ("alert", "status"):
        return None
    out = {k: _clip(msg.get(k), 600 if k.startswith("text") else 120)
           for k in ("type", "sensor", "host", "kind", "label", "label_tr", "state",
                     "severity", "title", "text", "title_tr", "text_tr")}
    try:
        out["ts"] = float(msg.get("ts") or time.time())
    except (TypeError, ValueError):
        out["ts"] = time.time()
    out["sensor"] = out["sensor"] or "unknown"
    out["host"] = out["host"] or "?"
    for k in ("details", "metrics"):
        if isinstance(msg.get(k), dict):
            out[k] = {str(a)[:40]: b for a, b in list(msg[k].items())[:30]
                      if isinstance(b, (int, float, str, bool, list, type(None)))}
    for k in ("learning", "channel", "attacks", "iface", "mode"):
        if k in msg:
            out[k] = msg[k] if not isinstance(msg[k], str) else _clip(msg[k], 60)
    if isinstance(msg.get("audit"), list):
        out["audit"] = msg["audit"][:40]
    return out


class Store:
    def __init__(self, max_alerts: int = 500, max_points: int = 360) -> None:
        self.lock = threading.Lock()
        self.seq = 0
        self.alerts: Deque[dict] = deque(maxlen=max_alerts)
        self.sensors: Dict[Tuple[str, str], dict] = {}
        self.series: Dict[Tuple[str, str], Deque[dict]] = {}
        self.active: Dict[Tuple[str, str, str], dict] = {}
        self.totals: Dict[str, int] = {}
        self.max_points = max_points
        self.started = time.time()

    def add(self, msg: dict) -> dict:
        key = (msg["sensor"], msg["host"])
        now = time.time()
        with self.lock:
            sensor = self.sensors.setdefault(key, {"sensor": msg["sensor"],
                                                   "host": msg["host"], "first_seen": now})
            sensor["last_seen"] = now
            if msg["type"] == "status":
                if "audit" not in msg and "audit" in (sensor.get("status") or {}):
                    msg["audit"] = sensor["status"]["audit"]      # keep the last audit
                sensor["status"] = msg
                pts = self.series.setdefault(key, deque(maxlen=self.max_points))
                pts.append({"ts": msg["ts"], **(msg.get("metrics") or {})})
                return msg
            self.seq += 1
            msg["id"] = self.seq
            self.alerts.append(msg)
            akey = (msg["sensor"], msg["host"], msg.get("kind") or "")
            if msg.get("state") == "start":
                self.active[akey] = msg
            elif msg.get("state") == "end":
                self.active.pop(akey, None)
            if msg.get("state") in ("start", "event"):
                k = msg.get("kind") or "other"
                self.totals[k] = self.totals.get(k, 0) + 1
            return msg

    def snapshot(self, after: int = 0) -> dict:
        now = time.time()
        with self.lock:
            sensors = []
            for key, s in self.sensors.items():
                if s["sensor"] == "console":
                    continue
                st = s.get("status") or {}
                sensors.append({
                    "sensor": s["sensor"], "host": s["host"],
                    "name": SENSOR_NAMES.get(s["sensor"], s["sensor"]),
                    "online": now - s["last_seen"] < OFFLINE_AFTER,
                    "last_seen": s["last_seen"], "status": st,
                    "series": list(self.series.get(key, ())),
                })
            alerts = [a for a in self.alerts if a["id"] > after][-200:]
            return {"now": now, "version": __version__, "seq": self.seq,
                    "sensors": sensors, "alerts": alerts,
                    "active": list(self.active.values()), "totals": dict(self.totals),
                    "uptime": now - self.started}


class Console:
    """Glue: store + desktop popups + Telegram + optional history file."""

    def __init__(self, key: str, notifier: Optional[DesktopNotifier] = None,
                 telegram=None, history: Optional[str] = None,
                 popups_for_end: bool = False, lang: str = "en") -> None:
        self.key = key
        self.lang = lang
        self.store = Store()
        self.notifier = notifier
        self.telegram = telegram
        self.history = history
        self.popups_for_end = popups_for_end
        self.port = 8787
        self.listen_host = "0.0.0.0"
        self.addresses: List[str] = []
        from .phone import PhoneWatch
        self.phone = PhoneWatch()
        self.phone_lock = threading.Lock()
        self.sms_counts: Dict[str, int] = {}

    def sms(self, device: str, sender: str, text: str, ts: Optional[float] = None) -> List[dict]:
        """One forwarded SMS from a phone. Returns the alerts it caused."""
        device = (device or "phone").strip()[:40] or "phone"
        with self.phone_lock:
            alerts = self.phone.add(device, sender, text or "", ts)
            self.sms_counts[device] = self.sms_counts.get(device, 0) + 1
            bomb = self.phone.bombs.get(device)
            status = {"v": 1, "type": "status", "sensor": "phone", "host": device,
                      "ts": time.time(),
                      "metrics": {"sms": self.sms_counts[device],
                                  "codes": bomb.count if bomb else 0,
                                  "bomb": 1 if bomb else 0}}
        self.ingest(status)
        return [self.ingest(a) for a in alerts]

    def phone_tick(self) -> None:
        with self.phone_lock:
            alerts = self.phone.tick()
        for a in alerts:
            self.ingest(a)

    def ingest(self, raw: dict) -> Optional[dict]:
        msg = _sanitize(raw)
        if msg is None:
            return None
        msg = self.store.add(msg)
        if msg["type"] != "alert":
            return msg
        state = msg.get("state")
        sensor = SENSOR_NAMES.get(msg["sensor"], msg["sensor"])
        tr = self.lang == "tr"
        title = (msg.get("title_tr") if tr else None) or msg.get("title") or "Alert"
        text = (msg.get("text_tr") if tr else None) or msg.get("text") or ""
        body = f"{text}\n{sensor} @ {msg['host']}"
        if self.notifier is not None and (state != "end" or self.popups_for_end):
            self.notifier.notify(title, body,
                                 urgent=state != "end",
                                 key=f"{msg['sensor']}:{msg.get('kind')}:{state}")
        if self.telegram is not None:
            self.telegram.send(msg)
        if self.history:
            try:
                with open(self.history, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(msg, ensure_ascii=False) + "\n")
            except OSError as exc:
                print(f"[warn] history write failed: {exc}", file=sys.stderr)
        when = time.strftime("%H:%M:%S", time.localtime(msg["ts"]))
        print(f"{when}  {title}  [{sensor} @ {msg['host']}]", flush=True)
        return msg

    def test_alert(self) -> dict:
        return self.ingest({"v": 1, "type": "alert", "sensor": "console",
                            "host": socket.gethostname(), "kind": "test",
                            "label": "Test", "state": "event", "severity": "medium",
                            "ts": time.time(), "title": "🔔 Sentinel Console test",
                            "text": "Notifications, sound and Telegram are working.",
                            "title_tr": "🔔 Sentinel Console testi",
                            "text_tr": "Bildirim, ses ve Telegram çalışıyor.",
                            "details": {}})

    def check_key(self, given: str) -> bool:
        return bool(self.key) and hmac.compare_digest(given.encode(), self.key.encode())


def _parse_sms_body(raw: str, ctype: str) -> dict:
    """Accept JSON, form-encoded, or plain text (the whole body is the message)."""
    raw = raw.strip()
    if not raw:
        return {}
    if raw.startswith("{"):
        try:
            d = json.loads(raw)
            if isinstance(d, dict):
                return {"text": str(d.get("text") or d.get("message") or d.get("msg") or ""),
                        "from": str(d.get("from") or d.get("sender") or "?"),
                        "device": str(d.get("device") or "phone")}
        except ValueError:
            pass
    if "application/x-www-form-urlencoded" in ctype or ("=" in raw and "&" in raw and "\n" not in raw):
        q = parse_qs(raw)
        if q.get("text") or q.get("msg"):
            return {"text": (q.get("text") or q.get("msg"))[0], "from": (q.get("from") or ["?"])[0],
                    "device": (q.get("device") or ["phone"])[0]}
    return {"text": raw, "from": "?", "device": "phone"}


def _is_local(addr: str) -> bool:
    try:
        return ipaddress.ip_address(addr.split("%")[0]).is_loopback
    except ValueError:
        return False


def make_handler(console: Console):
    class Handler(BaseHTTPRequestHandler):
        server_version = f"SentinelConsole/{__version__}"

        def log_message(self, fmt, *args):   # keep the terminal for alerts
            pass

        # -- helpers ------------------------------------------------------- #
        def _key(self) -> str:
            q = parse_qs(urlparse(self.path).query)
            return self.headers.get("X-Sentinel-Key") or (q.get("key") or [""])[0]

        def _authorized(self, write: bool) -> bool:
            if console.check_key(self._key()):
                return True
            # The dashboard on this same computer needs no key; sensors always do.
            return (not write) and _is_local(self.client_address[0])

        def _send(self, code: int, body: bytes, ctype: str = "application/json") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, obj) -> None:
            self._send(code, json.dumps(obj, ensure_ascii=False).encode())

        # -- routes -------------------------------------------------------- #
        def do_GET(self) -> None:
            url = urlparse(self.path)
            if url.path in ("/", "/index.html"):
                if not self._authorized(write=False):
                    return self._send(401, b"Sentinel Console: open this page with "
                                           b"?key=YOUR_KEY", "text/plain; charset=utf-8")
                html = (STATIC / "index.html").read_bytes()
                return self._send(200, html, "text/html; charset=utf-8")
            if url.path == "/api/state":
                if not self._authorized(write=False):
                    return self._json(401, {"error": "key required"})
                q = parse_qs(url.query)
                try:
                    after = int((q.get("after") or ["0"])[0])
                except ValueError:
                    after = 0
                snap = console.store.snapshot(after)
                if _is_local(self.client_address[0]):
                    # only this computer's own browser gets the hints to connect sensors
                    remote = console.listen_host in ("0.0.0.0", "::")
                    snap["connect"] = {"key": console.key, "port": console.port,
                                       "addresses": console.addresses if remote else [],
                                       "remote": remote}
                return self._json(200, snap)
            if url.path == "/phone":
                if not self._authorized(write=False):
                    return self._send(401, b"Sentinel Console: open /phone?key=YOUR_KEY",
                                      "text/plain; charset=utf-8")
                return self._send(200, (STATIC / "phone.html").read_bytes(),
                                  "text/html; charset=utf-8")
            if url.path == "/api/sms":            # GET form for simple automation apps
                if not self._authorized(write=True):
                    return self._json(401, {"error": "key required"})
                q = parse_qs(url.query)
                text = (q.get("text") or q.get("msg") or [""])[0]
                if not text:
                    return self._json(400, {"error": "text missing"})
                n = console.sms((q.get("device") or ["phone"])[0], (q.get("from") or ["?"])[0],
                                text)
                return self._json(200, {"ok": True, "alerts": len(n)})
            if url.path == "/api/phone":
                if not self._authorized(write=False):
                    return self._json(401, {"error": "key required"})
                with console.phone_lock:
                    return self._json(200, console.phone.state())
            if url.path == "/api/health":
                return self._json(200, {"ok": True, "version": __version__})
            self._json(404, {"error": "not found"})

        def do_POST(self) -> None:
            url = urlparse(self.path)
            if url.path == "/api/test":
                if not self._authorized(write=False):
                    return self._json(401, {"error": "key required"})
                console.test_alert()
                return self._json(200, {"ok": True})
            if url.path in ("/api/sms", "/api/check"):
                if not self._authorized(write=(url.path == "/api/sms")):
                    return self._json(401, {"error": "wrong or missing key"})
                try:
                    length = min(int(self.headers.get("Content-Length") or 0), MAX_BODY)
                except ValueError:
                    length = 0
                raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
                data = _parse_sms_body(raw, self.headers.get("Content-Type", ""))
                if url.path == "/api/check":
                    from .phish import ADVICE_EN, ADVICE_TR, analyse_text
                    d = analyse_text(data.get("text", "")).to_dict()
                    d["advice"] = {"en": ADVICE_EN, "tr": ADVICE_TR}
                    return self._json(200, d)
                if not data.get("text"):
                    return self._json(400, {"error": "text missing"})
                q = parse_qs(url.query)
                sender = (self.headers.get("X-From") or (q.get("from") or [""])[0]
                          or data.get("from") or "?")
                device = (self.headers.get("X-Device") or (q.get("device") or [""])[0]
                          or data.get("device") or "phone")
                n = console.sms(device, sender, data["text"])
                return self._json(200, {"ok": True, "alerts": len(n)})
            if url.path != "/api/events":
                return self._json(404, {"error": "not found"})
            if not self._authorized(write=True):
                return self._json(401, {"error": "wrong or missing X-Sentinel-Key"})
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if length <= 0 or length > MAX_BODY:
                return self._json(413, {"error": "bad body size"})
            try:
                payload = json.loads(self.rfile.read(length))
            except (ValueError, UnicodeDecodeError):
                return self._json(400, {"error": "invalid JSON"})
            items = payload if isinstance(payload, list) else [payload]
            accepted = sum(1 for m in items[:50] if console.ingest(m) is not None)
            self._json(200 if accepted else 400, {"accepted": accepted})

    return Handler


def local_addresses() -> List[str]:
    addrs = set()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))           # no packet is sent
        addrs.add(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            addrs.add(info[4][0])
    except OSError:
        pass
    return sorted(a for a in addrs if not a.startswith("127."))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sentinel-console",
        description="Live dashboard + desktop/Telegram alerts for Wi-Fi Detector and "
                    "Flood Detector sensors.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("--host", default="0.0.0.0",
                   help="address to listen on (0.0.0.0 = reachable from your VM / LAN; "
                        "127.0.0.1 = this computer only)")
    p.add_argument("--port", type=int, default=8787)
    p.add_argument("--key", help="shared key sensors must send (default: SENTINEL_KEY "
                                 "env var, or a random one printed at start)")
    p.add_argument("--telegram", action="store_true",
                   help="forward alerts to Telegram (FD_/WD_TELEGRAM_TOKEN and _CHAT_ID)")
    p.add_argument("--no-popups", action="store_true", help="no desktop notifications")
    p.add_argument("--no-sound", action="store_true", help="popups without sound")
    p.add_argument("--popup-ended", action="store_true",
                   help="also pop up when an attack ends (default: dashboard only)")
    p.add_argument("--history", metavar="FILE.jsonl", help="also save alerts to a file")
    p.add_argument("--test", action="store_true",
                   help="send one test notification at start")
    p.add_argument("--open", action="store_true", help="open the dashboard in a browser")
    p.add_argument("--demo-sms", action="store_true",
                   help="simulate an SMS bomb on a fake phone (no real SMS is sent)")
    p.add_argument("--lang", choices=("en", "tr"), default=None,
                   help="language of popups and Telegram messages (default: system "
                        "language); the dashboard has its own TR/EN switch")
    return p


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except AttributeError:  # pragma: no cover
            pass
    args = build_parser().parse_args(argv)
    key = args.key or os.environ.get("SENTINEL_KEY") or secrets.token_urlsafe(12)
    from wifi_detector.alerts import default_lang
    lang = args.lang or default_lang()
    tr = lang == "tr"

    telegram = None
    if args.telegram:
        from wifi_detector.alerts import TelegramSink
        try:
            telegram = TelegramSink.from_env(lang)
        except ValueError as exc:
            sys.exit(f"error: {exc}")
    notifier = None if args.no_popups else DesktopNotifier(sound=not args.no_sound)
    console = Console(key, notifier, telegram, args.history, args.popup_ended, lang)

    try:
        server = ThreadingHTTPServer((args.host, args.port), make_handler(console))
    except OSError as exc:
        sys.exit(f"error: can't listen on {args.host}:{args.port} ({exc}). "
                 f"Is it already running? Try --port 8788")
    server.daemon_threads = True
    console.port, console.listen_host = args.port, args.host
    console.addresses = local_addresses() if args.host in ("0.0.0.0", "::") else []

    url = f"http://localhost:{args.port}"
    print(f"Sentinel Console {__version__}")
    print(f"  {'Panel     ' if tr else 'Dashboard '}: {url}")
    print(f"  {'Telefon   ' if tr else 'Phone     '}: http://<{'bu-bilgisayarin-IP' if tr else 'this-computer-IP'}>:{args.port}/phone?key={key}")
    print(f"  {'Anahtar   ' if tr else 'Key       '}: {key}")
    if args.host in ("0.0.0.0", "::"):
        for a in console.addresses:
            print(f"  {'Sensörler ' if tr else 'Sensors   '}: --console http://{a}:{args.port}"
                  f" --console-key {key}")
        print(f"  (UTM 'Shared Network' VM'leri bu Mac'e genelde "
              f"http://192.168.64.1:{args.port} adresinden ulaşır)" if tr else
              f"  (UTM 'Shared Network' VMs usually reach this Mac at "
              f"http://192.168.64.1:{args.port})")
    on, off = ("açık", "kapalı") if tr else ("on", "off")
    print(f"  {'Bildirim  ' if tr else 'Popups    '}: {notifier.method if notifier else off}"
          f"{(' + ses' if tr else ' + sound') if notifier and notifier.sound else ''} | "
          f"Telegram: {on if telegram else off}")
    print("Sensörler bekleniyor... (durdurmak için Ctrl+C)\n" if tr else
          "Waiting for sensors... (Ctrl+C to stop)\n")
    if args.open:
        import webbrowser
        webbrowser.open(url)
    if args.test:
        console.test_alert()

    def ticker() -> None:
        while True:
            time.sleep(30)
            try:
                console.phone_tick()
            except Exception as exc:  # pragma: no cover
                print(f"[warn] phone tick: {exc}", file=sys.stderr)
    threading.Thread(target=ticker, daemon=True).start()
    if args.demo_sms:
        from .phone import demo_flood

        def flood() -> None:
            time.sleep(2)
            print("Simulated SMS bomb started (no real SMS is sent)." if not tr else
                  "Simüle SMS bombası başladı (gerçek SMS gönderilmez).")
            t0 = time.time()
            for sender, text, ts in demo_flood("demo-phone", t0):
                time.sleep(max(0.0, (ts - t0) / 20 - (time.time() - t0)))
                console.sms("demo-phone", sender, text)
            console.phone.quiet = 15
            time.sleep(20)
            console.phone_tick()
        threading.Thread(target=flood, daemon=True).start()
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        print("\nDurduruldu." if tr else "\nStopped.")
    finally:
        server.server_close()
        if telegram is not None:
            telegram.close()
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

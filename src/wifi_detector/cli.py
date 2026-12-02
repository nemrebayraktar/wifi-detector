"""wifi-detector command line.

    wifi-detector demo                      simulated attacks, any OS, no root
    wifi-detector simulate -o demo.pcap     export the demo to a capture file
    wifi-detector replay capture.cap        analyse airodump-ng / Wireshark captures
    wifi-detector monitor --iface wlan0mon  live sensor (Linux, root)
    wifi-detector audit --iface wlan0mon    scan and grade nearby networks
"""

from __future__ import annotations

import argparse
import os
import sys
import threading
import time
from typing import List, Optional

from . import __version__
from .alerts import (AlertHub, ConsoleSender, ConsoleSink, JsonlSink, TelegramSink,
                     WifiAlerter, default_lang, status_message)
from .audit import audit_networks
from .report import build_report
from .timeutil import fmt_time
from .wids import WifiConfig, WifiDetector, WifiWindow, label, run_frames

LANG = "en"


def T(en: str, tr: str) -> str:
    """Pick the message in the user's language (--lang, or the system language)."""
    return tr if LANG == "tr" else en


# --------------------------------------------------------------------------- #
# Shared helpers
# --------------------------------------------------------------------------- #
def _config(args) -> WifiConfig:
    return WifiConfig(
        window_seconds=args.window,
        deauth_threshold=args.deauth_threshold,
        disassoc_threshold=args.disassoc_threshold,
        auth_threshold=args.auth_threshold,
        beacon_flood_threshold=args.beacon_threshold,
        karma_ssid_threshold=args.karma_threshold,
        learn_seconds=args.learn,
        watch_ssids=set(args.ssid) if args.ssid else None,
        trusted_bssids={b.lower() for b in (args.trust or [])},
    )


def _hub(args, console: bool = True) -> AlertHub:
    sinks: list = []
    if console:
        sinks.append(ConsoleSink(lang=args.lang))
    if getattr(args, "log_file", None):
        sinks.append(JsonlSink(args.log_file))
    if getattr(args, "telegram", False):
        try:
            sinks.append(TelegramSink.from_env(args.lang))
        except ValueError as exc:
            sys.exit(T(f"error: {exc}", "hata: Telegram için WD_TELEGRAM_TOKEN ve "
                       "WD_TELEGRAM_CHAT_ID (ya da FD_TELEGRAM_*) ortam değişkenleri gerekli."))
    if getattr(args, "console", None):
        key = args.console_key or os.environ.get("SENTINEL_KEY", "")
        sinks.append(ConsoleSender(args.console, key))
    return AlertHub(sinks)


def _status_sender(hub: AlertHub) -> Optional[ConsoleSender]:
    for s in hub.sinks:
        if isinstance(s, ConsoleSender):
            return s
    return None


def _print_audit(audits, lang: str) -> None:
    if not audits:
        print(T("No networks to audit (none were seen during the learning period).",
                "Denetlenecek ağ yok (öğrenme süresinde hiç ağ görülmedi)."))
        return
    tr = lang == "tr"
    print("\n" + ("Ağ güvenlik denetimi" if tr else "Network security audit"))
    print("-" * 72)
    for a in audits:
        sig = f"{a.signal} dBm" if a.signal is not None else "?"
        chans = ",".join(map(str, a.channels)) or "?"
        print(f"  [{a.grade}] {a.ssid[:24]:<24} {a.security:<10} PMF {a.pmf:<8} "
              f"WPS {'on ' if a.wps else 'off'} ch {chans:<6} {sig}")
        for f in a.findings:
            if f.severity == "good":
                continue
            print(f"       - {f.title_tr if tr else f.title}: {f.fix_tr if tr else f.fix}")
    print()


def _finish(args, windows, events, detector, source: str) -> None:
    audits = audit_networks(detector.networks, args.ssid or None)
    if not args.no_audit:
        _print_audit(audits, args.lang)
    if args.report:
        with open(args.report, "w", encoding="utf-8") as fh:
            fh.write(build_report(windows, events, audits, source, args.lang))
        print(T(f"Report written: {args.report}", f"Rapor yazıldı: {args.report}"))


def _run_offline(args, frames, source: str) -> int:
    detector = WifiDetector(_config(args))
    alerter = WifiAlerter(args.quiet_windows)
    hub = _hub(args)
    sender = _status_sender(hub)
    windows = run_frames(detector, frames)
    events: List[dict] = []
    for w in windows:
        evs = alerter.process(w)
        for ev in evs:
            hub.send(ev)
        events += evs
        if sender is not None:
            sender.send(status_message(w, alerter.host, sum(1 for n in detector.networks.values() if n.learned),
                                       audit_networks(detector.networks) if not w.learning
                                       else None))
        if args.pace:
            time.sleep(args.pace)
    for ev in alerter.close_all():
        hub.send(ev)
        events.append(ev)
    hub.close()
    if not events:
        print(T("No attacks detected.", "Saldırı tespit edilmedi."))
    _finish(args, windows, events, detector, source)
    return 0


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #
def cmd_demo(args) -> int:
    from .simulator import ALL_ATTACKS, WifiScenario, generate
    attacks = tuple(args.attacks.split(",")) if args.attacks else ALL_ATTACKS
    bad = [a for a in attacks if a not in ALL_ATTACKS]
    if bad:
        sys.exit(T(f"error: unknown attack(s) {bad}; choose from {', '.join(ALL_ATTACKS)}",
                   f"hata: bilinmeyen saldırı {bad}; seçenekler: {', '.join(ALL_ATTACKS)}"))
    frames = generate(WifiScenario(attacks=attacks, start_ts=time.time() - 300))
    print(T(f"Simulated {len(frames)} Wi-Fi management frames "
            f"(home network 'EvimWiFi', attacks: {', '.join(attacks)}).\n",
            f"{len(frames)} Wi-Fi yönetim çerçevesi simüle edildi (ev ağı 'EvimWiFi', "
            f"saldırılar: {', '.join(label(a, 'tr') for a in attacks)}).\n"))
    return _run_offline(args, frames, "simulation")


def cmd_simulate(args) -> int:
    from .capture import write_frames
    from .simulator import ALL_ATTACKS, WifiScenario, generate
    attacks = tuple(args.attacks.split(",")) if args.attacks else ALL_ATTACKS
    n = write_frames(generate(WifiScenario(attacks=attacks, start_ts=time.time())),
                     args.output)
    print(T(f"Wrote {n} frames to {args.output} (open it in Wireshark, or: "
            f"wifi-detector replay {args.output})",
            f"{n} çerçeve {args.output} dosyasına yazıldı (Wireshark ile aç ya da: "
            f"wifi-detector replay {args.output})"))
    return 0


def cmd_replay(args) -> int:
    from .capture import read_frames
    frames = read_frames(args.file)
    if not frames:
        print(T("No 802.11 management frames found. Was the capture made in monitor mode?",
                "802.11 yönetim çerçevesi bulunamadı. Kayıt monitor modda mı alındı?"))
        return 1
    print(T(f"Read {len(frames)} management frames from {args.file}.\n",
            f"{args.file} dosyasından {len(frames)} yönetim çerçevesi okundu.\n"))
    return _run_offline(args, frames, args.file)


def _require_root() -> None:
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        sys.exit(T("error: live capture needs root: sudo wifi-detector ...  "
                   "(or use 'demo' / 'replay' without root)",
                   "hata: canlı dinleme root ister: sudo wifi-detector ...  "
                   "('demo' ve 'replay' root istemez)"))


def _locate_ssid(session, ssids: List[str], seconds: float) -> Optional[int]:
    """Hop channels briefly and return the channel the SSID beacons on."""
    from .capture import live_frames
    from .iface import ChannelHopper
    found: dict = {}

    def on_frame(rec) -> None:
        if rec.is_beacon and rec.ssid in ssids and rec.channel:
            found.setdefault(rec.channel, 0)
            found[rec.channel] += 1

    chans = session.channels()
    print(T(f"Looking for {', '.join(ssids)} on {len(chans)} channels "
            f"({min(chans)}-{max(chans)})...",
            f"{', '.join(ssids)} {len(chans)} kanalda aranıyor ({min(chans)}-{max(chans)})..."))
    hopper = ChannelHopper(session, chans, dwell=0.3).start()
    try:
        live_frames(session.iface, duration=seconds, on_frame=on_frame)
    finally:
        hopper.stop()
    return max(found, key=found.get) if found else None


def cmd_monitor(args, audit_only: bool = False) -> int:
    from .capture import live_frames
    from .iface import ChannelHopper, InterfaceError, MonitorSession
    _require_root()
    cfg = _config(args)
    detector = WifiDetector(cfg)
    alerter = WifiAlerter(args.quiet_windows)
    hub = _hub(args)
    sender = _status_sender(hub)
    windows: List[WifiWindow] = []
    events: List[dict] = []
    lock = threading.Lock()
    stop = threading.Event()
    hopper = None
    state = {"channel": None, "warned": False}

    try:
        with MonitorSession(args.iface, lang=LANG) as session:
            if args.channel:
                if session.shared:
                    print(T(f"Note: you asked for channel {args.channel}; this also moves "
                            f"{args.iface} for any other tool using it.",
                            f"Not: {args.channel}. kanalı istedin; {args.iface} arayüzünü "
                            f"kullanan diğer araçlar da bu kanala geçer."))
                if not session.set_channel(args.channel):
                    sys.exit(T(f"error: can't tune {args.iface} to channel {args.channel}",
                               f"hata: {args.iface} {args.channel}. kanala ayarlanamadı "
                               f"(adaptör bu kanalı desteklemiyor olabilir)"))
            elif args.ssid and not session.shared and not args.hop and not audit_only:
                ch = _locate_ssid(session, args.ssid, args.scan_seconds)
                if ch:
                    session.set_channel(ch)
                    print(T(f"Found {args.ssid[0]} on channel {ch}; staying there.",
                            f"{args.ssid[0]} {ch}. kanalda bulundu; orada dinleniyor."))
                else:
                    print(T(f"[warn] {', '.join(args.ssid)} not seen; staying on the "
                            f"current channel. Use --channel N if you know it.",
                            f"[uyarı] {', '.join(args.ssid)} görülmedi; mevcut kanalda "
                            f"kalınıyor. Kanalı biliyorsan --channel N ver."))
            if args.hop or audit_only:
                hopper = ChannelHopper(session, session.channels(), dwell=args.dwell).start()
            state["channel"] = session.current_channel()

            mode = (T("all channels (hopping)", "tüm kanallar (geziniyor)") if hopper else
                    T(f"channel {state['channel'] or '?'}", f"kanal {state['channel'] or '?'}"))
            if audit_only:
                print(T(f"Scanning {mode} for {args.duration:.0f}s...",
                        f"{mode} {args.duration:.0f} sn taranıyor..."))
            else:
                print(T(f"Wi-Fi sensor running on {args.iface}, {mode}. Learning the "
                        f"neighbourhood for {cfg.learn_seconds:.0f}s, then alerting. "
                        f"Ctrl+C to stop.\n",
                        f"Wi-Fi sensörü {args.iface} üzerinde çalışıyor, {mode}. İlk "
                        f"{cfg.learn_seconds:.0f} sn çevredeki ağları öğreniyor, sonra alarm "
                        f"veriyor. Durdurmak için Ctrl+C.\n"))

            def handle_window(w: WifiWindow) -> None:
                windows.append(w)
                if audit_only:
                    return
                evs = alerter.process(w)
                for ev in evs:
                    hub.send(ev)
                events.extend(evs)
                if sender is not None:
                    sender.send(status_message(
                        w, alerter.host, sum(1 for n in detector.networks.values() if n.learned),
                        None if w.learning else audit_networks(detector.networks),
                        None if hopper else state["channel"]))
                if args.verbose or (not evs and not w.learning and w.is_attack is False
                                    and args.status):
                    print(f"{fmt_time(w.window_end)}  {w.beacons:>4} beacon  "
                          f"{w.networks_heard:>3} AP  deauth {w.deauth.rate:5.1f}/s  "
                          f"disassoc {w.disassoc.rate:5.1f}/s  "
                          f"join {w.auth_flood.rate:5.1f}/s"
                          + (T("  (learning)", "  (öğreniyor)") if w.learning else ""))
                if w.learning is False and not state["warned"] and args.ssid \
                        and not hopper and state["channel"]:
                    state["warned"] = True
                    want = [detector.channel_of(s) for s in args.ssid]
                    if all(c is None for c in want):
                        print(T(f"[warn] {', '.join(args.ssid)} not heard on channel "
                                f"{state['channel']}. Its attacks won't be visible here; "
                                f"try --channel N.",
                                f"[uyarı] {', '.join(args.ssid)} {state['channel']}. kanalda "
                                f"duyulmadı. Ona yapılan saldırılar burada görünmez; "
                                f"--channel N dene."))
                    elif state["channel"] not in want:
                        print(T(f"[warn] {args.ssid[0]} is on channel {want[0]}, the sensor "
                                f"listens on {state['channel']}. Use --channel {want[0]}.",
                                f"[uyarı] {args.ssid[0]} {want[0]}. kanalda, sensör "
                                f"{state['channel']}. kanalı dinliyor. --channel {want[0]} kullan."))

            def on_frame(rec) -> None:
                with lock:
                    w = detector.update(rec)
                    if w is not None:
                        handle_window(w)

            def on_tick(now: float) -> None:
                with lock:
                    w = detector.tick(now)
                    if w is not None:
                        handle_window(w)

            try:
                live_frames(args.iface, duration=args.duration or None, on_frame=on_frame,
                            on_tick=on_tick, stop_event=stop)
            except KeyboardInterrupt:
                pass
            finally:
                stop.set()
                if hopper:
                    hopper.stop()
    except InterfaceError as exc:
        sys.exit(f"error: {exc}")
    except PermissionError:
        sys.exit(T("error: permission denied, run with sudo", "hata: izin yok, sudo ile çalıştır"))

    with lock:
        w = detector.flush()
        if w is not None:
            windows.append(w)
        for ev in alerter.close_all():
            hub.send(ev)
            events.append(ev)
    hub.close()
    n_alerts = sum(1 for e in events if e['state'] in ('start', 'event'))
    print(T(f"\nStopped. {len(windows)} windows, {n_alerts} alerts.",
            f"\nDurduruldu. {len(windows)} pencere, {n_alerts} alarm."))
    if audit_only:
        args.no_audit = False
    _finish(args, windows, events, detector, f"live:{args.iface}")
    return 0


# --------------------------------------------------------------------------- #
# Parser
# --------------------------------------------------------------------------- #
def _common(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("detection")
    g.add_argument("--ssid", action="append", metavar="NAME",
                   help="your network name(s) to protect; repeatable (default: all seen)")
    g.add_argument("--trust", action="append", metavar="BSSID",
                   help="a BSSID that is genuinely yours (e.g. a mesh node added later)")
    g.add_argument("--window", type=float, default=5.0, help="seconds per window (5)")
    g.add_argument("--learn", type=float, default=20.0,
                   help="learning period in seconds before alerting (20)")
    g.add_argument("--deauth-threshold", type=float, default=2.0,
                   help="deauth frames/s that count as an attack (2)")
    g.add_argument("--disassoc-threshold", type=float, default=2.0,
                   help="disassociation frames/s that count as an attack (2)")
    g.add_argument("--auth-threshold", type=float, default=20.0,
                   help="join requests/s for an authentication flood (20)")
    g.add_argument("--beacon-threshold", type=int, default=20,
                   help="new access points per window for a beacon flood (20)")
    g.add_argument("--karma-threshold", type=int, default=4,
                   help="network names one AP may answer before it's karma (4)")
    g.add_argument("--quiet-windows", type=int, default=2,
                   help="calm windows before an attack counts as ended (2)")
    o = p.add_argument_group("output")
    o.add_argument("--report", metavar="FILE.md", help="write a Markdown report")
    o.add_argument("--lang", choices=("en", "tr"), default=default_lang(),
                   help="language of alerts, audit and report: en / tr "
                        "(default: system language)")
    o.add_argument("--log-file", metavar="FILE.jsonl", help="append alerts as JSON lines")
    o.add_argument("--telegram", action="store_true",
                   help="send alerts to Telegram (WD_ or FD_TELEGRAM_TOKEN/_CHAT_ID)")
    o.add_argument("--console", metavar="URL",
                   help="Sentinel Console address, e.g. http://192.168.64.1:8787")
    o.add_argument("--console-key", metavar="KEY",
                   help="Sentinel Console key (or SENTINEL_KEY env var)")
    o.add_argument("--no-audit", action="store_true", help="skip the network audit")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wifi-detector",
        description="Wireless intrusion detection: deauth, disassociation, evil twin, "
                    "spoofed BSSID, karma/MANA, channel-switch, authentication and beacon "
                    "floods, attack chains; plus a Wi-Fi security audit. "
                    "Alerts in English or Turkish (--lang tr).")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    attacks_help = ("comma-separated subset of: deauth, disassoc, evil_twin, bssid_spoof, "
                    "karma, csa, auth_flood, beacon_flood (default: all)")
    demo = sub.add_parser("demo", help="simulated attacks (safe, any OS, no root)")
    demo.add_argument("--attacks", help=attacks_help)
    demo.add_argument("--pace", type=float, default=0.0, metavar="SEC",
                      help="pause between windows, to watch it live in the console")
    _common(demo)
    demo.set_defaults(func=cmd_demo)

    sim = sub.add_parser("simulate", help="export the simulated scenario to .pcap")
    sim.add_argument("-o", "--output", default="wifi-demo.pcap")
    sim.add_argument("--attacks", help=attacks_help)
    sim.set_defaults(func=cmd_simulate)

    rep = sub.add_parser("replay", help="analyse a capture (.cap/.pcap/.pcapng)")
    rep.add_argument("file")
    rep.add_argument("--pace", type=float, default=0.0, help=argparse.SUPPRESS)
    _common(rep)
    rep.set_defaults(func=cmd_replay)

    for name, helptext in (("monitor", "live sensor on a Wi-Fi adapter (Linux, root)"),
                           ("audit", "scan all channels and grade nearby networks")):
        mon = sub.add_parser(name, help=helptext)
        mon.add_argument("-i", "--iface", required=True,
                         help="wlan0mon (shared, untouched) or wlan0 (switched for the "
                              "run, then restored)")
        mon.add_argument("-c", "--channel", type=int, help="listen on this channel")
        mon.add_argument("--duration", type=float, default=(0 if name == "monitor" else 30),
                         help="stop after N seconds (monitor: 0 = until Ctrl+C)")
        if name == "monitor":
            mon.add_argument("--hop", action="store_true",
                             help="hop across all channels (sees more, misses some frames)")
            mon.add_argument("--status", action="store_true",
                             help="print a status line every window")
        mon.add_argument("--dwell", type=float, default=0.4, help=argparse.SUPPRESS)
        mon.add_argument("--scan-seconds", type=float, default=12, help=argparse.SUPPRESS)
        mon.add_argument("-v", "--verbose", action="store_true", help=argparse.SUPPRESS)
        _common(mon)
        mon.set_defaults(func=cmd_monitor if name == "monitor"
                         else (lambda a: cmd_monitor(a, audit_only=True)),
                         hop=False, status=False)
    return parser


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):      # emoji-safe on old Windows consoles
        try:
            stream.reconfigure(errors="replace")
        except AttributeError:  # pragma: no cover
            pass
    global LANG
    args = build_parser().parse_args(argv)
    LANG = getattr(args, "lang", None) or default_lang()
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

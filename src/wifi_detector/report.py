"""Markdown report: what happened, and how safe the networks around you are."""

from __future__ import annotations

from typing import List, Optional

from .audit import NetworkAudit
from .timeutil import fmt_datetime, fmt_time, utc_offset
from .wids import WifiWindow, label

GRADE_NOTE = {"A": "strong", "B": "good, small gaps", "C": "weak spots", "F": "unsafe"}


def build_report(windows: List[WifiWindow], events: List[dict],
                 audits: Optional[List[NetworkAudit]] = None,
                 source: str = "", lang: str = "en") -> str:
    tr = lang == "tr"
    L: List[str] = []
    if not windows:
        return ("# Wi-Fi Dedektörü raporu\n\nHiç çerçeve yakalanmadı.\n" if tr else
                "# Wi-Fi Detector report\n\nNo frames were captured.\n")
    start, end = windows[0].window_start, windows[-1].window_end
    attack_windows = [w for w in windows if w.is_attack]
    alerts = [e for e in events if e["state"] in ("start", "event")]

    L.append("# Wi-Fi Detector report" if not tr else "# Wi-Fi Dedektörü raporu")
    L.append("")
    L.append(f"- **{'Kaynak' if tr else 'Source'}:** {source or '-'}")
    L.append(f"- **{'Süre' if tr else 'Period'}:** {fmt_datetime(start)} – {fmt_time(end)} "
             f"({utc_offset(start)}, {end - start:.0f} s)")
    L.append(f"- **{'Pencere' if tr else 'Windows'}:** {len(windows)} "
             f"({len(attack_windows)} {'saldırı içeren' if tr else 'with an attack'})")
    L.append(f"- **{'Alarm' if tr else 'Alerts'}:** {len(alerts)}")
    L.append("")

    verdict = ("🔴 " + ("Saldırı tespit edildi" if tr else "Attacks detected")) if alerts \
        else ("🟢 " + ("Saldırı yok" if tr else "No attacks"))
    L.append(f"## {verdict}")
    L.append("")
    if alerts:
        kinds = []
        for e in alerts:
            if e["kind"] not in kinds:
                kinds.append(e["kind"])
        for k in kinds:
            n = sum(1 for e in alerts if e["kind"] == k)
            L.append(f"- **{label(k, lang)}** × {n}")
        L.append("")

        L.append("## " + ("Olay akışı" if tr else "Timeline"))
        L.append("")
        L.append("| " + ("Saat" if tr else "Time") + " | " + ("Olay" if tr else "Event")
                 + " | " + ("Ayrıntı" if tr else "Details") + " |")
        L.append("|---|---|---|")
        for e in events:
            title = (e.get("title_tr") if tr else None) or e["title"]
            text = ((e.get("text_tr") if tr else None) or e["text"]).replace("|", "/")
            L.append(f"| {fmt_time(e['ts'])} | {title} | {text.replace(chr(10), ' ')} |")
        L.append("")

    if attack_windows:
        peak = max(windows, key=lambda w: w.deauth.rate)
        if peak.deauth.rate > 0:
            L.append("## " + ("En yoğun an" if tr else "Peak"))
            L.append("")
            L.append(f"- {fmt_time(peak.window_start)}: {peak.deauth.rate:.0f} "
                     f"{'bağlantı koparma çerçevesi/sn' if tr else 'disconnect frames/s'}")
            L.append("")

    if audits:
        L.append("## " + ("Ağ güvenlik denetimi" if tr else "Network security audit"))
        L.append("")
        L.append("| " + " | ".join(
            ["Not", "SSID", "Güvenlik", "PMF", "WPS", "Kanal", "Sinyal", "Bulgular"] if tr else
            ["Grade", "SSID", "Security", "PMF", "WPS", "Channel", "Signal", "Findings"]) + " |")
        L.append("|---|---|---|---|---|---|---|---|")
        for a in audits:
            issues = [(f.title_tr if tr else f.title) for f in a.findings
                      if f.severity != "good"] or ["–"]
            sig = f"{a.signal} dBm" if a.signal is not None else "?"
            L.append(f"| **{a.grade}** | {a.ssid} | {a.security} | {a.pmf} | "
                     f"{'açık' if tr and a.wps else ('on' if a.wps else ('kapalı' if tr else 'off'))} | "
                     f"{', '.join(map(str, a.channels))} | {sig} | {'; '.join(issues)} |")
        L.append("")
        fixes = [(a.ssid, f) for a in audits for f in a.findings if f.severity in ("high", "medium")]
        if fixes:
            L.append("### " + ("Ne yapmalı" if tr else "What to fix"))
            L.append("")
            for ssid, f in fixes:
                L.append(f"- **{ssid}** – {f.title_tr if tr else f.title}: "
                         f"{f.fix_tr if tr else f.fix}")
            L.append("")
    L.append("---")
    L.append("_" + ("Not: A güçlü, B iyi, C zayıf noktalar var, F güvensiz."
                    if tr else "Grades: A strong, B good, C weak spots, F unsafe.") + "_")
    return "\n".join(L) + "\n"

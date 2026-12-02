"""Network health audit: what each beacon reveals about a network's defences.

For every network name (SSID) heard, the audit groups its access points and
checks the settings that decide whether the attacks this sensor detects can
actually hurt it:

  * encryption       OPEN / WEP / WPA (TKIP) are broken or absent
  * PMF (802.11w)    protects deauth/disassoc frames; without it any device
                     in radio range can disconnect the network's clients
  * WPS              PIN-based setup is a well-known brute-force weakness
  * mixed security   access points with the same name but different security

Each finding carries a severity, a plain explanation and the fix, in English
and Turkish, so the report can be read by anyone.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional

from .wids import NetworkInfo, strength

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "good": 3}


@dataclass(frozen=True)
class AuditFinding:
    severity: str        # "high" | "medium" | "low" | "good"
    title: str
    detail: str
    fix: str
    title_tr: str
    fix_tr: str


@dataclass(frozen=True)
class NetworkAudit:
    ssid: str
    bssids: List[str]
    channels: List[int]
    bands: List[str]
    security: str        # strongest offered
    pmf: str
    wps: bool
    signal: Optional[int]
    findings: List[AuditFinding]

    @property
    def grade(self) -> str:
        """A..F, from the worst finding."""
        worst = min((SEVERITY_ORDER[f.severity] for f in self.findings), default=3)
        return {0: "F", 1: "C", 2: "B", 3: "A"}[worst]


def _findings(security: str, pmf: str, wps: bool, mixed: List[str]) -> List[AuditFinding]:
    out: List[AuditFinding] = []
    if security == "OPEN":
        out.append(AuditFinding(
            "high", "No encryption", "Anyone nearby can read the traffic and join.",
            "Enable WPA3 (or WPA2/WPA3) with a strong password.",
            "Şifreleme yok", "Güçlü bir parolayla WPA3 (ya da WPA2/WPA3) aç."))
    elif security == "WEP":
        out.append(AuditFinding(
            "high", "WEP encryption", "WEP can be cracked in minutes.",
            "Switch to WPA2 or WPA3.",
            "WEP şifreleme", "WPA2 ya da WPA3'e geç."))
    elif security.startswith("WPA") and strength(security) <= 2:
        out.append(AuditFinding(
            "high", "Legacy WPA (TKIP)", "WPA/TKIP is deprecated and weak.",
            "Switch to WPA2-AES or WPA3.",
            "Eski WPA (TKIP)", "WPA2-AES ya da WPA3'e geç."))

    if security not in ("OPEN", "WEP"):
        if pmf == "none":
            out.append(AuditFinding(
                "medium", "PMF (802.11w) disabled",
                "Deauthentication frames are not protected: any device in range can "
                "disconnect your clients (deauth attack).",
                "Set 'Protected Management Frames' to Required, or use WPA3.",
                "PMF (802.11w) kapalı",
                "Modem ayarlarında 'Protected Management Frames' seçeneğini 'Required' "
                "yap ya da WPA3'e geç."))
        elif pmf == "capable":
            out.append(AuditFinding(
                "low", "PMF optional, not required",
                "Clients that support PMF are protected; older ones can still be "
                "disconnected by a deauth attack.",
                "Set PMF to Required once all your devices support it (most from 2018+).",
                "PMF isteğe bağlı, zorunlu değil",
                "Tüm cihazların destekliyorsa (2018 sonrası çoğu cihaz) PMF'yi 'Required' yap."))
        else:
            out.append(AuditFinding(
                "good", "PMF required",
                "Management frames are protected: forged deauth frames are ignored.",
                "Nothing to do.", "PMF zorunlu", "Yapılacak bir şey yok."))

    if wps:
        out.append(AuditFinding(
            "medium", "WPS enabled",
            "WPS PIN setup can be brute-forced on many routers.",
            "Disable WPS in the router settings.",
            "WPS açık", "Modem ayarlarından WPS'i kapat."))
    if len(mixed) > 1:
        out.append(AuditFinding(
            "medium", "Mixed security on one name",
            f"Access points named the same offer different security: {', '.join(mixed)}. "
            f"Devices may join the weakest one.",
            "Use the same security on every access point / band.",
            "Aynı ağ adında farklı güvenlik",
            "Tüm erişim noktalarında ve bantlarda aynı güvenlik ayarını kullan."))
    return out


def audit_networks(networks: Dict[str, NetworkInfo],
                   only: Optional[List[str]] = None) -> List[NetworkAudit]:
    """Audit the *genuine* networks: those on the air during the learning period
    (or trusted). Rogue access points and beacon-flood fakes that appear later
    are attacks, reported as such, and must not pollute the real network's grade."""
    by_ssid: Dict[str, List[NetworkInfo]] = {}
    for info in networks.values():
        if not info.ssid or not info.learned:
            continue
        if only and info.ssid not in only:
            continue
        by_ssid.setdefault(info.ssid, []).append(info)

    audits: List[NetworkAudit] = []
    for ssid, infos in by_ssid.items():
        labels = sorted({i.security.label for i in infos if i.security}, key=strength)
        best = labels[-1] if labels else "unknown"
        pmfs = {i.security.pmf for i in infos if i.security}
        pmf = "none" if "none" in pmfs else ("capable" if "capable" in pmfs else
                                             ("required" if pmfs else "none"))
        wps = any(i.security and i.security.wps for i in infos)
        channels = sorted({i.channel for i in infos if i.channel is not None})
        bands = sorted({"2.4 GHz" if c <= 14 else "5 GHz" for c in channels})
        signals = [i.best_signal for i in infos if i.best_signal is not None]
        weakest = labels[0] if labels else best
        audits.append(NetworkAudit(
            ssid=ssid,
            bssids=sorted(i.bssid for i in infos),
            channels=channels,
            bands=bands,
            security=best,
            pmf=pmf,
            wps=wps,
            signal=max(signals) if signals else None,
            findings=_findings(weakest, pmf, wps, labels),
        ))
    audits.sort(key=lambda a: (-(a.signal if a.signal is not None else -200), a.ssid))
    return audits

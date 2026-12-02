"""Wireless intrusion detection on 802.11 management frames.

WifiDetector cuts the air into fixed, back-to-back windows (5 s by default)
and judges these attacks in each window:

  deauth        Deauthentication / disassociation flood. These frames say
                "you are disconnected" and, without PMF (802.11w), anyone can
                forge them in the access point's name. A few per minute are
                normal (a phone leaving); a stream of them is an attack.

  auth_flood    Authentication / association flood: masses of join requests,
                usually from random MAC addresses, to exhaust the access
                point's client table (the Wi-Fi cousin of a SYN flood).

  evil_twin     A second access point using a known network's name (SSID),
                to lure devices onto an attacker's network. Strongest sign: it
                offers WEAKER security than the real one (e.g. OPEN vs WPA2).
                Also: a known access point suddenly advertising different
                security from the same MAC address (spoofed BSSID).

  karma         A rogue access point that answers probe requests for MANY
                different network names ("yes, I am your home network, and
                the café, and the airport"). Real access points only answer
                for their own names. Also known as a MANA attack.

  csa           Spoofed Channel Switch Announcement: frames claiming a known
                network is moving to another channel, to drag its clients
                towards an attacker. Real switches are rare and mostly 5 GHz
                radar avoidance.

  beacon_flood  Hundreds of fake networks appearing at once.

  attack_chain  Correlation: a disconnect attack (deauth) followed within a
                minute by a lure (evil twin, karma or CSA). That is the
                classic recipe for pulling devices onto a fake network, so it
                is raised as one high-priority alert.

Learning period: for the first learn_seconds the detector only records which
networks exist. Nothing already on the air when the sensor starts can be
reported as "new", so neighbours' networks never raise alerts.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from .frames import BROADCAST, REASONS, REASONS_TR, FrameRecord, Security

ATTACK_KINDS = ("deauth", "disassoc", "auth_flood", "evil_twin", "bssid_spoof", "karma",
                "csa", "beacon_flood", "attack_chain")
ATTACK_LABELS = {
    "deauth": "Deauth attack",
    "disassoc": "Disassociation flood",
    "bssid_spoof": "Spoofed BSSID (fake MAC)",
    "auth_flood": "Authentication flood",
    "evil_twin": "Evil twin",
    "karma": "Karma / MANA rogue AP",
    "csa": "Spoofed channel switch",
    "beacon_flood": "Beacon flood",
    "attack_chain": "Attack chain: disconnect + lure",
}
ATTACK_LABELS_TR = {
    "deauth": "Deauth saldırısı",
    "disassoc": "Disassociation seli",
    "bssid_spoof": "Sahte MAC (BSSID taklidi)",
    "auth_flood": "Kimlik doğrulama / bağlantı seli",
    "evil_twin": "Evil twin (sahte ikiz ağ)",
    "karma": "Karma / MANA sahte erişim noktası",
    "csa": "Sahte kanal değiştirme (CSA)",
    "beacon_flood": "Beacon seli",
    "attack_chain": "Saldırı zinciri: kopar + sahte ağa çek",
}


def label(kind: str, lang: str = "en") -> str:
    return (ATTACK_LABELS_TR if lang == "tr" else ATTACK_LABELS).get(kind, kind)

_STRENGTH = {"OPEN": 0, "OWE": 1, "WEP": 1, "WPA": 2, "WPA/WPA2": 3, "WPA2": 4,
             "WPA2-Enterprise": 5, "WPA2/WPA3": 5, "WPA3": 6}


def strength(label: str) -> int:
    return _STRENGTH.get(label, 3)


@dataclass
class WifiConfig:
    window_seconds: float = 5.0
    deauth_threshold: float = 2.0            # deauth frames per second
    disassoc_threshold: float = 2.0          # disassociation frames per second
    auth_threshold: float = 20.0             # join requests per second
    auth_min_sources: int = 5                # ...from at least this many MACs
    karma_ssid_threshold: int = 4            # SSIDs answered by one BSSID per window
    beacon_flood_threshold: int = 20         # new access points per window
    chain_seconds: float = 60.0              # deauth -> lure correlation window
    learn_seconds: float = 20.0
    watch_ssids: Optional[Set[str]] = None   # None = every SSID seen while learning
    trusted_bssids: Set[str] = field(default_factory=set)


@dataclass
class NetworkInfo:
    bssid: str
    ssid: str
    channel: Optional[int]
    security: Optional[Security]
    first_seen: float
    last_seen: float
    beacons: int = 0
    best_signal: Optional[int] = None
    learned: bool = False


# --------------------------------------------------------------------------- #
# Per-window results
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class DeauthStats:
    frames: int
    deauth: int
    disassoc: int
    rate: float
    broadcast: int
    top_targets: Tuple[Tuple[str, int], ...]
    top_senders: Tuple[Tuple[str, int], ...]
    networks: Tuple[str, ...]
    top_reason: Optional[str]
    signal: Optional[int]
    is_attack: bool
    top_reason_tr: Optional[str] = None


@dataclass(frozen=True)
class AuthStats:
    frames: int
    rate: float
    unique_sources: int
    top_target: Optional[str]          # SSID or BSSID being flooded
    is_attack: bool


@dataclass(frozen=True)
class Finding:
    """One evil twin / karma / CSA sighting."""

    ssid: str
    bssid: str
    channel: Optional[int]
    signal: Optional[int]
    severity: str                      # "high" | "medium"
    reason: str
    reason_tr: str = ""


@dataclass(frozen=True)
class FindingStats:
    findings: Tuple[Finding, ...]

    @property
    def is_attack(self) -> bool:
        return bool(self.findings)


@dataclass(frozen=True)
class FloodStats:
    new_bssids: int
    new_ssids: int
    samples: Tuple[str, ...]
    is_attack: bool


@dataclass(frozen=True)
class ChainStats:
    is_attack: bool
    detail: str = ""
    detail_tr: str = ""


@dataclass(frozen=True)
class WifiWindow:
    window_start: float
    window_end: float
    deauth: DeauthStats
    disassoc: DeauthStats
    auth_flood: AuthStats
    evil_twin: FindingStats
    bssid_spoof: FindingStats
    karma: FindingStats
    csa: FindingStats
    beacon_flood: FloodStats
    attack_chain: ChainStats
    beacons: int
    networks_heard: int
    learning: bool
    rogues_active: int = 0      # flagged rogue access points still on the air

    @property
    def attacks(self) -> List[str]:
        return [k for k in ATTACK_KINDS if getattr(self, k).is_attack]

    @property
    def is_attack(self) -> bool:
        return bool(self.attacks)

    @property
    def is_idle(self) -> bool:
        return (self.beacons == 0 and self.deauth.frames == 0 and self.disassoc.frames == 0
                and self.auth_flood.frames == 0)

    @property
    def span(self) -> float:
        return max(self.window_end - self.window_start, 1e-9)


# --------------------------------------------------------------------------- #
# The detector
# --------------------------------------------------------------------------- #
class WifiDetector:
    def __init__(self, config: Optional[WifiConfig] = None) -> None:
        self.config = config or WifiConfig()
        self.networks: Dict[str, NetworkInfo] = {}
        self.known_by_ssid: Dict[str, Set[str]] = {}
        self._reported: Set[Tuple[str, str, str]] = set()
        self._t0: Optional[float] = None
        self._start: Optional[float] = None
        self._last_deauth_attack: Optional[float] = None
        self._reset_window()

    def _reset_window(self) -> None:
        self._kicks: List[FrameRecord] = []
        self._joins: List[FrameRecord] = []
        self._beacons = 0
        self._heard: Set[str] = set()
        self._new_bssids: List[str] = []
        self._new_ssids: Set[str] = set()
        self._twins: List[Finding] = []
        self._spoofs: List[Finding] = []
        self._csa: List[Finding] = []
        self._probe_answers: Dict[str, Set[str]] = {}
        self._probe_meta: Dict[str, FrameRecord] = {}

    # -- state -------------------------------------------------------------- #
    def learning(self, ts: float) -> bool:
        return self._t0 is None or ts - self._t0 < self.config.learn_seconds

    def _watched(self, ssid: str) -> bool:
        if not ssid:
            return False  # hidden networks have no name to imitate
        if self.config.watch_ssids is not None:
            return ssid in self.config.watch_ssids
        return ssid in self.known_by_ssid

    def _known_security(self, ssid: str) -> str:
        labels = [self.networks[b].security.label for b in self.known_by_ssid.get(ssid, ())
                  if b in self.networks and self.networks[b].security]
        return max(labels, key=strength) if labels else "unknown"

    def name_of(self, bssid: str) -> str:
        info = self.networks.get(bssid)
        return info.ssid if info and info.ssid else bssid

    def channel_of(self, ssid: str) -> Optional[int]:
        chans = Counter(n.channel for n in self.networks.values()
                        if n.ssid == ssid and n.channel is not None)
        return chans.most_common(1)[0][0] if chans else None

    # -- feeding ------------------------------------------------------------ #
    def update(self, rec: FrameRecord) -> Optional["WifiWindow"]:
        size = self.config.window_seconds
        if self._t0 is None:
            self._t0 = rec.ts
        if self._start is None:
            self._start = rec.ts
        closed = None
        if rec.ts >= self._start + size:
            end = self._start + size
            closed = self._close(end)
            self._start = end if rec.ts < end + size else rec.ts
        self._add(rec)
        return closed

    def tick(self, now: float) -> Optional["WifiWindow"]:
        if self._start is None:
            self._start = now
            if self._t0 is None:
                self._t0 = now
            return None
        size = self.config.window_seconds
        if now >= self._start + size:
            end = self._start + size
            closed = self._close(end)
            self._start = end if now < end + size else now
            return closed
        return None

    def flush(self) -> Optional["WifiWindow"]:
        if self._start is None or (not self._kicks and not self._beacons and not self._joins
                                   and not self._probe_answers and not self._csa
                                   and not self._spoofs):
            return None
        closed = self._close(self._start + self.config.window_seconds)
        self._start = None
        return closed

    def _kick_stats(self, kicks: List[FrameRecord], span: float,
                    threshold: float) -> DeauthStats:
        targets: Counter = Counter(r.dst for r in kicks)
        senders: Counter = Counter(r.src for r in kicks)
        reasons: Counter = Counter(r.reason for r in kicks if r.reason is not None)
        signals = [r.signal for r in kicks if r.signal is not None]
        top_reason = top_reason_tr = None
        if reasons:
            code = reasons.most_common(1)[0][0]
            top_reason = f"{code} ({REASONS.get(code, 'other')})"
            top_reason_tr = f"{code} ({REASONS_TR.get(code, 'diğer')})"
        rate = len(kicks) / span
        return DeauthStats(
            frames=len(kicks),
            deauth=sum(1 for r in kicks if r.subtype == 12),
            disassoc=sum(1 for r in kicks if r.subtype == 10),
            rate=rate,
            broadcast=targets.get(BROADCAST, 0),
            top_targets=tuple(targets.most_common(3)),
            top_senders=tuple(senders.most_common(3)),
            networks=tuple(sorted({self.name_of(r.bssid) for r in kicks})),
            top_reason=top_reason,
            signal=max(signals) if signals else None,
            is_attack=rate >= threshold,
            top_reason_tr=top_reason_tr,
        )

    def _add(self, rec: FrameRecord) -> None:
        if rec.is_kick:
            self._kicks.append(rec)
        elif rec.is_join_request:
            self._joins.append(rec)
        elif rec.is_probe_response:
            self._probe_answer(rec)
        elif rec.is_beacon:
            self._beacon(rec)
        if rec.csa_channel is not None:
            self._channel_switch(rec)

    def _beacon(self, rec: FrameRecord) -> None:
        self._beacons += 1
        self._heard.add(rec.bssid)
        learning = self.learning(rec.ts)
        info = self.networks.get(rec.bssid)
        ssid = rec.ssid or ""
        if info is None:
            info = NetworkInfo(rec.bssid, ssid, rec.channel, rec.security, rec.ts, rec.ts,
                               learned=learning or rec.bssid in self.config.trusted_bssids)
            self.networks[rec.bssid] = info
            if info.learned:
                if ssid:
                    self.known_by_ssid.setdefault(ssid, set()).add(rec.bssid)
            else:
                self._new_bssids.append(rec.bssid)
                if ssid and ssid not in self.known_by_ssid:
                    self._new_ssids.add(ssid)
                if self._watched(ssid):
                    self._flag_twin(rec, "new access point using a known network name",
                                    "bilinen bir ağ adını kullanan yeni erişim noktası")
        elif (info.learned and not learning and rec.security and info.security
              and rec.security.label != info.security.label):
            key = ("spoof", rec.bssid, rec.security.label)
            if key not in self._reported:
                self._reported.add(key)
                old, new = info.security.label, rec.security.label
                weaker = strength(new) < strength(old)
                self._spoofs.append(Finding(
                    ssid=info.ssid, bssid=rec.bssid, channel=rec.channel, signal=rec.signal,
                    severity="high",
                    reason=(f"a device is broadcasting the MAC address of the real "
                            f"{info.ssid or 'access point'} with different security "
                            f"({new} instead of {old})"
                            + ("; WEAKER, devices may join it" if weaker else "")),
                    reason_tr=(f"bir cihaz gerçek {info.ssid or 'erişim noktası'} modeminin MAC "
                               f"adresiyle farklı güvenlik ayarı yayınlıyor ({old} yerine {new})"
                               + ("; daha ZAYIF, cihazlar ona bağlanabilir" if weaker else "")),
                ))
            return   # don't let the impostor overwrite what we know about the real AP
        info.last_seen = rec.ts
        info.beacons += 1
        if rec.channel is not None:
            info.channel = rec.channel
        if rec.signal is not None:
            info.best_signal = (rec.signal if info.best_signal is None
                                else max(info.best_signal, rec.signal))

    def _probe_answer(self, rec: FrameRecord) -> None:
        ssid = rec.ssid or ""
        if not ssid:
            return
        self._probe_answers.setdefault(rec.bssid, set()).add(ssid)
        self._probe_meta.setdefault(rec.bssid, rec)
        known = self.known_by_ssid.get(ssid, set())
        if (not self.learning(rec.ts) and self._watched(ssid) and rec.bssid not in known
                and rec.bssid not in self.config.trusted_bssids
                and ("twin-probe", "", rec.bssid) not in self._reported):
            # One alert per rogue device, even if it imitates several known names
            # (that pattern is reported separately as karma).
            self._reported.add(("twin-probe", "", rec.bssid))
            self._flag_twin(rec, "unknown access point answered probes for a known network name",
                            "tanınmayan bir erişim noktası bilinen bir ağ adına cevap verdi")

    def _channel_switch(self, rec: FrameRecord) -> None:
        if self.learning(rec.ts):
            return
        info = self.networks.get(rec.bssid)
        if info is None or not self._watched(info.ssid):
            return
        if info.channel is not None and rec.csa_channel == info.channel:
            return
        key = ("csa", rec.bssid, str(rec.csa_channel))
        if key in self._reported:
            return
        self._reported.add(key)
        kind = "action frame" if rec.subtype == 13 else "beacon"
        self._csa.append(Finding(
            ssid=info.ssid, bssid=rec.bssid, channel=info.channel, signal=rec.signal,
            severity="high" if kind == "action frame" else "medium",
            reason=(f"{kind} claims {info.ssid} is moving from channel {info.channel} to "
                    f"{rec.csa_channel}"),
            reason_tr=(f"{'action çerçevesi' if kind == 'action frame' else 'beacon'}, "
                       f"{info.ssid} ağının {info.channel}. kanaldan {rec.csa_channel}. kanala "
                       f"taşındığını iddia ediyor (cihazları başka kanala kaçırma girişimi)"),
        ))

    def _flag_twin(self, rec: FrameRecord, reason: str, reason_tr: str,
                   force_high: bool = False) -> None:
        key = ("twin", rec.ssid or "", rec.bssid)
        if key in self._reported:
            return
        self._reported.add(key)
        known = self._known_security(rec.ssid or "")
        label = rec.security.label if rec.security else "unknown"
        weaker = known != "unknown" and label != "unknown" and strength(label) < strength(known)
        if weaker:
            reason += f"; it offers WEAKER security ({label}) than the real network ({known})"
            reason_tr += f"; gerçek ağdan ({known}) daha ZAYIF güvenlik sunuyor ({label})"
        self._twins.append(Finding(
            ssid=rec.ssid or "", bssid=rec.bssid, channel=rec.channel, signal=rec.signal,
            severity="high" if (force_high or weaker) else "medium", reason=reason,
            reason_tr=reason_tr,
        ))

    # -- judging ------------------------------------------------------------ #
    def _close(self, end: float) -> WifiWindow:
        start = self._start if self._start is not None else end
        span = max(end - start, 1e-9)
        cfg = self.config
        learning = self.learning(end - 1e-6)

        deauth = self._kick_stats([r for r in self._kicks if r.subtype == 12], span,
                                  cfg.deauth_threshold)
        disassoc = self._kick_stats([r for r in self._kicks if r.subtype == 10], span,
                                    cfg.disassoc_threshold)

        joins = self._joins
        join_rate = len(joins) / span
        join_sources = {r.src for r in joins}
        join_target = Counter(r.bssid for r in joins).most_common(1)
        auth = AuthStats(
            frames=len(joins), rate=join_rate, unique_sources=len(join_sources),
            top_target=self.name_of(join_target[0][0]) if join_target else None,
            is_attack=(join_rate >= cfg.auth_threshold
                       and len(join_sources) >= cfg.auth_min_sources),
        )

        karma: List[Finding] = []
        for bssid, ssids in self._probe_answers.items():
            if len(ssids) >= cfg.karma_ssid_threshold:
                key = ("karma", "", bssid)
                if key in self._reported:
                    continue
                self._reported.add(key)
                meta = self._probe_meta[bssid]
                names = ", ".join(sorted(ssids)[:5])
                more = '…' if len(ssids) > 5 else ''
                karma.append(Finding(
                    ssid=names, bssid=bssid, channel=meta.channel, signal=meta.signal,
                    severity="high",
                    reason=f"one access point answered probes for {len(ssids)} different "
                           f"network names ({names}{more})",
                    reason_tr=f"tek bir erişim noktası {len(ssids)} farklı ağ adına "
                              f"\"evet, o benim\" dedi ({names}{more})",
                ))

        flood = FloodStats(
            new_bssids=len(self._new_bssids),
            new_ssids=len(self._new_ssids),
            samples=tuple(sorted(self._new_ssids)[:5]),
            is_attack=(not learning) and len(self._new_bssids) >= cfg.beacon_flood_threshold,
        )
        twin = FindingStats(tuple(self._twins))
        karma_stats = FindingStats(tuple(karma))
        csa = FindingStats(tuple(self._csa))
        spoof = FindingStats(tuple(self._spoofs))

        # correlation: disconnect, then lure
        if deauth.is_attack or disassoc.is_attack:
            self._last_deauth_attack = end
        lures = [k for k, st in (("evil_twin", twin), ("bssid_spoof", spoof),
                                 ("karma", karma_stats), ("csa", csa)) if st.is_attack]
        chain = ChainStats(False)
        if lures and self._last_deauth_attack is not None \
                and end - self._last_deauth_attack <= cfg.chain_seconds:
            ago = end - self._last_deauth_attack
            chain = ChainStats(
                True,
                f"disconnect attack {ago:.0f}s ago, now: "
                f"{', '.join(label(k) for k in lures)}. Someone may be pulling devices "
                f"onto a fake network.",
                f"{ago:.0f} sn önce bağlantı koparma saldırısı, şimdi: "
                f"{', '.join(label(k, 'tr') for k in lures)}. Biri cihazlarını sahte ağa "
                f"çekmeye çalışıyor olabilir.")

        rogues = {k[2] for k in self._reported if k[0] in ("twin", "twin-probe", "karma")}
        active = len(rogues & (self._heard | set(self._probe_answers)))
        window = WifiWindow(start, end, deauth, disassoc, auth, twin, spoof, karma_stats, csa,
                            flood, chain, self._beacons, len(self._heard), learning, active)
        self._reset_window()
        return window


def run_frames(detector: WifiDetector, frames: List[FrameRecord]) -> List[WifiWindow]:
    out: List[WifiWindow] = []
    for rec in frames:
        w = detector.update(rec)
        if w is not None:
            out.append(w)
    tail = detector.flush()
    if tail is not None:
        out.append(tail)
    return out

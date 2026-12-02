"""802.11 management frames: the data model and the parser.

The detectors only see FrameRecord objects, so they run identically on a
simulated scenario, an airodump-ng .cap file, or live monitor-mode capture.

Only *management* frames matter for these attacks:
    beacon / probe response   -> which networks exist, their security, channel
    deauthentication          -> "you are disconnected" (abused by deauth attacks)
    disassociation            -> same idea, also abused
They are sent unencrypted on WPA2 networks without PMF, which is exactly why
they can be forged, and why we can read them.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

BROADCAST = "ff:ff:ff:ff:ff:ff"

# Management frame subtypes
SUBTYPE_ASSOC_REQ = 0
SUBTYPE_REASSOC_REQ = 2
SUBTYPE_PROBE_REQ = 4
SUBTYPE_PROBE_RESP = 5
SUBTYPE_BEACON = 8
SUBTYPE_DISASSOC = 10
SUBTYPE_AUTH = 11
SUBTYPE_DEAUTH = 12
SUBTYPE_ACTION = 13

# RSN AKM suite types (00-0F-AC:x)
AKM_8021X = 1
AKM_PSK = 2
AKM_PSK_SHA256 = 6
AKM_SAE = 8
AKM_OWE = 18

REASONS = {
    1: "unspecified",
    2: "previous authentication no longer valid",
    3: "station is leaving",
    4: "inactivity",
    5: "AP overloaded",
    6: "class 2 frame from non-authenticated station",
    7: "class 3 frame from non-associated station",
    8: "station is leaving (disassociation)",
}
REASONS_TR = {
    1: "belirtilmemiş",
    2: "önceki kimlik doğrulama artık geçersiz",
    3: "cihaz ayrılıyor",
    4: "hareketsizlik",
    5: "erişim noktası aşırı yüklü",
    6: "kimliği doğrulanmamış cihazdan sınıf 2 çerçeve",
    7: "bağlı olmayan cihazdan sınıf 3 çerçeve",
    8: "cihaz ayrılıyor (disassociation)",
}


@dataclass(frozen=True)
class Security:
    """What a beacon says about a network's protection."""

    label: str                  # "OPEN", "WEP", "WPA", "WPA2", "WPA2/WPA3", "WPA3", "OWE", "WPA2-Enterprise"...
    pmf: str                    # "required", "capable", "none"
    wps: bool

    @property
    def encrypted(self) -> bool:
        return self.label not in ("OPEN",)


@dataclass(frozen=True)
class FrameRecord:
    ts: float
    subtype: int                # SUBTYPE_*
    src: str                    # transmitter (addr2)
    dst: str                    # receiver (addr1)
    bssid: str                  # addr3
    ssid: Optional[str] = None  # beacons / probe responses
    channel: Optional[int] = None
    security: Optional[Security] = None
    reason: Optional[int] = None  # deauth / disassoc reason code
    signal: Optional[int] = None  # dBm, from radiotap
    csa_channel: Optional[int] = None  # channel switch announcement target, if any

    @property
    def is_beacon(self) -> bool:
        return self.subtype == SUBTYPE_BEACON

    @property
    def is_probe_response(self) -> bool:
        return self.subtype == SUBTYPE_PROBE_RESP

    @property
    def is_join_request(self) -> bool:
        """Authentication / (re)association request: a client trying to join."""
        return self.subtype in (SUBTYPE_AUTH, SUBTYPE_ASSOC_REQ, SUBTYPE_REASSOC_REQ)

    @property
    def band(self) -> Optional[str]:
        return band_of(self.channel)

    @property
    def is_kick(self) -> bool:
        """Deauthentication or disassociation: both disconnect a client."""
        return self.subtype in (SUBTYPE_DEAUTH, SUBTYPE_DISASSOC)


def freq_to_channel(freq: Optional[int]) -> Optional[int]:
    """Radio frequency (MHz) -> channel number, for 2.4, 5 and 6 GHz."""
    if not freq:
        return None
    if freq == 2484:
        return 14
    if 2412 <= freq <= 2472:
        return (freq - 2407) // 5
    if 5150 <= freq <= 5895:
        return (freq - 5000) // 5
    if 5955 <= freq <= 7115:
        return (freq - 5950) // 5
    return None


def band_of(channel: Optional[int], freq: Optional[int] = None) -> Optional[str]:
    if freq and freq >= 5955:
        return "6 GHz"
    if channel is None:
        return None
    return "2.4 GHz" if channel <= 14 else "5 GHz"


# --------------------------------------------------------------------------- #
# Information elements (pure Python, no scapy needed: unit-testable)
# --------------------------------------------------------------------------- #
def parse_elements(raw: bytes) -> List[Tuple[int, bytes]]:
    """Split the tagged parameters of a beacon into (id, value) pairs."""
    out: List[Tuple[int, bytes]] = []
    i = 0
    while i + 2 <= len(raw):
        eid, length = raw[i], raw[i + 1]
        value = raw[i + 2:i + 2 + length]
        if len(value) < length:
            break  # truncated frame
        out.append((eid, value))
        i += 2 + length
    return out


def parse_rsn(value: bytes) -> Tuple[List[int], str]:
    """RSN element -> (AKM suite types, PMF state)."""
    try:
        pos = 2 + 4                                    # version, group cipher
        count = int.from_bytes(value[pos:pos + 2], "little")
        pos += 2 + 4 * count                           # pairwise ciphers
        count = int.from_bytes(value[pos:pos + 2], "little")
        pos += 2
        akms = []
        for k in range(count):
            suite = value[pos + 4 * k:pos + 4 * k + 4]
            if len(suite) == 4 and suite[:3] == b"\x00\x0f\xac":
                akms.append(suite[3])
        pos += 4 * count
        caps = int.from_bytes(value[pos:pos + 2], "little") if len(value) >= pos + 2 else 0
    except (IndexError, ValueError):
        return [], "none"
    if caps & 0x40:
        pmf = "required"   # MFPR
    elif caps & 0x80:
        pmf = "capable"    # MFPC
    else:
        pmf = "none"
    return akms, pmf


def security_from_elements(elements: List[Tuple[int, bytes]], privacy: bool) -> Security:
    rsn = next((v for eid, v in elements if eid == 48), None)
    vendor = [v for eid, v in elements if eid == 221]
    wpa1 = any(v[:4] == b"\x00\x50\xf2\x01" for v in vendor)
    wps = any(v[:4] == b"\x00\x50\xf2\x04" for v in vendor)

    if rsn is not None:
        akms, pmf = parse_rsn(rsn)
        has_sae, has_psk = AKM_SAE in akms, (AKM_PSK in akms or AKM_PSK_SHA256 in akms)
        if AKM_OWE in akms:
            label = "OWE"
        elif has_sae and has_psk:
            label = "WPA2/WPA3"
        elif has_sae:
            label = "WPA3"
        elif AKM_8021X in akms:
            label = "WPA2-Enterprise"
        else:
            label = "WPA2"
        if wpa1:
            label = "WPA/" + label
        if label in ("WPA3", "OWE"):
            pmf = "required" if pmf == "none" else pmf  # mandatory by the standard
        return Security(label, pmf, wps)
    if wpa1:
        return Security("WPA", "none", wps)
    if privacy:
        return Security("WEP", "none", wps)
    return Security("OPEN", "none", wps)


def channel_from_elements(elements: List[Tuple[int, bytes]]) -> Optional[int]:
    ds = next((v for eid, v in elements if eid == 3 and len(v) >= 1), None)
    if ds is not None:
        return ds[0]
    ht = next((v for eid, v in elements if eid == 61 and len(v) >= 1), None)  # HT operation
    return ht[0] if ht is not None else None


def csa_from_elements(elements: List[Tuple[int, bytes]]) -> Optional[int]:
    """Channel Switch Announcement element (37): mode, new channel, count."""
    csa = next((v for eid, v in elements if eid == 37 and len(v) >= 2), None)
    return csa[1] if csa is not None else None


def ssid_from_elements(elements: List[Tuple[int, bytes]]) -> Optional[str]:
    raw = next((v for eid, v in elements if eid == 0), None)
    if raw is None:
        return None
    if not raw or set(raw) == {0}:
        return ""  # hidden network
    return raw.decode("utf-8", errors="replace")


# --------------------------------------------------------------------------- #
# scapy -> FrameRecord
# --------------------------------------------------------------------------- #
def packet_to_frame(pkt) -> Optional[FrameRecord]:
    """Convert one captured 802.11 packet to a FrameRecord (mgmt frames only)."""
    import scapy.all as scapy  # lazy: only needed for real packets

    if not pkt.haslayer(scapy.Dot11):
        return None
    d = pkt[scapy.Dot11]
    if d.type != 0:
        return None
    sub = int(d.subtype)
    ts = float(pkt.time)
    src = str(d.addr2 or "").lower()
    dst = str(d.addr1 or "").lower()
    bssid = str(d.addr3 or "").lower()
    signal = None
    rt_channel = None
    if pkt.haslayer(scapy.RadioTap):
        rt = pkt[scapy.RadioTap]
        sig = getattr(rt, "dBm_AntSignal", None)
        signal = int(sig) if sig is not None else None
        rt_channel = freq_to_channel(getattr(rt, "ChannelFrequency", None))

    if sub in (SUBTYPE_DEAUTH, SUBTYPE_DISASSOC):
        layer = scapy.Dot11Deauth if sub == SUBTYPE_DEAUTH else scapy.Dot11Disas
        reason = int(pkt[layer].reason) if pkt.haslayer(layer) else None
        return FrameRecord(ts, sub, src, dst, bssid, reason=reason, signal=signal,
                           channel=rt_channel)

    if sub in (SUBTYPE_AUTH, SUBTYPE_ASSOC_REQ, SUBTYPE_REASSOC_REQ):
        return FrameRecord(ts, sub, src, dst, bssid, signal=signal, channel=rt_channel)

    if sub == SUBTYPE_PROBE_REQ:
        ssid = None
        if pkt.haslayer(scapy.Dot11ProbeReq):
            ssid = ssid_from_elements(parse_elements(bytes(pkt[scapy.Dot11ProbeReq].payload)))
        return FrameRecord(ts, sub, src, dst, bssid, ssid=ssid, signal=signal,
                           channel=rt_channel)

    if sub == SUBTYPE_ACTION:
        raw = bytes(d.payload)
        # Spectrum management (0) / Channel Switch Announcement (4)
        if len(raw) >= 2 and raw[0] == 0 and raw[1] == 4:
            csa = csa_from_elements(parse_elements(raw[2:]))
            if csa is not None:
                return FrameRecord(ts, sub, src, dst, bssid, signal=signal,
                                   channel=rt_channel, csa_channel=csa)
        return None

    if sub in (SUBTYPE_BEACON, SUBTYPE_PROBE_RESP):
        layer = scapy.Dot11Beacon if sub == SUBTYPE_BEACON else scapy.Dot11ProbeResp
        if not pkt.haslayer(layer):
            return None
        body = pkt[layer]
        privacy = bool(int(body.cap) & 0x10)
        raw = bytes(body.payload)  # tagged parameters (scapy keeps any FCS separate)
        elements = parse_elements(raw)
        return FrameRecord(
            ts, sub, src, dst, bssid,
            ssid=ssid_from_elements(elements),
            channel=channel_from_elements(elements) or rt_channel,
            security=security_from_elements(elements, privacy),
            signal=signal,
            csa_channel=csa_from_elements(elements),
        )
    return None


# --------------------------------------------------------------------------- #
# FrameRecord -> scapy (for .pcap export, so Wireshark can open the demo)
# --------------------------------------------------------------------------- #
def _rsn_bytes(sec: Security) -> Optional[bytes]:
    base = sec.label.replace("WPA/", "")
    akms: List[int] = {
        "WPA2": [AKM_PSK], "WPA2/WPA3": [AKM_PSK, AKM_SAE], "WPA3": [AKM_SAE],
        "WPA2-Enterprise": [AKM_8021X], "OWE": [AKM_OWE],
    }.get(base, [])
    if not akms:
        return None
    caps = {"required": 0xC0, "capable": 0x80}.get(sec.pmf, 0)
    out = b"\x01\x00" + b"\x00\x0f\xac\x04" + b"\x01\x00" + b"\x00\x0f\xac\x04"
    out += len(akms).to_bytes(2, "little") + b"".join(b"\x00\x0f\xac" + bytes([a]) for a in akms)
    out += caps.to_bytes(2, "little")
    return out


def frame_to_packet(rec: FrameRecord):
    import scapy.all as scapy

    rt = scapy.RadioTap(present="dBm_AntSignal", dBm_AntSignal=rec.signal) \
        if rec.signal is not None else scapy.RadioTap()
    hdr = scapy.Dot11(type=0, subtype=rec.subtype, addr1=rec.dst, addr2=rec.src, addr3=rec.bssid)
    if rec.is_kick:
        body = (scapy.Dot11Deauth(reason=rec.reason or 7) if rec.subtype == SUBTYPE_DEAUTH
                else scapy.Dot11Disas(reason=rec.reason or 8))
        pkt = rt / hdr / body
    elif rec.subtype == SUBTYPE_AUTH:
        pkt = rt / hdr / scapy.Dot11Auth(algo=0, seqnum=1, status=0)
    elif rec.subtype in (SUBTYPE_ASSOC_REQ, SUBTYPE_REASSOC_REQ):
        ssid = (rec.ssid or "").encode()
        layer = scapy.Dot11AssoReq if rec.subtype == SUBTYPE_ASSOC_REQ else scapy.Dot11ReassoReq
        pkt = rt / hdr / layer(cap=0x0431) / scapy.Raw(bytes([0, len(ssid)]) + ssid)
    elif rec.subtype == SUBTYPE_PROBE_REQ:
        ssid = (rec.ssid or "").encode()
        pkt = rt / hdr / scapy.Dot11ProbeReq() / scapy.Raw(bytes([0, len(ssid)]) + ssid)
    elif rec.subtype == SUBTYPE_ACTION:
        pkt = rt / hdr / scapy.Raw(b"\x00\x04" + bytes([37, 3, 1, rec.csa_channel or 1, 3]))
    else:
        sec = rec.security or Security("OPEN", "none", False)
        cap = 0x0001 | (0x0010 if sec.label != "OPEN" else 0)   # ESS (+ privacy)
        layer = scapy.Dot11Beacon if rec.subtype == SUBTYPE_BEACON else scapy.Dot11ProbeResp
        elts = bytes([0, len((rec.ssid or "").encode())]) + (rec.ssid or "").encode()
        elts += bytes([1, 8]) + bytes([0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24])
        if rec.channel is not None:
            elts += bytes([3, 1, rec.channel])
        if rec.csa_channel is not None:
            elts += bytes([37, 3, 1, rec.csa_channel, 3])
        rsn = _rsn_bytes(sec)
        if rsn is not None:
            elts += bytes([48, len(rsn)]) + rsn
        if sec.label.startswith("WPA") and "WPA2" not in sec.label and "WPA3" not in sec.label:
            wpa = b"\x00\x50\xf2\x01\x01\x00\x00\x50\xf2\x02\x01\x00\x00\x50\xf2\x02\x01\x00\x00\x50\xf2\x02"
            elts += bytes([221, len(wpa)]) + wpa
        if sec.wps:
            wps = b"\x00\x50\xf2\x04\x10\x4a\x00\x01\x10"
            elts += bytes([221, len(wps)]) + wps
        pkt = rt / hdr / layer(cap=cap) / scapy.Raw(elts)
    pkt.time = rec.ts
    return pkt


def summarize_security(sec: Optional[Security]) -> Dict[str, object]:
    if sec is None:
        return {}
    return {"security": sec.label, "pmf": sec.pmf, "wps": sec.wps}

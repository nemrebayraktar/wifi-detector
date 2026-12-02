"""Frame sources: live monitor-mode capture, capture files, and export.

    live_frames(...)   - sniff a monitor-mode interface (Linux, root)
    read_frames(path)  - read .pcap / .pcapng / airodump-ng .cap files
    write_frames(...)  - export FrameRecords (e.g. the demo) to .pcap for Wireshark

All need scapy (pip install -e ".[live]"), imported lazily.
"""

from __future__ import annotations

import sys
import threading
import time
from typing import Callable, Iterable, List, Optional

from .frames import FrameRecord, frame_to_packet, packet_to_frame

# Kernel (BPF) filter: management frames only. Data frames, the bulk of the
# traffic, are never copied to Python, which keeps CPU low.
BPF_MGMT = "type mgt"


def _scapy():
    try:
        import scapy.all as scapy
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError('This feature needs scapy: pip install -e ".[live]"') from exc
    return scapy


def read_frames(path: str) -> List[FrameRecord]:
    scapy = _scapy()
    out: List[FrameRecord] = []
    with scapy.PcapReader(path) as reader:
        for pkt in reader:
            rec = packet_to_frame(pkt)
            if rec is not None:
                out.append(rec)
    out.sort(key=lambda r: r.ts)
    return out


def write_frames(records: Iterable[FrameRecord], path: str) -> int:
    scapy = _scapy()
    n = 0
    with scapy.PcapWriter(path, linktype=127, sync=False) as w:   # 127 = radiotap
        for rec in records:
            w.write(frame_to_packet(rec))
            n += 1
    return n


def live_frames(iface: str, duration: Optional[float] = None,
                on_frame: Optional[Callable[[FrameRecord], None]] = None,
                on_tick: Optional[Callable[[float], None]] = None,
                tick_interval: float = 1.0,
                stop_event: Optional[threading.Event] = None) -> None:
    """Sniff management frames; call on_frame for each, on_tick every second."""
    scapy = _scapy()
    stop = threading.Event()

    def handle(pkt) -> None:
        rec = packet_to_frame(pkt)
        if rec is not None and on_frame is not None:
            on_frame(rec)

    if on_tick is not None:
        def ticker() -> None:
            while not stop.wait(tick_interval):
                on_tick(time.time())
        threading.Thread(target=ticker, daemon=True).start()

    stopper = (lambda _p: stop_event.is_set()) if stop_event is not None else None
    try:
        try:
            scapy.sniff(iface=iface, filter=BPF_MGMT, prn=handle, store=False,
                        timeout=duration, stop_filter=stopper)
        except scapy.Scapy_Exception as exc:
            if "filter" not in str(exc).lower():
                raise
            print("[warn] Kernel capture filter unavailable (libpcap missing); "
                  "filtering in Python instead.", file=sys.stderr)
            scapy.sniff(iface=iface, prn=handle, store=False, timeout=duration,
                        stop_filter=stopper)
    finally:
        stop.set()

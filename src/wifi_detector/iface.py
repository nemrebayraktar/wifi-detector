"""Wireless interface handling (Linux), with one hard rule: no permanent change.

Two ways to run, both leave the system exactly as they found it:

  Shared interface (e.g. wlan0mon from `airmon-ng start wlan0`)
      The interface is already in monitor mode, so you created it and you own
      it. The sensor only listens: it never changes its mode, and it never
      changes its channel unless you pass --channel or --hop explicitly, so
      your other tools keep working on the channel you chose.

  Managed interface (e.g. wlan0)
      The sensor switches it to monitor mode for the duration of the run and
      restores it afterwards (normal mode, handed back to NetworkManager),
      also on Ctrl+C or an error. Nothing is written to any config file, no
      service is stopped (no `airmon-ng check kill`), so your other network
      connections stay up.

Every command goes through an injectable `run` function, so all of this is
unit-tested without touching a real interface.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import threading
from typing import Callable, List, Optional

Runner = Callable[[List[str]], str]


def default_runner(argv: List[str]) -> str:
    return subprocess.run(argv, check=True, capture_output=True, text=True).stdout


class InterfaceError(RuntimeError):
    pass


def iface_info(iface: str, run: Runner = default_runner) -> dict:
    """Parse `iw dev <iface> info` -> {'type', 'channel', 'wiphy'}."""
    try:
        out = run(["iw", "dev", iface, "info"])
    except (OSError, subprocess.CalledProcessError) as exc:
        raise InterfaceError(
            f"Interface '{iface}' not found or not wireless. Check it with: iw dev") from exc
    info = {"type": None, "channel": None, "wiphy": None}
    m = re.search(r"^\s*type\s+(\S+)", out, re.M)
    if m:
        info["type"] = m.group(1)
    m = re.search(r"^\s*channel\s+(\d+)", out, re.M)
    if m:
        info["channel"] = int(m.group(1))
    m = re.search(r"^\s*wiphy\s+(\d+)", out, re.M)
    if m:
        info["wiphy"] = int(m.group(1))
    return info


def supported_channels(wiphy: Optional[int], run: Runner = default_runner) -> List[int]:
    """Channels the card can tune to (2.4 GHz, and 5 GHz on dual-band cards)."""
    if wiphy is None:
        return list(range(1, 14))
    try:
        out = run(["iw", "phy", f"phy{wiphy}", "info"])
    except (OSError, subprocess.CalledProcessError):
        return list(range(1, 14))
    chans = []
    for line in out.splitlines():
        m = re.search(r"\*\s+(\d+)(?:\.\d+)?\s+MHz\s+\[(\d+)\]", line)
        if m and "disabled" not in line:
            freq, ch = int(m.group(1)), int(m.group(2))
            if freq < 5925:            # skip 6 GHz: monitor support is rare
                chans.append(ch)
    return chans or list(range(1, 14))


class MonitorSession:
    """Context manager: monitor mode for the duration of the run, then restore."""

    def __init__(self, iface: str, run: Runner = default_runner,
                 log: Callable[[str], None] = print, lang: str = "en") -> None:
        self.iface = iface
        self.tr = lang == "tr"
        self.run = run
        self.log = log
        self.shared = False
        self.changed = False
        self.nm_released = False
        self.wiphy: Optional[int] = None

    # -- entering ----------------------------------------------------------- #
    def __enter__(self) -> "MonitorSession":
        if not sys.platform.startswith("linux"):
            raise InterfaceError(
                "Live Wi-Fi monitoring needs Linux (monitor mode isn't available to "
                "apps on macOS or Windows). Run it in your Kali VM; use 'demo' or "
                "'replay' anywhere.")
        if shutil.which("iw") is None and self.run is default_runner:
            raise InterfaceError("The 'iw' tool is missing: sudo apt install iw")
        info = iface_info(self.iface, self.run)
        self.wiphy = info["wiphy"]
        if info["type"] == "monitor":
            self.shared = True
            self.log(f"{self.iface} zaten monitor modda: sadece dinleniyor, mod ve kanala "
                     f"dokunulmuyor." if self.tr else
                     f"{self.iface} is already in monitor mode: listening only, "
                     f"mode and channel are left as you set them.")
            return self
        self.log(f"{self.iface} bu çalışma için geçici olarak monitor moda alınıyor "
                 f"(çıkışta otomatik eski haline döner)." if self.tr else
                 f"Switching {self.iface} to monitor mode for this run "
                 f"(restored automatically on exit).")
        try:
            if shutil.which("nmcli") or self.run is not default_runner:
                try:
                    self.run(["nmcli", "device", "set", self.iface, "managed", "no"])
                    self.nm_released = True
                except (OSError, subprocess.CalledProcessError):
                    pass  # NetworkManager not running: nothing to release
            self.run(["ip", "link", "set", self.iface, "down"])
            self.changed = True
            self.run(["iw", "dev", self.iface, "set", "type", "monitor"])
            self.run(["ip", "link", "set", self.iface, "up"])
        except (OSError, subprocess.CalledProcessError) as exc:
            self.restore()
            raise InterfaceError(
                f"Couldn't switch {self.iface} to monitor mode ({exc}). Run with sudo, "
                f"or create a monitor interface yourself: sudo airmon-ng start "
                f"{self.iface}, then use --iface {self.iface}mon") from exc
        return self

    # -- leaving ------------------------------------------------------------ #
    def restore(self) -> None:
        steps = []
        if self.changed:
            steps += [["ip", "link", "set", self.iface, "down"],
                      ["iw", "dev", self.iface, "set", "type", "managed"],
                      ["ip", "link", "set", self.iface, "up"]]
        if self.nm_released:
            steps.append(["nmcli", "device", "set", self.iface, "managed", "yes"])
        for argv in steps:
            try:
                self.run(argv)
            except (OSError, subprocess.CalledProcessError) as exc:
                self.log(f"[warn] restore step failed: {' '.join(argv)} ({exc})")
        if steps:
            self.log(f"{self.iface} normal (managed) moda geri alındı." if self.tr else
                     f"{self.iface} restored to managed mode.")
        self.changed = self.nm_released = False

    def __exit__(self, *exc) -> None:
        self.restore()

    # -- channels ----------------------------------------------------------- #
    def current_channel(self) -> Optional[int]:
        try:
            return iface_info(self.iface, self.run)["channel"]
        except InterfaceError:
            return None

    def set_channel(self, channel: int) -> bool:
        try:
            self.run(["iw", "dev", self.iface, "set", "channel", str(channel)])
            return True
        except (OSError, subprocess.CalledProcessError):
            return False

    def channels(self) -> List[int]:
        return supported_channels(self.wiphy, self.run)


class ChannelHopper:
    """Cycles through channels in a background thread (scan / --hop mode)."""

    def __init__(self, session: MonitorSession, channels: List[int], dwell: float = 0.4):
        self.session = session
        self.channels = channels
        self.dwell = dwell
        self.current: Optional[int] = None
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> "ChannelHopper":
        def loop() -> None:
            i = 0
            while not self._stop.is_set():
                ch = self.channels[i % len(self.channels)]
                if self.session.set_channel(ch):
                    self.current = ch
                i += 1
                self._stop.wait(self.dwell)
        self._thread = threading.Thread(target=loop, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)

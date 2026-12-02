"""Native desktop notifications with sound: macOS, Windows, Linux.

Nothing is installed or configured; each OS's built-in mechanism is used:

  macOS    osascript "display notification ... sound name ..."  (Notification Center)
  Windows  PowerShell toast (Windows 10/11 Action Center) + system sound;
           falls back to a topmost message box if toasts are unavailable
  Linux    notify-send (libnotify) + terminal bell / paplay if present

Popups run in a background thread and are rate-limited per attack kind, so a
burst of alerts can't bury your screen.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import threading
import time
from typing import Callable, Dict, List, Optional

Runner = Callable[[List[str]], None]


def _run(argv: List[str]) -> None:
    kwargs = {}
    if sys.platform == "win32":
        kwargs["creationflags"] = 0x08000000      # CREATE_NO_WINDOW
    subprocess.run(argv, check=True, capture_output=True, timeout=15, **kwargs)


def _applescript_str(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _ps_str(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def _xml(s: str) -> str:
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))


def mac_command(title: str, body: str, urgent: bool) -> List[str]:
    sound = "Sosumi" if urgent else "Glass"
    script = (f"display notification {_applescript_str(body[:240])} with title "
              f"{_applescript_str(title[:80])} subtitle \"Sentinel Console\" "
              f"sound name \"{sound}\"")
    return ["osascript", "-e", script]


# Toasts need an AppUserModelID; PowerShell's own is registered on every
# Windows 10/11 install, so no app registration (no permanent change) is needed.
_PS_APP_ID = r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe"


def windows_toast_command(title: str, body: str, urgent: bool) -> List[str]:
    audio = ("ms-winsoundevent:Notification.Looping.Alarm2" if urgent
             else "ms-winsoundevent:Notification.Default")
    loop = ' loop="false"'
    xml = (f'<toast scenario="{"alarm" if urgent else "default"}" duration="short">'
           f'<visual><binding template="ToastGeneric"><text>{_xml(title[:80])}</text>'
           f'<text>{_xml(body[:240])}</text><text placement="attribution">Sentinel Console'
           f'</text></binding></visual><audio src="{audio}"{loop}/>'
           + ('<actions><action content="OK" arguments="ok" activationType="foreground"/>'
              '</actions>' if urgent else "") + '</toast>')
    ps = (
        "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, "
        "ContentType = WindowsRuntime] > $null;"
        "[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, "
        "ContentType = WindowsRuntime] > $null;"
        "$x = New-Object Windows.Data.Xml.Dom.XmlDocument;"
        f"$x.LoadXml({_ps_str(xml)});"
        "$t = New-Object Windows.UI.Notifications.ToastNotification $x;"
        f"[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier("
        f"{_ps_str(_PS_APP_ID)}).Show($t)"
    )
    return ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
            "-Command", ps]


def linux_command(title: str, body: str, urgent: bool) -> List[str]:
    return ["notify-send", "-u", "critical" if urgent else "normal", "-a",
            "Sentinel Console", "-i", "security-high" if urgent else "security-medium",
            title[:80], body[:240]]


class DesktopNotifier:
    def __init__(self, platform: Optional[str] = None, run: Runner = _run,
                 min_interval: float = 8.0, sound: bool = True) -> None:
        self.platform = platform or sys.platform
        self.run = run
        self.min_interval = min_interval
        self.sound = sound
        self._last: Dict[str, float] = {}
        self._lock = threading.Lock()
        self.method = self._detect()

    def _detect(self) -> str:
        p = self.platform
        if p == "darwin":
            return "osascript"
        if p == "win32":
            return "toast"
        if p.startswith("linux"):
            return "notify-send" if (self.run is not _run or shutil.which("notify-send")) \
                else "bell"
        return "none"

    def allowed(self, key: str, now: Optional[float] = None) -> bool:
        now = time.monotonic() if now is None else now
        with self._lock:
            last = self._last.get(key)
            if last is not None and now - last < self.min_interval:
                return False
            self._last[key] = now
            return True

    def notify(self, title: str, body: str, urgent: bool = True, key: str = "") -> bool:
        if not self.allowed(key or title):
            return False
        threading.Thread(target=self._show, args=(title, body, urgent), daemon=True).start()
        return True

    # -- per OS ------------------------------------------------------------- #
    def _show(self, title: str, body: str, urgent: bool) -> None:
        try:
            if self.method == "osascript":
                self.run(mac_command(title, body, urgent))
            elif self.method == "toast":
                self._windows(title, body, urgent)
            elif self.method == "notify-send":
                self.run(linux_command(title, body, urgent))
                self._linux_sound(urgent)
            elif self.method == "bell":
                print("\a", end="", flush=True)
        except Exception as exc:
            print(f"[warn] desktop notification failed ({self.method}): {exc}",
                  file=sys.stderr)

    def _windows(self, title: str, body: str, urgent: bool) -> None:
        try:
            import winsound  # type: ignore
            if self.sound:
                winsound.MessageBeep(0x10 if urgent else 0x40)   # MB_ICONHAND / ASTERISK
        except Exception:
            pass
        try:
            self.run(windows_toast_command(title, body, urgent))
        except Exception:
            # Toasts disabled (Focus Assist / old Windows): a topmost message box
            import ctypes  # type: ignore
            flags = 0x10 if urgent else 0x40
            ctypes.windll.user32.MessageBoxW(None, body, title, flags | 0x40000 | 0x1000)

    def _linux_sound(self, urgent: bool) -> None:
        if not self.sound:
            return
        sound = "/usr/share/sounds/freedesktop/stereo/" + \
            ("alarm-clock-elapsed.oga" if urgent else "message.oga")
        player = shutil.which("paplay") or shutil.which("pw-play")
        if player:
            try:
                subprocess.Popen([player, sound], stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
                return
            except OSError:
                pass
        print("\a", end="", flush=True)

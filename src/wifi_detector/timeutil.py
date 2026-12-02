"""Human-facing time formatting: the machine's local time, with its UTC offset.

Logs (JSON) keep raw epoch seconds, which every SIEM understands; everything a
person reads (console, alerts, the Markdown report) uses local time and says
which offset it is, e.g. "2026-11-28 20:46:11 (UTC+03:00)".
"""

from __future__ import annotations

from datetime import datetime, timezone


def _local(ts: float) -> datetime:
    try:
        return datetime.fromtimestamp(ts).astimezone()
    except (OSError, OverflowError, ValueError):
        # Windows can't convert timestamps close to 1970 (or far future) to
        # local time; fall back to UTC rather than crash a report.
        return datetime.fromtimestamp(ts, tz=timezone.utc)


def fmt_time(ts: float) -> str:
    return _local(ts).strftime("%H:%M:%S")


def fmt_datetime(ts: float) -> str:
    return _local(ts).strftime("%Y-%m-%d %H:%M:%S")


def utc_offset(ts: float) -> str:
    """'UTC+03:00' style label for the local offset at that moment."""
    off = _local(ts).strftime("%z")  # e.g. +0300
    if not off:
        return "UTC"
    return f"UTC{off[:3]}:{off[3:]}"

"""Sentinel Console: auth, input validation, state, notifications (mocked)."""

import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from sentinel_console import notify as N
from sentinel_console.server import Console, _sanitize, make_handler

KEY = "s3cret"


@pytest.fixture
def server():
    shown = []

    class FakeNotifier:
        method = "fake"

        def notify(self, title, body, urgent=True, key=""):
            shown.append((title, urgent))

    console = Console(KEY, notifier=FakeNotifier())
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(console))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", console, shown
    srv.shutdown()


def post(url, body, key=KEY):
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    req = urllib.request.Request(url + "/api/events", data=data, method="POST",
                                 headers={"X-Sentinel-Key": key,
                                          "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def get_state(url):
    with urllib.request.urlopen(url + "/api/state") as r:
        return json.load(r)


ALERT = {"v": 1, "type": "alert", "sensor": "wifi", "host": "kali", "kind": "deauth",
         "label": "Deauth attack", "state": "start", "severity": "high", "ts": 1000.0,
         "title": "📡 Deauth attack started", "text": "40/s", "details": {"rate": 40}}


def test_events_need_the_key(server):
    url, _, shown = server
    assert post(url, ALERT, key="wrong") == 401
    assert post(url, ALERT, key="") == 401
    assert not shown


def test_alert_lifecycle_and_popup(server):
    url, _, shown = server
    assert post(url, ALERT) == 200
    s = get_state(url)
    assert s["seq"] == 1 and s["active"][0]["kind"] == "deauth"
    assert shown == [("📡 Deauth attack started", True)]
    assert post(url, {**ALERT, "state": "end", "title": "ended"}) == 200
    s = get_state(url)
    assert s["active"] == [] and s["totals"] == {"deauth": 1}
    assert len(shown) == 1          # "ended" goes to the dashboard, no popup


def test_status_builds_series_and_keeps_audit(server):
    url, _, _ = server
    st = {"v": 1, "type": "status", "sensor": "wifi", "host": "kali", "ts": 1.0,
          "metrics": {"deauth_rate": 0.5}, "audit": [{"ssid": "x", "grade": "A"}]}
    post(url, st)
    post(url, {**st, "ts": 6.0, "audit": None})
    sensor = get_state(url)["sensors"][0]
    assert len(sensor["series"]) == 2 and sensor["online"]
    assert sensor["status"]["audit"][0]["grade"] == "A"


def test_local_dashboard_gets_connect_hints(server):
    url, _, _ = server
    assert get_state(url)["connect"]["key"] == KEY


def test_garbage_is_rejected(server):
    url, _, _ = server
    assert post(url, b"not json") == 400
    assert post(url, {"v": 2, "type": "alert"}) == 400
    assert post(url, b"x" * 70000) == 413


def test_turkish_text_survives_and_drives_popups():
    shown = []

    class N:
        def notify(self, title, body, urgent=True, key=""):
            shown.append((title, body))

    c = Console(KEY, notifier=N(), lang="tr")
    c.ingest({**ALERT, "title_tr": "📡 Deauth saldırısı başladı", "text_tr": "40/sn"})
    assert shown[0][0] == "📡 Deauth saldırısı başladı" and shown[0][1].startswith("40/sn")
    assert c.store.alerts[-1]["text_tr"] == "40/sn"


def test_sanitize_clips_and_filters():
    m = _sanitize({**ALERT, "title": "A" * 1000, "details": {"x": object(), "ok": 1}})
    assert len(m["title"]) == 120 and m["details"] == {"ok": 1}
    assert _sanitize({"v": 1, "type": "evil"}) is None


def test_dashboard_page_served(server):
    url, _, _ = server
    with urllib.request.urlopen(url + "/") as r:
        assert b"Sentinel Console" in r.read()


def test_test_button_creates_alert(server):
    url, console, shown = server
    req = urllib.request.Request(url + "/api/test", data=b"", method="POST")
    urllib.request.urlopen(req).read()
    assert get_state(url)["alerts"][-1]["kind"] == "test"


# --------------------------------------------------------------------------- #
# Native notifications: right command per OS, quoting safe, rate limited
# --------------------------------------------------------------------------- #
def test_macos_command_escapes_quotes():
    argv = N.mac_command('Evil "twin"', 'say "hi" \\ bye', True)
    assert argv[0] == "osascript"
    assert '\\"twin\\"' in argv[2] and "Sosumi" in argv[2]


def test_windows_toast_escapes_xml_and_powershell():
    argv = N.windows_toast_command("A <b> & 'c'", "x", True)
    ps = argv[-1]
    assert "&lt;b&gt; &amp;" in ps and "''c''" in ps and "Alarm2" in ps


def test_linux_command():
    assert N.linux_command("t", "b", True)[:3] == ["notify-send", "-u", "critical"]


def test_notifier_dispatch_and_rate_limit(monkeypatch):
    ran = []
    n = N.DesktopNotifier(platform="darwin", run=ran.append, min_interval=60)
    assert n.method == "osascript"
    n._show("t", "b", True)
    assert ran and ran[0][0] == "osascript"
    assert n.allowed("k", now=0) and not n.allowed("k", now=10) and n.allowed("k", now=61)
    assert N.DesktopNotifier(platform="win32", run=ran.append).method == "toast"
    assert N.DesktopNotifier(platform="linux", run=ran.append).method == "notify-send"

"""Alert lifecycle, the no-permanent-change interface rule, capture round trips,
report and CLI smoke tests."""

import io
import subprocess

import pytest

from wifi_detector import iface as I
from wifi_detector.alerts import ConsoleSink, JsonlSink, WifiAlerter, event_to_text
from wifi_detector.audit import audit_networks
from wifi_detector.cli import main
from wifi_detector.report import build_report
from wifi_detector.simulator import WifiScenario, generate
from wifi_detector.wids import WifiConfig, WifiDetector, run_frames


def events_for(attacks):
    det = WifiDetector(WifiConfig())
    windows = run_frames(det, generate(WifiScenario(attacks=attacks)))
    al = WifiAlerter(host="test")
    evs = [e for w in windows for e in al.process(w)] + al.close_all()
    return det, windows, evs


# --------------------------------------------------------------------------- #
# Alerts
# --------------------------------------------------------------------------- #
def test_continuous_attack_gives_one_start_and_one_end():
    _, _, evs = events_for(("deauth",))
    deauth = [e for e in evs if e["kind"] == "deauth"]
    assert [e["state"] for e in deauth] == ["start", "end"]
    assert "EvimWiFi" in deauth[0]["text"]
    assert deauth[1]["details"]["frames"] > 100


def test_chain_alert_once_per_deauth():
    _, _, evs = events_for(("deauth", "evil_twin", "karma", "csa"))
    assert sum(1 for e in evs if e["kind"] == "attack_chain") == 1


def test_events_use_the_shared_format():
    _, _, evs = events_for(("deauth", "evil_twin"))
    for e in evs:
        assert e["v"] == 1 and e["type"] == "alert" and e["sensor"] == "wifi"
        assert e["state"] in ("start", "end", "event")
        assert e["title"] and e["text"] and e["ts"] > 0


def test_console_and_jsonl_sinks(tmp_path):
    _, _, evs = events_for(("beacon_flood",))
    out = io.StringIO()
    sink = ConsoleSink(color=False, stream=out)
    path = tmp_path / "a" / "alerts.jsonl"
    js = JsonlSink(str(path))
    for e in evs:
        sink.send(e)
        js.send(e)
    assert "Beacon flood started" in out.getvalue()
    assert len(path.read_text(encoding="utf-8").splitlines()) == len(evs)
    assert "Wi-Fi sensor @ test" in event_to_text(evs[0])


def test_report_in_both_languages():
    det, windows, evs = events_for(("deauth", "evil_twin"))
    audits = audit_networks(det.networks)
    en = build_report(windows, evs, audits, "sim", "en")
    tr = build_report(windows, evs, audits, "sim", "tr")
    assert "Attacks detected" in en and "Network security audit" in en
    assert "Saldırı tespit edildi" in tr and "WPS açık" in tr


# --------------------------------------------------------------------------- #
# Interface handling: nothing permanent
# --------------------------------------------------------------------------- #
class FakeIw:
    def __init__(self, start_type="managed", fail_on=None):
        self.type = start_type
        self.calls = []
        self.fail_on = fail_on

    def __call__(self, argv):
        cmd = " ".join(argv)
        self.calls.append(cmd)
        if self.fail_on and self.fail_on in cmd:
            raise subprocess.CalledProcessError(1, argv)
        if argv[:2] == ["iw", "dev"] and argv[-1] == "info":
            return f"Interface x\n\ttype {self.type}\n\twiphy 0\n\tchannel 6 (2437 MHz)\n"
        if len(argv) > 5 and argv[3:5] == ["set", "type"]:
            self.type = argv[5]
        if argv[:2] == ["iw", "phy"]:
            return ("* 2412 MHz [1] (20.0 dBm)\n* 2437 MHz [6] (20.0 dBm)\n"
                    "* 2484 MHz [14] (disabled)\n* 5180 MHz [36] (20.0 dBm)\n"
                    "* 5955 MHz [1] (20.0 dBm)\n")
        return ""


@pytest.fixture(autouse=True)
def linux(monkeypatch):
    monkeypatch.setattr(I.sys, "platform", "linux")


def test_managed_interface_is_restored_even_on_ctrl_c():
    fake = FakeIw()
    with pytest.raises(KeyboardInterrupt):
        with I.MonitorSession("wlan0", run=fake, log=lambda m: None):
            assert fake.type == "monitor"
            raise KeyboardInterrupt
    assert fake.type == "managed"
    assert fake.calls[-1] == "nmcli device set wlan0 managed yes"


def test_shared_monitor_interface_is_never_touched():
    fake = FakeIw(start_type="monitor")
    with I.MonitorSession("wlan0mon", run=fake, log=lambda m: None) as s:
        assert s.shared
    assert not [c for c in fake.calls if " set " in c]


def test_failed_switch_rolls_back():
    fake = FakeIw(fail_on="set type monitor")
    with pytest.raises(I.InterfaceError):
        with I.MonitorSession("wlan0", run=fake, log=lambda m: None):
            pass
    assert fake.type == "managed"
    assert "nmcli device set wlan0 managed yes" in fake.calls


def test_supported_channels_include_5ghz_skip_disabled_and_6ghz():
    assert I.supported_channels(0, FakeIw()) == [1, 6, 36]


def test_missing_interface_gives_a_clear_error():
    with pytest.raises(I.InterfaceError, match="not found"):
        I.iface_info("nope", FakeIw(fail_on="nope"))


def test_non_linux_refuses_live_mode(monkeypatch):
    monkeypatch.setattr(I.sys, "platform", "darwin")
    with pytest.raises(I.InterfaceError, match="Linux"):
        with I.MonitorSession("en0", run=FakeIw(), log=lambda m: None):
            pass


# --------------------------------------------------------------------------- #
# Capture files and CLI
# --------------------------------------------------------------------------- #
def test_pcap_round_trip_gives_the_same_detections(tmp_path):
    pytest.importorskip("scapy")
    from wifi_detector.capture import read_frames, write_frames
    frames = generate(WifiScenario(attacks=("deauth", "evil_twin", "csa")))
    path = tmp_path / "sim.pcap"
    write_frames(frames, str(path))
    back = read_frames(str(path))
    assert len(back) == len(frames)
    det = WifiDetector(WifiConfig())
    found = {k for w in run_frames(det, back) for k in w.attacks}
    assert {"deauth", "evil_twin", "csa", "attack_chain"} <= found


def test_cli_demo_writes_report(tmp_path, capsys):
    rep = tmp_path / "r.md"
    assert main(["demo", "--attacks", "deauth,karma", "--report", str(rep), "--lang", "tr"]) == 0
    out = capsys.readouterr().out
    assert "Deauth saldırısı başladı" in out and "Karma" in out
    assert "Ağ güvenlik denetimi" in rep.read_text(encoding="utf-8")


def test_cli_english(capsys):
    assert main(["demo", "--attacks", "deauth", "--lang", "en", "--no-audit"]) == 0
    assert "Deauth attack started" in capsys.readouterr().out


def test_every_event_is_bilingual():
    from wifi_detector.simulator import ALL_ATTACKS
    _, _, evs = events_for(ALL_ATTACKS)
    for e in evs:
        assert e["title_tr"] and e["text_tr"] and e["label_tr"]
        assert e["title_tr"] != e["title"]
    assert "Sahte MAC" in event_to_text(
        next(e for e in evs if e["kind"] == "bssid_spoof"), "tr")


def test_disassoc_flood_alerts_separately():
    _, _, evs = events_for(("disassoc",))
    kinds = [(e["kind"], e["state"]) for e in evs]
    assert kinds == [("disassoc", "start"), ("disassoc", "end")]


def test_chain_after_disassoc_and_spoof_is_high_priority():
    _, _, evs = events_for(("disassoc", "bssid_spoof"))
    chain = [e for e in evs if e["kind"] == "attack_chain"]
    assert len(chain) == 1 and chain[0]["severity"] == "high"
    assert "YÜKSEK ÖNCELİK" in chain[0]["title_tr"]


def test_cli_rejects_unknown_attack():
    with pytest.raises(SystemExit):
        main(["demo", "--attacks", "nope"])


def test_telegram_waits_while_offline_and_delivers_later():
    import threading
    import time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from wifi_detector.alerts import TelegramSink
    got = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            got.append(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass

    sink = TelegramSink("tok", "1", timeout=0.5)
    sink.api_base = "http://127.0.0.1:9"          # offline
    sink.retry_delay = 0.2
    _, _, evs = events_for(("deauth",))
    sink.send(evs[0])
    time.sleep(0.4)
    assert not got
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    sink.api_base = f"http://127.0.0.1:{srv.server_address[1]}"
    for _ in range(80):
        if got:
            break
        time.sleep(0.1)
    srv.shutdown()
    assert got, "queued alert was not delivered after the network came back"

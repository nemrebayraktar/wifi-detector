"""Phone mode: SMS bomb detection, important messages in the flood, scam SMS,
code masking, and the console's /api/sms endpoints."""

import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from sentinel_console.phone import PhoneWatch, demo_flood, is_important, is_otp, mask_codes
from sentinel_console.server import Console, make_handler


def run_flood(**kw):
    w = PhoneWatch(**kw)
    alerts = []
    for s, t, ts in demo_flood(start=1000):
        alerts += w.add("tel", s, t, ts)
    alerts += w.tick(10_000)
    return w, alerts


def test_flood_is_detected_once_with_calm_bilingual_text():
    _, alerts = run_flood()
    bomb = [a for a in alerts if a["kind"] == "sms_bomb"]
    assert [a["state"] for a in bomb] == ["start", "end"]
    assert "sakin ol" in bomb[0]["title_tr"] and "stay calm" in bomb[0]["title"]
    assert "Yapma:" in bomb[0]["text_tr"] and "Don't:" in bomb[0]["text"]


def test_bank_login_during_flood_is_highlighted_not_called_scam():
    _, alerts = run_flood()
    imp = [a for a in alerts if a["kind"] == "sms_important"]
    assert len(imp) == 1 and imp[0]["details"]["brand"] == "Akbank"
    assert not any(a["kind"] == "sms_scam" and "AKBANK" in a["title"] for a in alerts)


def test_fake_cargo_in_flood_is_flagged():
    _, alerts = run_flood()
    assert any(a["kind"] == "sms_scam" and a["severity"] == "high" for a in alerts)


def test_a_few_codes_are_not_a_bomb():
    w = PhoneWatch()
    out = []
    for i, s in enumerate(["Getir", "Trendyol", "Getir"]):
        out += w.add("tel", s, f"{s} dogrulama kodunuz: 12345{i}", 1000 + i * 30)
    assert out == []


def test_same_sender_repeating_is_not_a_bomb():
    w = PhoneWatch()
    out = []
    for i in range(10):
        out += w.add("tel", "Getir", f"Getir kodunuz: 1234{i}", 1000 + i * 5)
    assert not any(a["kind"] == "sms_bomb" for a in out)


def test_masking_and_classification():
    assert mask_codes("Kodunuz 482913, tutar 1.250 TL") == "Kodunuz ••••••, tutar 1.250 TL"
    assert "0850 222 25 25" in mask_codes("Siz degilseniz 0850 222 25 25'i arayin")
    assert is_otp("Instagram kodun: 123456") and not is_otp("Toplanti 1430'da")
    assert is_important("ZIRAAT", "Kartinizla 2.500 TL harcama yapildi") == "Ziraat Bankası"
    assert is_important("Getir", "Siparisiniz yolda") is None


@pytest.fixture
def srv():
    c = Console("k")
    s = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(c))
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{s.server_address[1]}", c
    s.shutdown()


def call(url, data=None, headers=None):
    req = urllib.request.Request(url, data=data, headers=headers or {},
                                 method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, None


def test_sms_endpoint_accepts_json_get_and_plain_text(srv):
    url, c = srv
    assert call(url + "/api/sms", json.dumps({"from": "PTT", "text": "Kargonuz teslim "
                "edilemedi: ptt-kargo-tr.xyz/a", "device": "android"}).encode(),
                {"X-Sentinel-Key": "k"})[1]["alerts"] == 1
    assert call(url + "/api/sms?key=k&from=Getir&text=Getir%20kodunuz%20123456&device=iphone")[0] == 200
    assert call(url + "/api/sms?key=k", b"Trendyol kodunuz 112233")[0] == 200
    assert call(url + "/api/sms?key=bad", b"x")[0] == 401
    st = call(url + "/api/phone")[1]
    texts = [m["text"] for m in st["messages"]]
    assert "Getir kodunuz ••••••" in texts and not any("123456" in t for t in texts)
    snap = c.store.snapshot()
    assert {s["host"] for s in snap["sensors"] if s["sensor"] == "phone"} == {"android", "iphone", "phone"}


def test_check_endpoint_and_phone_page(srv):
    url, _ = srv
    code, d = call(url + "/api/check", "e-Devlet cezaniz var: turkiye-gov-tr.com/odeme".encode(),
                   {"Content-Type": "text/plain"})
    assert code == 200 and d["verdict"] == "scam" and d["advice"]["tr"]
    with urllib.request.urlopen(url + "/phone") as r:
        assert "Telefon koruması" in r.read().decode()


def test_sender_and_device_from_headers_or_query(srv):
    url, c = srv
    call(url + "/api/sms?key=k&device=pixel", b"Getir kodunuz 123456", {"X-From": "GETIR"})
    m = c.phone.messages[-1]
    assert m["device"] == "pixel" and m["from"] == "GETIR"

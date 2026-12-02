"""Every attack in the simulator must be caught, at the right time, with no
false alarms on the neighbours, and the audit must grade networks correctly."""

import pytest

from wifi_detector.audit import audit_networks
from wifi_detector.frames import FrameRecord, Security, band_of, freq_to_channel
from wifi_detector.simulator import ALL_ATTACKS, HOME_BSSID, HOME_SSID, WifiScenario, generate
from wifi_detector.wids import WifiConfig, WifiDetector, run_frames


def run(attacks=ALL_ATTACKS, **cfg):
    det = WifiDetector(WifiConfig(**cfg))
    return det, run_frames(det, generate(WifiScenario(attacks=attacks)))


def kinds(windows):
    found = []
    for w in windows:
        for k in w.attacks:
            if k not in found:
                found.append(k)
    return found


def test_baseline_alone_is_clean():
    _, windows = run(attacks=())
    assert windows and not any(w.is_attack for w in windows)


@pytest.mark.parametrize("attack", ALL_ATTACKS)
def test_each_attack_is_detected_alone(attack):
    _, windows = run(attacks=(attack,))
    assert attack in kinds(windows)
    # nothing during the learning period
    assert not any(w.is_attack for w in windows if w.learning)


def test_full_scenario_finds_everything_including_chain():
    _, windows = run()
    found = kinds(windows)
    for k in ALL_ATTACKS:
        assert k in found
    assert "attack_chain" in found


def test_no_chain_without_a_preceding_deauth():
    _, windows = run(attacks=("evil_twin", "karma"))
    assert "attack_chain" not in kinds(windows)


def test_evil_twin_offering_weaker_security_is_high_severity():
    _, windows = run(attacks=("evil_twin",))
    sev = [f.severity for w in windows for f in w.evil_twin.findings]
    assert "high" in sev
    assert all(f.ssid == HOME_SSID for w in windows for f in w.evil_twin.findings)


def test_trusted_bssid_is_not_a_twin():
    _, base = run(attacks=("evil_twin",))
    twins = {f.bssid for w in base for f in w.evil_twin.findings}
    _, windows = run(attacks=("evil_twin",), trusted_bssids=twins)
    assert not any(w.evil_twin.is_attack for w in windows)


def test_deauth_threshold_controls_sensitivity():
    _, windows = run(attacks=("deauth",), deauth_threshold=500)
    assert not any(w.deauth.is_attack for w in windows)


def test_watch_ssids_limits_twin_checks_to_your_network():
    _, windows = run(attacks=("evil_twin",), watch_ssids={"SomeoneElse"})
    assert not any(w.evil_twin.is_attack for w in windows)


def test_bssid_spoof_uses_the_real_mac_and_keeps_audit_clean():
    det, windows = run(attacks=("bssid_spoof",))
    spoofs = [f for w in windows for f in w.bssid_spoof.findings]
    assert len(spoofs) == 1 and spoofs[0].bssid == HOME_BSSID
    assert "OPEN" in spoofs[0].reason and "ZAYIF" in spoofs[0].reason_tr
    assert det.networks[HOME_BSSID].security.label == "WPA2"   # impostor didn't overwrite


def test_innocent_disassoc_is_not_a_flood():
    _, windows = run(attacks=())
    assert not any(w.disassoc.is_attack for w in windows)
    assert any(w.disassoc.frames for w in windows)


def test_audit_uses_only_genuine_networks():
    det, _ = run()
    audits = {a.ssid: a for a in audit_networks(det.networks)}
    home = audits[HOME_SSID]
    assert home.bssids == [HOME_BSSID]          # fakes didn't pollute it
    assert home.grade == "C" and home.wps
    assert audits["Kafe_Misafir"].grade == "F"
    assert audits["Komsu_5G"].grade == "A" and audits["Komsu_5G"].bands == ["5 GHz"]
    assert not any(s.startswith("FREE_WIFI") for s in audits)


def test_channels_and_bands():
    assert freq_to_channel(2412) == 1 and freq_to_channel(2484) == 14
    assert freq_to_channel(5180) == 36 and freq_to_channel(5825) == 165
    assert band_of(6) == "2.4 GHz" and band_of(149) == "5 GHz"


def test_spoofed_csa_from_the_real_bssid_is_caught():
    _, windows = run(attacks=("csa",))
    csa = [f for w in windows for f in w.csa.findings]
    assert csa and csa[0].bssid == HOME_BSSID


def test_tick_closes_quiet_windows():
    det = WifiDetector(WifiConfig())
    det.update(FrameRecord(ts=100.0, subtype=8, src=HOME_BSSID, dst="ff:ff:ff:ff:ff:ff",
                           bssid=HOME_BSSID, ssid=HOME_SSID, channel=6,
                           security=Security("WPA2", "capable", False)))
    assert det.tick(101.0) is None
    w = det.tick(106.0)
    assert w is not None and w.beacons == 1

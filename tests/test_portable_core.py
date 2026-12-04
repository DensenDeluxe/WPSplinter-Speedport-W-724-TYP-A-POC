"""The portable runner must recover the key from a new, linked RF capture."""

from __future__ import annotations

import sys
import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from portable_core import _write_psk_atomic, application_dir, finalize_capture, recover_psk  # noqa: E402
import portable_experiment  # noqa: E402


def test_recovers_key_from_live_context():
    payload = (ROOT / "captures" / "wps-context-0044d158-recapture-512.bin").read_bytes()
    assert recover_psk(payload) == "9647904684063022"


def _context_with_key(key: bytes, length: int = 768) -> bytes:
    payload = bytearray(length)
    payload[452:460] = b"WPA2-PSK"
    payload[473:473 + len(key)] = key
    return bytes(payload)


def test_recovers_changed_mixed_character_key():
    assert recover_psk(_context_with_key(b"New! PSK_2026#abc")) == "New! PSK_2026#abc"


def test_recovers_shifted_single_context_record():
    payload = b"\x00" * 24 + _context_with_key(b"Shifted-Key#2026")
    assert recover_psk(payload) == "Shifted-Key#2026"


def test_rejects_ambiguous_context_records():
    payload = _context_with_key(b"First-Key#2026")
    with pytest.raises(ValueError, match="multiple"):
        recover_psk(payload + payload)


def test_recovers_maximum_length_passphrase():
    key = b"A" * 63
    assert recover_psk(_context_with_key(key)) == key.decode("ascii")


def test_recovers_64_digit_hex_psk():
    key = b"0123456789abcdef" * 4
    assert recover_psk(_context_with_key(key)) == key.decode("ascii")


def test_preserves_unicode_and_spaces_in_psk_txt(tmp_path):
    value = "Päss w0rd ! 2026"
    assert recover_psk(_context_with_key(value.encode("utf-8"))) == value
    output = tmp_path / "psk.txt"
    _write_psk_atomic(output, value)
    assert output.read_text(encoding="utf-8") == value + "\n"


def test_recovers_windows_1252_encoded_special_character():
    raw_key = b"Seven!Chars" + bytes([0xA3]) + b"More#2026"
    assert recover_psk(_context_with_key(raw_key)) == "Seven!Chars£More#2026"


@pytest.mark.parametrize("payload", [
    b"no WLAN record",
    _context_with_key(b"short"),
    _context_with_key(b"Bad\x01Key-2026"),
])
def test_rejects_missing_or_malformed_key(payload):
    with pytest.raises(ValueError):
        recover_psk(payload)


def test_rejects_key_cut_off_by_short_memory_read():
    payload = bytearray(512)
    payload[452:460] = b"WPA2-PSK"
    payload[473:] = b"A" * 39
    with pytest.raises(ValueError, match="terminated"):
        recover_psk(bytes(payload))


def test_writes_only_key_next_to_frozen_exe_after_pcap_match(tmp_path, monkeypatch):
    payload = ROOT / "captures" / "wps-context-0044d158-recapture-512.bin"
    pcap = ROOT / "captures" / "w724-wps-live-read-20261204.pcap"
    exe = tmp_path / "portable" / "WPSplinter-W724V.exe"
    exe.parent.mkdir()
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(exe))
    monkeypatch.chdir(tmp_path)

    output = application_dir() / "psk.txt"
    result = finalize_capture(payload, pcap, output, "58:2a:f7:da:51:83")

    assert output == exe.parent / "psk.txt"
    assert output.read_text(encoding="ascii") == "9647904684063022\n"
    assert result["psk"] == "9647904684063022"
    assert result["frames"] == 86
    assert result["eapol_frames"] == 10


def test_failed_pcap_validation_does_not_replace_psk(tmp_path):
    payload = ROOT / "captures" / "wps-context-0044d158-recapture-512.bin"
    broken_pcap = tmp_path / "bad.pcap"
    broken_pcap.write_bytes(b"not a pcap")
    output = tmp_path / "psk.txt"
    output.write_text("previous-key\n", encoding="ascii")

    with pytest.raises(ValueError):
        finalize_capture(payload, broken_pcap, output, "58:2a:f7:da:51:83")

    assert output.read_text(encoding="ascii") == "previous-key\n"


def _arguments():
    return SimpleNamespace(
        bssid="58:2a:f7:da:51:83", ssid="WLAN-8YUCCZ", channel=1,
        capture_card="wlan1", transmit_card="wlan0", address=0x44D158,
        length=512, wait=8.0, pre_roll=2.0, post_roll=2.0,
    )


def test_one_click_run_writes_psk_and_evidence_next_to_exe(tmp_path, monkeypatch):
    monkeypatch.setattr(portable_experiment, "application_dir", lambda: tmp_path)

    async def captured(args):
        args.raw_out.write_bytes(
            (ROOT / "captures" / "wps-context-0044d158-recapture-512.bin").read_bytes())
        args.out.write_bytes(
            (ROOT / "captures" / "w724-wps-live-read-20261204.pcap").read_bytes())
        return 0

    monkeypatch.setattr(portable_experiment.capture_live_pcap, "run", captured)
    assert asyncio.run(portable_experiment.execute(_arguments())) == 0
    assert (tmp_path / "psk.txt").read_text(encoding="ascii") == "9647904684063022\n"
    run_dir, = (tmp_path / "runs").iterdir()
    report = json.loads((run_dir / "result.json").read_text(encoding="utf-8"))
    assert report["status"] == "success"
    assert report["frames"] == 86


def test_failed_capture_does_not_update_existing_psk(tmp_path, monkeypatch):
    monkeypatch.setattr(portable_experiment, "application_dir", lambda: tmp_path)
    (tmp_path / "psk.txt").write_text("old-key\n", encoding="ascii")

    async def failed(_args):
        return 1

    monkeypatch.setattr(portable_experiment.capture_live_pcap, "run", failed)
    assert asyncio.run(portable_experiment.execute(_arguments())) == 1
    assert (tmp_path / "psk.txt").read_text(encoding="ascii") == "old-key\n"
    run_dir, = (tmp_path / "runs").iterdir()
    report = json.loads((run_dir / "result.json").read_text(encoding="utf-8"))
    assert report["status"] == "capture_failed"


def test_can_reprocess_saved_live_run_without_transmitting(tmp_path, monkeypatch):
    monkeypatch.setattr(portable_experiment, "application_dir", lambda: tmp_path)
    run_dir = tmp_path / "runs" / "saved"
    run_dir.mkdir(parents=True)
    (run_dir / "wps-context.bin").write_bytes(
        (ROOT / "captures" / "wps-context-0044d158-recapture-512.bin").read_bytes())
    (run_dir / "wps-session.pcap").write_bytes(
        (ROOT / "captures" / "w724-wps-live-read-20261204.pcap").read_bytes())

    assert portable_experiment.recover_existing_run(run_dir, "58:2a:f7:da:51:83") == 0
    assert (tmp_path / "psk.txt").read_text(encoding="utf-8") == "9647904684063022\n"
    report = json.loads((run_dir / "recovery.json").read_text(encoding="utf-8"))
    assert report["status"] == "success"

"""ZeroCD Wi-Fi dongles should be usable without manual ejecting."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import adapter_discovery  # noqa: E402


def test_ejects_all_present_zerocd_stubs_before_listing_cards(monkeypatch):
    state = {"stubs": 2, "ejected": False}

    def raw_devices():
        return [SimpleNamespace(idVendor=0x0BDA, idProduct=0x1A2B)
                for _ in range(state["stubs"])]

    def eject():
        state["ejected"] = True
        state["stubs"] = 0

    monkeypatch.setattr(adapter_discovery, "raw_devices", raw_devices)
    monkeypatch.setattr(adapter_discovery, "zerocd_ids", lambda: [(0x0BDA, 0x1A2B)])
    monkeypatch.setattr(adapter_discovery, "_ejector", SimpleNamespace(eject_present=eject))
    monkeypatch.setattr(adapter_discovery, "wlan_ifaces", lambda: list(range(6 if state["ejected"] else 4)))
    monkeypatch.setattr(adapter_discovery.time, "sleep", lambda _delay: None)

    assert len(adapter_discovery.available_cards(wait_seconds=0.1)) == 6
    assert state["ejected"]

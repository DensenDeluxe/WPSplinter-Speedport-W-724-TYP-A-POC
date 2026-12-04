"""The interactive menu must confirm the known W 724V target before transmission."""

from __future__ import annotations

import io
import sys
from pathlib import Path

from rich.console import Console


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import interactive_menu  # noqa: E402


def network(ssid: str, bssid: str):
    return interactive_menu.Network(
        ssid=ssid, bssid=bssid, channel=1, security="WPA2",
        wps="enabled", rssi=-42)


def test_menu_requires_confirmed_exact_bssid(monkeypatch):
    other = network("WLAN-8YUCCZ", "00:11:22:33:44:55")
    target = network("WLAN-8YUCCZ", "58:2a:f7:da:51:83")
    console = Console(file=io.StringIO(), force_terminal=False)
    monkeypatch.setattr(interactive_menu.Prompt, "ask", lambda *a, **k: "2")
    monkeypatch.setattr(interactive_menu.Confirm, "ask", lambda *a, **k: True)

    assert interactive_menu.choose_network(
        console, [other, target], "58:2a:f7:da:51:83") == target


def test_menu_does_not_confirm_a_different_bssid(monkeypatch):
    other = network("WLAN-8YUCCZ", "00:11:22:33:44:55")
    target = network("WLAN-8YUCCZ", "58:2a:f7:da:51:83")
    console = Console(file=io.StringIO(), force_terminal=False)
    monkeypatch.setattr(interactive_menu.Prompt, "ask", lambda *a, **k: "1")
    called = []
    monkeypatch.setattr(interactive_menu.Confirm, "ask", lambda *a, **k: called.append(1))

    assert interactive_menu.choose_network(
        console, [other, target], "58:2a:f7:da:51:83") is None
    assert not called

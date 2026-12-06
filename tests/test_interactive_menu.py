"""The interactive menu must confirm the known W 724V target before transmission."""

from __future__ import annotations

import io
import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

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


def test_menu_allows_another_bssid_after_owner_confirmation(monkeypatch):
    other = network("WLAN-8YUCCZ", "00:11:22:33:44:55")
    target = network("WLAN-8YUCCZ", "58:2a:f7:da:51:83")
    console = Console(file=io.StringIO(), force_terminal=False)
    monkeypatch.setattr(interactive_menu.Prompt, "ask", lambda *a, **k: "1")
    called = []
    monkeypatch.setattr(interactive_menu.Confirm, "ask", lambda *a, **k: called.append(1) or True)

    assert interactive_menu.choose_network(
        console, [other, target], "58:2a:f7:da:51:83") == other
    assert called


def test_menu_rejects_an_unconfirmed_other_router(monkeypatch):
    other = network("Other W724V", "00:11:22:33:44:55")
    console = Console(file=io.StringIO(), force_terminal=False)
    monkeypatch.setattr(interactive_menu.Prompt, "ask", lambda *a, **k: "1")
    monkeypatch.setattr(interactive_menu.Confirm, "ask", lambda *a, **k: False)

    assert interactive_menu.choose_network(
        console, [other], "58:2a:f7:da:51:83") is None


def test_menu_exits_cleanly_on_closed_input(monkeypatch):
    target = network("WLAN-8YUCCZ", "58:2a:f7:da:51:83")
    console = Console(file=io.StringIO(), force_terminal=False)

    def no_input(*_args, **_kwargs):
        raise EOFError

    monkeypatch.setattr(interactive_menu.Prompt, "ask", no_input)
    assert interactive_menu.choose_network(
        console, [target], "58:2a:f7:da:51:83") is None


def test_scan_uses_second_adapter_when_first_cannot_open(monkeypatch):
    events = []

    def card(name, denied):
        item = SimpleNamespace(
            name=name,
            driver=SimpleNamespace(SUPPORTED_CHANNELS=(1,)),
        )

        async def connect():
            events.append((name, "connect"))
            if denied:
                raise PermissionError("USB access denied")
            return True

        async def set_channel(_channel):
            events.append((name, "channel"))

        async def close():
            events.append((name, "close"))

        item.connect = connect
        item.set_channel = set_channel
        item.close = close
        item.register_rx_callback = lambda _callback: None
        item.unregister_rx_callback = lambda _callback: None
        return item

    monkeypatch.setattr(interactive_menu, "available_cards", lambda: [
        card("wlan0", True), card("wlan1", False)])
    assert asyncio.run(interactive_menu.scan_networks(dwell=0, rounds=1)) == []
    assert ("wlan1", "channel") in events

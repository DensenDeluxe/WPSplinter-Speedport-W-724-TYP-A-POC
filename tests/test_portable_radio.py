"""The portable runner needs only one compatible USB radio."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import portable_radio  # noqa: E402


def card(name: str, *, denied: bool = False, support: str = "spoofable"):
    state = SimpleNamespace(closed=False)
    item = SimpleNamespace(
        name=name, description=name, instance_key=(name,), state=state,
        driver=SimpleNamespace(FAKE_MAC=SimpleNamespace(value=support),
                               SUPPORTED_CHANNELS=(1, 6, 11)),
    )

    async def connect():
        if denied:
            raise PermissionError("USB access denied")
        return True

    async def set_channel(_channel):
        return None

    async def close():
        state.closed = True

    item.connect = connect
    item.set_channel = set_channel
    item.close = close
    return item


def test_one_supported_card_is_enough_for_memory_read(monkeypatch):
    only = card("wlan0")
    monkeypatch.setattr(portable_radio, "available_cards", lambda: [only])

    async def fake_fire(iface, _ap, **_kwargs):
        assert iface is only
        return SimpleNamespace(leaked=b"memory", reply="6 bytes")

    monkeypatch.setattr(portable_radio, "fire", fake_fire)
    data, selected, _reply = asyncio.run(portable_radio.read_memory(
        "58:2a:f7:da:51:83", "WLAN-8YUCCZ", 1, 0x44D158, 6, 8.0))
    assert data == b"memory"
    assert selected == "wlan0"
    assert only.state.closed


def test_auto_skips_an_access_denied_card(monkeypatch):
    denied = card("wlan0", denied=True)
    usable = card("wlan1")
    monkeypatch.setattr(portable_radio, "available_cards", lambda: [denied, usable])

    async def fake_fire(iface, _ap, **_kwargs):
        assert iface is usable
        return SimpleNamespace(leaked=b"memory", reply="6 bytes")

    monkeypatch.setattr(portable_radio, "fire", fake_fire)
    _data, selected, _reply = asyncio.run(portable_radio.read_memory(
        "58:2a:f7:da:51:83", "WLAN-8YUCCZ", 1, 0x44D158, 6, 8.0))
    assert selected == "wlan1"
    assert denied.state.closed and usable.state.closed


def test_explicit_access_denied_card_is_not_replaced(monkeypatch):
    denied = card("wlan0", denied=True)
    usable = card("wlan1")
    monkeypatch.setattr(portable_radio, "available_cards", lambda: [denied, usable])
    with pytest.raises(RuntimeError, match="wlan0.*USB access denied"):
        asyncio.run(portable_radio.read_memory(
            "58:2a:f7:da:51:83", "WLAN-8YUCCZ", 1, 0x44D158, 6, 8.0,
            transmit_card="wlan0"))

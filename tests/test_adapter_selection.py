"""The one-click runner must select a suitable pair from available USB radios."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from capture_live_pcap import open_pair, select_pair, tune_monitor  # noqa: E402


def card(name: str, mac_support: str, channels=(1, 6, 11)):
    return SimpleNamespace(
        name=name, description=name, instance_key=(name,),
        driver=SimpleNamespace(
            FAKE_MAC=SimpleNamespace(value=mac_support),
            SUPPORTED_CHANNELS=channels,
        ),
    )


def test_auto_skips_cards_without_active_monitor_for_transmission():
    cards = [card("wlan0", "none"), card("wlan1", "spoofable"),
             card("wlan2", "unimplemented")]
    transmitter, monitor = select_pair(cards, "auto", "auto", channel=1)
    assert transmitter.name == "wlan1"
    assert monitor.name == "wlan0"


def test_manual_transmitter_must_support_active_monitor():
    cards = [card("wlan0", "none"), card("wlan1", "spoofable")]
    with pytest.raises(ValueError, match="active monitor"):
        select_pair(cards, "wlan0", "wlan1", channel=1)


def test_auto_requires_a_second_card_on_target_channel():
    cards = [card("wlan0", "spoofable"), card("wlan1", "spoofable", channels=(36,))]
    with pytest.raises(ValueError, match="second"):
        select_pair(cards, "auto", "auto", channel=1)


def test_new_wifit3_tune_none_means_success():
    monitor = SimpleNamespace(name="wlan1")

    async def set_channel(_channel):
        return None

    monitor.set_channel = set_channel
    asyncio.run(tune_monitor(monitor, 1))


def test_old_wifit3_tune_false_means_failure():
    monitor = SimpleNamespace(name="wlan1")

    async def set_channel(_channel):
        return False

    monitor.set_channel = set_channel
    with pytest.raises(RuntimeError, match="tune"):
        asyncio.run(tune_monitor(monitor, 1))


def test_auto_falls_back_when_preferred_transmitter_cannot_open():
    cards = [card("wlan0", "spoofable"), card("wlan1", "spoofable"),
             card("wlan2", "spoofable")]
    events = []

    for item in cards:
        async def connect(current=item):
            events.append((current.name, "connect"))
            if current.name == "wlan0":
                raise PermissionError("USB access denied")
            return True

        async def set_channel(_channel, current=item):
            events.append((current.name, "channel"))

        async def close(current=item):
            events.append((current.name, "close"))

        item.connect = connect
        item.set_channel = set_channel
        item.close = close

    transmitter, monitor = asyncio.run(open_pair(cards, "auto", "auto", channel=1))
    assert (transmitter.name, monitor.name) == ("wlan2", "wlan1")
    assert events[:4] == [("wlan1", "connect"), ("wlan1", "channel"),
                          ("wlan0", "connect"), ("wlan0", "close")]


def test_explicit_transmitter_does_not_silently_change():
    cards = [card("wlan0", "spoofable"), card("wlan1", "spoofable")]

    for item in cards:
        async def connect(current=item):
            if current.name == "wlan0":
                raise PermissionError("USB access denied")
            return True

        async def set_channel(_channel):
            return None

        async def close():
            return None

        item.connect = connect
        item.set_channel = set_channel
        item.close = close

    with pytest.raises(RuntimeError, match="wlan0.*USB access denied"):
        asyncio.run(open_pair(cards, "wlan0", "auto", channel=1))

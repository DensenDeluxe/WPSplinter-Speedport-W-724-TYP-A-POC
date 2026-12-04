"""The one-click runner must select a suitable pair from available USB radios."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from capture_live_pcap import select_pair, tune_monitor  # noqa: E402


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

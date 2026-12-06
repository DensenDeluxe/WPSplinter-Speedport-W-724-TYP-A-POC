"""List wifit3 USB radios after switching any known ZeroCD stubs to Wi-Fi mode."""

from __future__ import annotations

import time

from wifit3.device.manager import raw_devices, wlan_ifaces, zerocd_ids
from wifit3.device.zerocd import ZeroCdEjector


_ejector = ZeroCdEjector(zerocd_ids, raw_devices)


def _stub_count() -> int:
    ids = frozenset(zerocd_ids())
    return sum((dev.idVendor, dev.idProduct) in ids for dev in raw_devices())


def available_cards(*, wait_seconds: float = 5.0) -> list:
    """Use wifit3's built-in ejector, then return every enumerated supported card."""
    try:
        present = _stub_count()
    except Exception:
        return wlan_ifaces()
    if present:
        _ejector.eject_present()
        deadline = time.monotonic() + wait_seconds
        while time.monotonic() < deadline:
            try:
                if _stub_count() == 0:
                    time.sleep(0.5)  # allow the Wi-Fi interface to finish enumerating
                    break
            except Exception:
                break
            time.sleep(0.25)
    return wlan_ifaces()

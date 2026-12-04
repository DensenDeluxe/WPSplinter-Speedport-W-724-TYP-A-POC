"""Association imports for the wifit3 0.7.4 API and older checkouts."""

try:
    from wifit3.wlan.station import Association, WlanTransport, build_client_leaving
    _USES_RAW_SSID = True
except ModuleNotFoundError as exc:
    if exc.name != "wifit3.wlan.station":
        raise
    from wifit3.campaigns.auth_assoc import (
        Association as Association,
        WlanTransport as WlanTransport,
        build_client_leaving as build_client_leaving,
    )
    _USES_RAW_SSID = False


def association_ssid(ap):
    return (ap.ssid_bytes or b"") if _USES_RAW_SSID else (ap.ssid or "")

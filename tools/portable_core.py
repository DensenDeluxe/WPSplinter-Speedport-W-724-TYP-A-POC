"""Pure evidence checks and PSK output for the portable W 724V runner."""

from __future__ import annotations

import hashlib
import os
import struct
import sys
import tempfile
from pathlib import Path


def application_dir() -> Path:
    """Use the real EXE directory, never PyInstaller's temporary extraction path."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[1]


def recover_psk(payload: bytes) -> str:
    """Extract a unique, well-formed W 724V WPA2-PSK context record."""
    marker = payload.find(b"WPA2-PSK")
    if marker < 0:
        raise ValueError("The W 724V WPA2-PSK context was not found")
    if payload.find(b"WPA2-PSK", marker + 1) >= 0:
        raise ValueError("The memory read contains multiple WPA2-PSK context records")
    field = payload[marker + 21:marker + 21 + 64]
    terminator = field.find(b"\x00")
    if terminator < 0 and len(field) < 64:
        raise ValueError("The WPA2-PSK field was not terminated in the memory read")
    key_bytes = field[:terminator] if terminator >= 0 else field
    valid_length = 8 <= len(key_bytes) <= 63 or (
        len(key_bytes) == 64 and all(chr(byte) in "0123456789abcdefABCDEF" for byte in key_bytes))
    if not valid_length:
        raise ValueError("The WPA2-PSK field has an invalid length")
    try:
        key = key_bytes.decode("utf-8")
    except UnicodeDecodeError:
        # This router can store browser-entered special characters as Windows-1252 bytes.
        try:
            key = key_bytes.decode("cp1252")
        except UnicodeDecodeError as exc:
            raise ValueError("The WPA2-PSK field has an unsupported byte encoding") from exc
    if not all(char.isprintable() for char in key):
        raise ValueError("The WPA2-PSK field contains control characters")
    return key


def verify_pcap_payload(pcap: bytes, payload: bytes, bssid: str) -> tuple[int, int]:
    """Require the entire memory response inside one observed target 802.11 frame."""
    if len(pcap) < 24:
        raise ValueError("PCAP header is truncated")
    magic, major, minor, _zone, _sig, snaplen, linktype = struct.unpack_from(
        "<IHHiIII", pcap)
    if (magic, major, minor, linktype) != (0xA1B2C3D4, 2, 4, 105):
        raise ValueError("Expected a libpcap 2.4 file with raw 802.11 linktype 105")
    target = bytes.fromhex(bssid.replace(":", ""))
    offset = 24
    frames = eapol = payload_frames = 0
    eapol_tag = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"
    while offset + 16 <= len(pcap):
        _sec, _usec, captured, original = struct.unpack_from("<IIII", pcap, offset)
        offset += 16
        frame = pcap[offset:offset + captured]
        offset += captured
        if captured != original or captured > snaplen or len(frame) != captured or len(frame) < 24:
            raise ValueError("PCAP contains a truncated or invalid 802.11 record")
        if not any(frame[i:i + 6] == target for i in (4, 10, 16)):
            raise ValueError("PCAP contains an unrelated BSSID")
        frames += 1
        eapol += eapol_tag in frame
        payload_frames += payload in frame
    if offset != len(pcap) or frames == 0:
        raise ValueError("PCAP has an incomplete record or contains no frames")
    if payload_frames != 1:
        raise ValueError("The exact memory response is not in one received 802.11 frame")
    return frames, eapol


def _write_psk_atomic(path: Path, psk: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", delete=False,
            dir=path.parent, prefix=".psk-", suffix=".tmp",
        ) as handle:
            temporary = Path(handle.name)
            handle.write(psk + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def finalize_capture(raw_path: Path, pcap_path: Path, psk_path: Path,
                     bssid: str) -> dict:
    """Validate new evidence before replacing psk.txt beside the executable."""
    payload = raw_path.read_bytes()
    pcap = pcap_path.read_bytes()
    psk = recover_psk(payload)
    frames, eapol = verify_pcap_payload(pcap, payload, bssid)
    _write_psk_atomic(psk_path, psk)
    return {
        "psk": psk,
        "frames": frames,
        "eapol_frames": eapol,
        "raw_sha256": hashlib.sha256(payload).hexdigest(),
        "pcap_sha256": hashlib.sha256(pcap).hexdigest(),
    }

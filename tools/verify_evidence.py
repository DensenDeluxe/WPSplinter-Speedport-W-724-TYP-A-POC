#!/usr/bin/env python3
"""Verify the published captures and locate the PSK in the live memory read."""

from __future__ import annotations

import hashlib
import json
import re
import struct
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent


def verify_pcap(data: bytes, entry: dict, bssid: str, payload: bytes | None = None,
                expected_embedded: int = 1) -> None:
    if len(data) < 24:
        raise SystemExit("Truncated PCAP global header")
    magic, major, minor, _zone, _sig, snaplen, linktype = struct.unpack_from(
        "<IHHiIII", data)
    if (magic, major, minor, linktype) != (0xA1B2C3D4, 2, 4, 105):
        raise SystemExit("Unexpected PCAP format or linktype")
    target = bytes.fromhex(bssid.replace(":", ""))
    offset = 24
    frames = eapol = embedded = 0
    while offset + 16 <= len(data):
        _sec, _usec, captured, original = struct.unpack_from("<IIII", data, offset)
        offset += 16
        frame = data[offset:offset + captured]
        offset += captured
        if len(frame) != captured or captured != original or captured > snaplen or len(frame) < 24:
            raise SystemExit("Truncated or invalid PCAP frame")
        if not any(frame[i:i + 6] == target for i in (4, 10, 16)):
            raise SystemExit("PCAP contains a frame outside the target BSSID")
        frames += 1
        eapol += b"\xaa\xaa\x03\x00\x00\x00\x88\x8e" in frame
        if payload and payload in frame:
            embedded += 1
    if offset != len(data) or frames != entry["frames"] or eapol != entry["eapol_frames"]:
        raise SystemExit("PCAP frame counts or record boundaries do not match the manifest")
    print(f"PCAP: linktype 105, {frames} frames, {eapol} EAPOL/EAP frames")
    if payload is not None:
        if embedded != expected_embedded:
            raise SystemExit("PCAP payload linkage differs from the manifest")
        if embedded:
            print("PCAP contains the complete linked raw memory payload in one received frame")
        else:
            print("PCAP does not contain the complete raw memory payload, as recorded")


def verified_file(entry: dict) -> bytes:
    path = ROOT / entry["path"]
    data = path.read_bytes()
    actual = hashlib.sha256(data).hexdigest()
    if len(data) != entry["bytes"] or actual != entry["sha256"]:
        raise SystemExit(f"Capture integrity check failed: {path}")
    print(f"OK {entry['path']}: {len(data)} bytes, SHA-256 {actual}")
    return data


def main() -> int:
    manifest = json.loads((ROOT / "evidence" / "manifest.json").read_text(encoding="utf-8"))
    captures = {}
    for entry in manifest["captures"]:
        data = verified_file(entry)
        captures[entry["kind"]] = data
        if entry.get("format") == "pcap":
            linked = captures.get(entry.get("contains_capture"))
            if entry.get("contains_capture") and linked is None:
                raise SystemExit("Linked raw capture is missing or listed after the PCAP")
            verify_pcap(data, entry, manifest["bssid"], linked)

    calibration = captures["calibration"]
    second = calibration[1398:]
    if len(second) != 1397:
        raise SystemExit("Unexpected calibration fragment boundary")
    next_frag = int.from_bytes(second[0x470:0x474], "big")
    frag_size = int.from_bytes(second[0x474:0x478], "big")
    if (next_frag, frag_size) != (0x004482AC, 0x575):
        raise SystemExit("Calibration fields do not match the recorded observation")
    print(f"Calibration: next_frag=0x{next_frag:08x}, frag_size=0x{frag_size:x}")

    for kind in ("context", "context_recap"):
        context = captures[kind]
        marker = context.find(b"WPA2-PSK")
        if marker != 452:
            raise SystemExit(f"WPA2-PSK marker is missing or moved in {kind}")
        matches = list(re.finditer(rb"(?<![0-9])[0-9]{16}(?![0-9])", context))
        if len(matches) != 1 or matches[0].start() != 473:
            raise SystemExit(f"Expected one 16-digit candidate at offset 473 in {kind}")
        candidate = matches[0].group().decode("ascii")
        if candidate != manifest["known_test_psk"]:
            raise SystemExit(f"Recovered candidate differs from the known test-router PSK in {kind}")
        print(f"{kind}: PSK at offset 473 is {candidate} (matches known test-router PSK)")

    later = manifest["later_firmware"]
    if len(later["sessions"]) != 7 or later["read_length"] != 768:
        raise SystemExit("Later firmware session count or read length differs from the record")
    seen = set()
    linked = 0
    for session in later["sessions"]:
        raw = verified_file(session["raw"])
        if len(raw) != later["read_length"]:
            raise SystemExit(f"Unexpected raw response size in {session['id']}")
        digest = session["raw"]["sha256"]
        if digest in seen:
            raise SystemExit(f"Duplicate raw response in {session['id']}")
        seen.add(digest)
        if raw.find(b"WPA2-PSK") != 452 or raw.find(b"WPA2-PSK", 453) >= 0:
            raise SystemExit(f"Unexpected WPA2-PSK marker in {session['id']}")
        field = raw[473:537]
        if field.find(b"\x00") != 50:
            raise SystemExit(f"Expected a terminated 50-byte PSK in {session['id']}")
        key_bytes = field[:50]
        try:
            key = key_bytes.decode("utf-8")
        except UnicodeDecodeError:
            key = key_bytes.decode("cp1252")
        if len(key) != 50 or not key.isprintable():
            raise SystemExit(f"Invalid PSK encoding in {session['id']}")
        pcap = verified_file(session["pcap"])
        expected = session["raw_in_pcap_frames"]
        if expected not in (0, 1):
            raise SystemExit(f"Invalid PCAP linkage count in {session['id']}")
        verify_pcap(pcap, session["pcap"], manifest["bssid"], raw, expected)
        linked += expected
        print(f"{session['id']}: 768-byte response, 50-character PSK, exact PCAP links={expected}")
    if linked != 6:
        raise SystemExit("Later firmware PCAP linkage count differs from the record")
    print(f"Later firmware: {len(seen)} distinct raw responses, {linked} exact PCAP links")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

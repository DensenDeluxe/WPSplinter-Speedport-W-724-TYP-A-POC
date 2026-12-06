![WPSplinter banner](assets/wpsplinter-readme-banner.png)

# WPSplinter on the Telekom Speedport W 724V Typ A

A documented Broadcom WPS memory disclosure on a Telekom Speedport W 724V Typ A, with real Wi-Fi captures, an offline evidence verifier, and a portable Windows research tool. The observed memory responses contained the router's `WPA2-PSK` record.

[Download the Windows tool (v6)](https://github.com/DensenDeluxe/WPSplinter-Speedport-W-724-TYP-A-POC/releases/tag/v6) · [Verify the published captures](#verify-the-published-evidence) · [Read the session record](evidence/live-session.md)

## Results at a glance

| Firmware | Complete memory responses | Response size | Evidence available here |
| --- | ---: | ---: | --- |
| `05011603.05.028` | 2 | 512 bytes each | Both raw responses are published; the second has a matching 802.11 PCAP. |
| `05011603.06.003` | 7 | 768 bytes each | All seven raw responses and their session PCAPs are published in [`captures/fw06003/`](captures/fw06003/). Six PCAPs contain their exact linked response. |

These are **nine complete responses from one physical router**, not nine routers or a measured success rate. The `.05.028` reads recovered the known 16-digit test key. All seven `.06.003` responses contain a parseable 50-character `WPA2-PSK` record; the key was changed during testing. The later count includes two sessions whose older post-processing reported an error after receiving the full response: one decoder rejected the field as UTF-8, and one independent monitor missed the frame. Other attempts received no complete memory response. See [the extended test history](evidence/live-session.md#later-firmware-test-history).

WPS M1 identified a Broadcom implementation on the tested unit. The observations do not establish code execution, a CVE assignment, a success rate, or support for every W 724V firmware or device. The separate W 723V Typ A experiment is outside this repository.

## Try the portable Windows tool

1. Download `WPSplinter-W724V.exe` from [release v6](https://github.com/DensenDeluxe/WPSplinter-Speedport-W-724-TYP-A-POC/releases/tag/v6). The release also includes a SHA-256 checksum.
2. Connect one USB Wi-Fi adapter supported by the bundled [wifit3 v0.7.5 hardware matrix](https://github.com/derv82/wifit3/blob/v0.7.5/docs/SUPPORTED-HARDWARE.md). The Windows USB driver must allow libusb access; some adapters need a one-time driver binding. No Python installation is needed for the EXE.
3. With WPS enabled on **your own** W 724V Typ A, run the EXE, select its WLAN, and confirm the target. An SSID or beacon cannot prove a router's exact model, so check the device label yourself.

The one-card program prints a recovered passphrase and writes UTF-8 `psk.txt` beside the EXE only after a complete response containing one valid `WPA2-PSK` record. It creates no PCAP or raw-memory output; a failed run leaves an existing `psk.txt` unchanged. The ordinary laptop Wi-Fi connection is not used as the USB radio. Adapter selection uses wifit3's reported capabilities and tries another eligible adapter when opening one fails, but compatibility depends on chipset support, driver binding, channel support, and reliable WPS frame exchange. **One compatible USB adapter is enough; not every Wi-Fi adapter is compatible.**

The tool defaults to memory address `0x0044d158` and a 768-byte read, observed on the two firmware versions above. It does not identify a Broadcom chipset from a beacon, calibrate an unknown firmware, or search for new addresses automatically. A different memory layout can cause the run to fail. The currently published v6 one-card build has offline tests and adapter-startup checks; the documented RF memory responses were recorded with earlier research runs. Do not treat the response count as a live success count for v6.

For diagnostics, `WPSplinter-W724V.exe --version` identifies the build, `--self-test` opens an eligible adapter without WPS traffic, and `--menu-preview` scans and confirms a selection without a memory read. `--help` lists the remaining options.

## Verify the published evidence

Python 3.11 or newer is sufficient; this check needs no radio or external package:

```powershell
python tools/verify_evidence.py
```

The verifier checks sizes and SHA-256 hashes against [the manifest](evidence/manifest.json), parses both raw 512-byte context reads, and compares their unique 16-digit value with the owner's known test key. It also checks all seven distinct 768-byte reads for a well-formed 50-character `WPA2-PSK` field. For every published PCAP it checks the libpcap structure, target BSSID, and EAPOL/EAP frames. It confirms the exact raw response occurs in one received 802.11 frame for six of the seven later sessions, as well as the earlier successful `.05.028` capture.

The earlier [no-start PCAP](captures/w724-wps-no-start-20261204.pcap) records a real but incomplete session in which the router did not send `WSC_START`. The first successful `.05.028` raw read predates the PCAP recordings. For the later [`20261206-130108Z-18a29c` session](captures/fw06003/20261206-130108Z-18a29c.pcap), the WPS adapter saved the full response but the independent monitor did **not** capture it in one frame. Its PCAP is published as an incomplete monitor trace, not as RF proof of that raw response. File integrity and matching captured bytes support the documented interpretation; hashes alone do not prove how a radio session was performed.

## Repository map

| Path | Contents |
| --- | --- |
| [`captures/`](captures/) | Two raw 512-byte reads, a calibration payload, a successful linked 802.11 PCAP, and an incomplete-session PCAP. |
| [`captures/fw06003/`](captures/fw06003/) | Seven raw 768-byte reads and their seven genuine session PCAPs; six PCAPs contain the exact linked response. |
| [`evidence/`](evidence/) | Manifest with hashes and a chronological record of both tested firmware versions. |
| [`tools/verify_evidence.py`](tools/verify_evidence.py) | Standard-library offline verifier for the published evidence. |
| [`tools/portable_experiment.py`](tools/portable_experiment.py) and [`portable_w724.spec`](portable_w724.spec) | Interactive one-card Windows program and PyInstaller build. |
| [`tools/`](tools/) | Scan, identity, capability, calibration, memory-read, and optional two-card capture research tools. |
| [`tests/`](tests/) | Offline tests for passphrase parsing, adapter selection, and output behavior. |

The tracked `.bin` files are received payload bytes, not reconstructed examples. The tracked `.pcap` files are real monitor captures, not synthesized from the binaries. The disposable test router's owner approved publishing these files, which include its original test key.

## Build from source

The portable build pins [wifit3 v0.7.5](https://github.com/derv82/wifit3/releases/tag/v0.7.5) to commit `16649998f27e1415c221c4ceadcb54b2035c2c90` and packages its chip modules, data, and the libusb DLL. On Windows x64 with Python 3.11:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install "git+https://github.com/derv82/wifit3.git@16649998f27e1415c221c4ceadcb54b2035c2c90" PyInstaller==6.21.0 pytest
.\.venv\Scripts\python.exe -m pytest -q tests
.\.venv\Scripts\python.exe -m PyInstaller --clean --noconfirm portable_w724.spec
.\dist\WPSplinter-W724V.exe --version
```

The EXE is distributed as a release asset. Its icon and this README banner use the artwork in [`assets/`](assets/).

## Research notes and provenance

The original `.05.028` experiment used [wifit3](https://github.com/derv82/wifit3) commit `b982e6bae544857909b488f6bb7f586a6b9bcb95` on Windows. The portable build uses the newer pinned release above. [The live session record](evidence/live-session.md) documents the WPS identification, calibration, repeated reads, exact RF linkage, incomplete attempts, and limitations. The research scripts remain available in `tools/`; use them only on access points you own or are authorized to test.

The technique builds on [Quentin Kaiser's Broadcom WPS research](https://qkaiser.github.io/broadcom-wps/). Probe modules were adapted from [WPSplinter-Technicolor-Ubee-PoC](https://github.com/beograd011exe/WPSplinter-Technicolor-Ubee-PoC), commit `1be958bdbb7f082ad834d7a9fccd6a330ad284eb`; its MIT notice is preserved in [`LICENSE`](LICENSE). The external wifit3 radio stack has its own license.

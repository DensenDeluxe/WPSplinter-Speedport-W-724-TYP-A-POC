# Live session record

## Target and setup

- Date: 4 December 2026 (Europe/Berlin).
- Device: Telekom Speedport W 724V Typ A, firmware `05011603.05.028`.
- WLAN: `WLAN-8YUCCZ`, BSSID `58:2a:f7:da:51:83`, channel 1.
- WPS was enabled in the router's working web interface.
- Radio used for the successful read: `wlan0`, Netgear A9000 (MT7925AU), through the `wifit3` Windows USB stack.
- The owner restarted the router between the calibration and final read after earlier WPS sessions left its state uncertain.

## Observed sequence

1. A passive scan found the target WLAN on channel 1.
2. The identity probe classified the WPS implementation as `BROADCOM_WPS_MONITOR`; WSC M1 identified Broadcom.
3. A capability probe with a declared WPS message length of `0xFFFF` received `WSC_FRAG_ACK`. This shows that the tested WPS fragment path answered. It is not, by itself, proof of key disclosure.
4. An early state probe reported `total_bytes_to_recv=0` after a long wait. Reset and dump attempts did not complete successfully. They are not represented as successful acquisitions here.
5. After a router restart, the calibration probe used a one-byte `next_frag_to_send` adjustment and a controlled `frag_size` field. It received 1,398 and 1,397 bytes, concatenated in `captures/calibration-state-2795.bin`. In the second fragment, offsets `0x470` and `0x474` contain big-endian `0x004482ac` and `0x00000575`, respectively.
6. After another restart, a single `leak` call read 512 bytes from `0x0044d158` into `captures/wps-context-0044d158-512.bin`. At byte offset 452 the capture contains `WPA2-PSK`; at byte offset 473 it contains the unique 16-digit candidate `9647904684063022`.
7. That candidate exactly matched the test router's known WLAN key supplied by its owner. No separate WPA four-way-handshake validation was completed; the local `wifit3` checkout did not provide the verification module expected by the original PoC's `verify_psk.py`.

## Commands used for the decisive stages

The calibration command was:

```powershell
python tools/probe_calibrate.py 58:2a:f7:da:51:83 --ssid WLAN-8YUCCZ --channel 1 --low-byte 0xc0 --frag-size-value 4193 --leak-frames 2 --hexdump 0 --wait 6
```

The context read called `wifit3_wpsplinter.fire(mode="leak", next_frag=0x44d158, frag_size=512, wait=8)` once. `tools/read_memory.py` wraps this call as a reusable command. Run it only against a router you own or are authorized to test. Firmware builds and WPS session state may require a new calibration.

## Capture limitations

The three `.bin` files are raw WPS fragment payloads returned during live radio sessions. They are **not** packet captures (`.pcap`); the separately included PCAPs contain the later radio exchanges. The PSK was recovered from two 512-byte memory reads and matched against a previously known value. These sessions do not establish remote code execution, a universal address for other firmware, or a CVE assignment.

## Additional live PCAP: unresponsive WPS session

On 4 December 2026 at 20:38:50–20:39:04 UTC, a second USB adapter (`wlan1`, MT7610U) monitored channel 1 while `wlan0` initiated a new memory-read attempt. The resulting `captures/w724-wps-no-start-20261204.pcap` contains 189 received target frames, including 11 EAPOL/EAP frames. Association succeeded, but the router did not send `WSC_START`; no memory bytes were recovered in this attempt. The PCAP is included as an authentic trace of the router's later, unresponsive WPS state, not as evidence of the earlier successful read.

## Successful live PCAP and second memory read

After the owner restarted the router and confirmed its WLAN was visible, the same two adapters ran a single `leak` attempt on 4 December 2026 at 20:42:21–20:42:26 UTC. Association succeeded, five probe frames were sent, and the tool reported `512 bytes from 0x44d158`. The raw payload was saved as `captures/wps-context-0044d158-recapture-512.bin`.

The parallel monitor capture, `captures/w724-wps-live-read-20261204.pcap`, contains 86 received frames from the target BSSID, including 10 EAPOL/EAP frames. One received 802.11 frame contains all 512 bytes of the saved raw payload, byte for byte. The new payload again contains `WPA2-PSK` at offset 452 and `9647904684063022` at offset 473. This directly links the memory-read result to the newly recorded RF exchange. The first successful read in this repository predates these PCAP recordings; the second read is the one represented by the successful PCAP.

## Later firmware test history

The same physical W 724V Typ A was updated to firmware `05011603.06.003`. Between 4 and 6 December 2026, seven **distinct** 768-byte memory responses from the same address, `0x0044d158`, were recorded. Their raw bytes and seven corresponding PCAPs are now published in `captures/fw06003/`. All seven contain a parseable 50-character `WPA2-PSK` record. The test key changed during this period, so the responses should not be read as seven extra devices or seven recoveries of one unchanged key.

| Session (UTC) | Raw response | Exact response in PCAP? | Historical processing result |
| --- | ---: | --- | --- |
| `20261204-210008Z-d1e5e0` | [768 bytes](../captures/fw06003/20261204-210008Z-d1e5e0-context.bin) | [Yes](../captures/fw06003/20261204-210008Z-d1e5e0.pcap) | Error: the then-current UTF-8-only decoder rejected the field after the response was saved. |
| `20261204-210640Z-26c3eb` | [768 bytes](../captures/fw06003/20261204-210640Z-26c3eb-context.bin) | [Yes](../captures/fw06003/20261204-210640Z-26c3eb.pcap) | Success. |
| `20261204-2149Z-diagnostic` (post-reboot) | [768 bytes](../captures/fw06003/20261204-2149Z-diagnostic-context.bin) | [Yes](../captures/fw06003/20261204-2149Z-diagnostic.pcap) | Direct read; the saved response was parsed offline. |
| `20261204-220044Z-5e0998` | [768 bytes](../captures/fw06003/20261204-220044Z-5e0998-context.bin) | [Yes](../captures/fw06003/20261204-220044Z-5e0998.pcap) | Success. |
| `20261206-125551Z-f4965c` | [768 bytes](../captures/fw06003/20261206-125551Z-f4965c-context.bin) | [Yes](../captures/fw06003/20261206-125551Z-f4965c.pcap) | Success. |
| `20261206-130108Z-18a29c` | [768 bytes](../captures/fw06003/20261206-130108Z-18a29c-context.bin) | [No](../captures/fw06003/20261206-130108Z-18a29c.pcap) | Error: the independent monitor missed the complete response, although the WPS adapter saved it. |
| `20261206-132503Z-263827` | [768 bytes](../captures/fw06003/20261206-132503Z-263827-context.bin) | [Yes](../captures/fw06003/20261206-132503Z-263827.pcap) | Success. |

The diagnostic's copied files in the local `dist/runs/20261204-fw06003-verified/` archive duplicate the post-reboot response and are **not** counted again. This table counts complete received payloads, including two sessions where later processing failed; it is not a success rate for the EXE. Other WPS sessions were incomplete or encountered adapter access errors. The published [manifest](manifest.json) records the SHA-256 hash and size of each new file. `python tools/verify_evidence.py` checks all seven distinct raw responses, their PCAP frame structure, and the six exact frame-to-payload links. The `20261206-130108Z-18a29c` PCAP is an authentic but incomplete independent monitor trace and does not prove its saved raw response over RF by itself.

"""English WLAN selection and live status display for the portable runner."""

from __future__ import annotations

import asyncio
import sys
from dataclasses import dataclass

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table

from adapter_discovery import available_cards
from probe_scan import handle


@dataclass(frozen=True)
class Network:
    ssid: str
    bssid: str
    channel: int
    security: str
    wps: str
    rssi: int | None


async def scan_networks(*, dwell: float = 0.35, rounds: int = 2) -> list[Network]:
    cards = await asyncio.to_thread(available_cards)
    scanners = [card for card in cards if any(
        channel in card.driver.SUPPORTED_CHANNELS for channel in range(1, 14))]
    if not scanners:
        raise RuntimeError("No supported 2.4 GHz USB adapter is connected")
    seen: dict[str, tuple] = {}

    def received(pkt) -> None:
        handle(pkt, seen, None, emit=lambda _line: None)

    failures = []
    for scanner in scanners:
        channels = [ch for ch in range(1, 14) if ch in scanner.driver.SUPPORTED_CHANNELS]
        registered = False
        try:
            if not await scanner.connect():
                raise RuntimeError("connect returned False")
            scanner.register_rx_callback(received)
            registered = True
            for _ in range(rounds):
                for channel in channels:
                    if await scanner.set_channel(channel) is False:
                        raise RuntimeError(f"cannot tune channel {channel}")
                    await asyncio.sleep(dwell)
            break
        except Exception as exc:
            failures.append(f"{scanner.name}: {exc}")
        finally:
            if registered:
                scanner.unregister_rx_callback(received)
            await scanner.close()
    else:
        raise RuntimeError("No accessible 2.4 GHz scanner: " + "; ".join(failures))

    networks = []
    for raw_bssid, (ssid, channel, security, wps, rssi) in seen.items():
        if not ssid or not channel:
            continue
        bssid = ":".join(raw_bssid[i:i + 2] for i in range(0, 12, 2))
        networks.append(Network(ssid, bssid, channel, security, wps, rssi))
    return sorted(networks, key=lambda ap: (-(ap.rssi or -100), ap.ssid.lower()))


def choose_network(console: Console, networks: list[Network], profile_bssid: str
                   ) -> Network | None:
    if not networks:
        console.print("[bold red]No WLANs were detected.[/]")
        return None
    table = Table(title="Detected WLANs", box=box.ROUNDED, border_style="cyan",
                  header_style="bold bright_cyan")
    for column in ("#", "SSID", "BSSID", "Ch", "WPS", "Signal", "Profile"):
        table.add_column(column)
    for index, network in enumerate(networks, 1):
        supported = network.bssid.lower() == profile_bssid.lower()
        table.add_row(str(index), network.ssid, network.bssid, str(network.channel),
                      "Yes" if network.wps else "No",
                      f"{network.rssi} dBm" if network.rssi is not None else "?",
                      "[green]Reference[/]" if supported else "Unverified")
    console.print(table)
    try:
        selected = int(Prompt.ask("Select WLAN number", choices=[str(i) for i in
                                                      range(1, len(networks) + 1)]))
    except (EOFError, KeyboardInterrupt):
        console.print("[yellow]Cancelled before transmission.[/]")
        return None
    network = networks[selected - 1]
    if not network.wps:
        console.print("[bold yellow]WPS was not advertised by the selected WLAN.[/]")
        return None
    if network.bssid.lower() != profile_bssid.lower():
        console.print("[yellow]This WLAN's model cannot be verified from its beacon. "
                      "The reference memory address is assumed for other W 724V Typ A devices.[/]")
    try:
        confirmed = Confirm.ask(
            f"Confirm this is your W 724V Typ A and authorize a WPS memory read on "
            f"{network.ssid} ({network.bssid}, channel {network.channel})?",
            default=False,
        )
    except (EOFError, KeyboardInterrupt):
        confirmed = False
    if not confirmed:
        console.print("[yellow]Cancelled before transmission.[/]")
        return None
    return network


async def run_menu(args) -> int:
    # Keep the animation on the terminal while the probe's raw log is redirected.
    console = Console(file=sys.stdout)
    console.print(Panel.fit(
        "[bold bright_cyan]WPSPLINTER[/]  [bold white]SPEEDPORT W 724V[/]\n"
        "[magenta]LIVE MEMORY READ  /  RF CAPTURE  /  PSK RECOVERY[/]",
        border_style="bright_magenta", subtitle="Owner-controlled test router"))
    try:
        with console.status("[cyan]Scanning nearby 2.4 GHz WLANs...[/]", spinner="dots12"):
            networks = await scan_networks()
    except Exception as exc:
        console.print(f"[bold red]WLAN scan failed:[/] {exc}")
        return 1
    target = next((network for network in networks if
                   network.bssid.lower() == args.bssid.lower()), None)
    if target is not None:
        networks.remove(target)
        networks.insert(0, target)
    selected = choose_network(console, networks, args.bssid)
    if selected is None:
        return 1
    args.ssid = selected.ssid
    args.bssid = selected.bssid
    args.channel = selected.channel
    if args.menu_preview:
        console.print("[green]Selection confirmed. Preview ended before any WPS transmission.[/]")
        return 0
    console.rule("[bold bright_cyan]LIVE WPS SESSION[/]")
    from portable_experiment import execute

    return await execute(args, console=console)

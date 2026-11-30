"""Helpers for the kill switch scenarios.

The kill switch is machine-wide: once a user turns it on, only that user or root can change it. "Another user" is root
here (uid 0), through passwordless sudo: run these scenarios on a test VM, never on your workstation.

api-core is imported as installed, or from PYTHONPATH (a checkout, e.g. this one).
"""
import asyncio
import subprocess
from dataclasses import dataclass

KILL_SWITCH = ["me.proton.vpn.kill_switch", "/me/proton/vpn/kill_switch", "me.proton.vpn.kill_switch"]
OWNER_FILE = "/var/lib/Proton/VPN/firewall-kill-switch.json"
DISABLE_SCRIPT = "/usr/libexec/proton-vpn-disable-kill-switch"


def run(args: list[str], check: bool = True) -> subprocess.CompletedProcess:
    """Run a command (no shell), its output captured."""
    result = subprocess.run(args, capture_output=True, text=True, check=False)
    if check and result.returncode:
        raise RuntimeError(f"{args!r} failed ({result.returncode}): {result.stdout}{result.stderr}")
    return result


def as_root(args: list[str], check: bool = True) -> subprocess.CompletedProcess:
    return run(["sudo", "-n", *args], check)


def turn_on_kill_switch_as_root() -> None:
    """Another user (root) turns on the kill switch: it blocks all traffic but the LAN."""
    as_root(["busctl", "call", *KILL_SWITCH, "Enable", "(ussb)", "0", "", "", "false"])


def run_disable_script(as_root_user: bool) -> subprocess.CompletedProcess:
    """Runs the script that turns off the kill switch (and IPv6 leak protection) of every backend, as root (what
    clients get through pkexec) or as this user."""
    return as_root([DISABLE_SCRIPT], check=False) if as_root_user else run([DISABLE_SCRIPT], check=False)


def turn_off_kill_switch_as_root() -> None:
    """Turns off the kill switch and IPv6 leak protection, whoever owns them."""
    as_root(["busctl", "call", *KILL_SWITCH, "Disable"], check=False)
    as_root(["busctl", "call", *KILL_SWITCH, "DisableIpv6LeakProtection"], check=False)


def owner_uid() -> int | None:
    """The uid recorded as the kill switch's owner, None if nobody owns it."""
    result = as_root(["cat", OWNER_FILE], check=False)
    if result.returncode:
        return None
    return int(result.stdout.split(":")[1].strip(" }\n"))


def kill_switch_tables() -> list[str]:
    """The Proton VPN nftables tables installed."""
    return [line for line in as_root(["nft", "list", "tables"]).stdout.splitlines() if "proton" in line]


@dataclass
class Server:
    server_ip: str = "192.0.2.1"  # TEST-NET-1: never reached.


class Connection:
    """The parts of a VPNConnection that api-core's Connecting state uses before starting it."""
    server = Server()

    async def start(self):
        """Nothing to start: reached only if turning on the kill switch worked."""


def try_to_connect():
    """Runs api-core's Connecting state tasks with the real firewall kill switch, as the connector does when the user
    connects. Returns the state the connector moves to: Error if they failed, Connecting if they worked."""
    from proton.vpn.backend.firewall_kill_switch import FirewallKillSwitch
    from proton.vpn.connection import states
    from proton.vpn.connection.enum import KillSwitchSetting

    states.StateContext.kill_switch = FirewallKillSwitch()
    states.StateContext.kill_switch_setting = KillSwitchSetting.OFF
    connecting = states.Connecting(states.StateContext(connection=Connection()))
    event = asyncio.run(connecting.run_tasks())
    return connecting.on_event(event) if event else connecting

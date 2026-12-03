"""
Copyright (c) 2026 Proton AG

This file is part of Proton VPN.

Proton VPN is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

Proton VPN is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with ProtonVPN.  If not, see <https://www.gnu.org/licenses/>.
"""
from __future__ import annotations

import os
from typing import Optional, Type, TYPE_CHECKING

from proton.vpn import logging
from proton.vpn.killswitch.interface import KillSwitch
from proton.vpn.backend.firewall_kill_switch.dbus_client import KillSwitchDBusClient

if TYPE_CHECKING:
    from proton.vpn.connection import VPNServer


logger = logging.getLogger(__name__)

# Opt in explicitly while this implementation is unproven. Without it this
# backend is skipped and the NetworkManager ones are used instead.
FEATURE_FLAG = "PROTON_VPN_FEATURE_FLAG_FirewallKillSwitch"


class FirewallKillSwitch(KillSwitch):
    """
    Kill Switch implementation using nftables.

    It asks a privileged D-Bus service to install an nftables table that drops
    all traffic by default, and allows only what the VPN needs: the tunnel
    interface, packets carrying WireGuard's fwmark, loopback, the LAN, and the
    VPN server during the connecting phase.
    """

    def __init__(self, dbus_client: Optional[KillSwitchDBusClient] = None):
        self._dbus_client = dbus_client or KillSwitchDBusClient()
        super().__init__()

    async def enable(
            self, vpn_server: Optional["VPNServer"] = None, permanent: bool = False
    ):  # noqa
        """Enables the kill switch.

        With permanent set, the service also enables a boot unit that
        re-applies the rules after a reboot.

        Raises KillSwitchPermissionError if another user owns the kill switch.
        """
        # Without a server IP the service skips the rule allowing traffic to it.
        server_ip = vpn_server.server_ip if vpn_server else None

        await self._dbus_client.enable(server_ip=server_ip, permanent=permanent)

    async def disable(self):
        """
        Disables the kill switch.

        Raises KillSwitchPermissionError if another user owns it.
        """
        await self._dbus_client.disable()

    async def enable_ipv6_leak_protection(self):
        """
        Enables IPv6 leak protection.

        Installed in its own nftables table, independent of the kill switch:
        this is what the client asks for when the kill switch is off, so it has
        to survive disable(). It shares the kill switch's owner, though.

        Raises KillSwitchPermissionError if another user owns the kill switch.
        """
        await self._dbus_client.enable_ipv6_leak_protection()

    async def disable_ipv6_leak_protection(self):
        """
        Disables IPv6 leak protection, leaving the kill switch alone.

        Raises KillSwitchPermissionError if another user owns the kill switch.
        """
        await self._dbus_client.disable_ipv6_leak_protection()

    @classmethod
    def get_key(cls) -> str:
        """Key this back-end is registered under."""
        return "killswitch-firewall"

    @classmethod
    def get_priority(cls) -> int:
        """Priority of this back-end. Lower values indicate higher priority."""
        # Ahead of the NetworkManager implementations (200 and 300) so this one
        # is picked when it is usable. validate keeps it behind the feature
        # flag. An installation without the flag or firewall kill switch
        # service still falls back to them. Gaps of 100 leave room for new
        # back-ends in between.
        return 100

    @classmethod
    def supports_vpn_protocol(cls, protocol: str) -> bool:
        """WireGuard and ProTun only."""
        return protocol is not None and (
            protocol == "wireguard" or protocol.startswith("protun-")
        )

    # dbus_client defaults to the real client rather than being looked up, so a
    # substitute can be passed in. The registry calls it without arguments.
    @classmethod
    def validate(
            cls,
            *,
            dbus_client: Type[KillSwitchDBusClient] = KillSwitchDBusClient
    ) -> bool:
        """Valid behind the feature flag, when the service answers on the system bus."""
        if not os.environ.get(FEATURE_FLAG):
            return False

        if not dbus_client.is_service_available():
            # Warning, not info: this silently downgrades to the
            # NetworkManager backend, which cannot see - let alone remove -
            # any rules or boot unit this one left behind.
            logger.warning(
                "Firewall kill switch service did not answer on the system bus;"
                " falling back to another backend."
            )
            return False

        logger.info("Firewall kill switch backend enabled")

        return True

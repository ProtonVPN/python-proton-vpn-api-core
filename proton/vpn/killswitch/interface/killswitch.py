"""
Module that contains the base class for Kill Switch implementations to extend from.


Copyright (c) 2023 Proton AG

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

from abc import ABC, abstractmethod
from enum import IntEnum
from typing import TYPE_CHECKING, Optional

if TYPE_CHECKING:
    from proton.vpn.connection import VPNServer


class KillSwitchState(IntEnum):  # pylint: disable=missing-class-docstring
    OFF = 0
    ON = 1
    PERMANENT = 2


class KillSwitch(ABC):
    """
    The `KillSwitch` is the base class from which all other kill switch
    backends need to derive from.
    """
    @abstractmethod
    async def enable(self, vpn_server: Optional["VPNServer"] = None, permanent: bool = False):
        """
        Enables the kill switch.
        """

    @abstractmethod
    async def disable(self):
        """
        Disables the kill switch.
        """

    @abstractmethod
    async def enable_ipv6_leak_protection(self):
        """
        Enables IPv6 kill switch to prevent leaks.
        """

    @abstractmethod
    async def disable_ipv6_leak_protection(self):
        """
        Disables IPv6 kill switch to prevent leaks.
        """

    @classmethod
    @abstractmethod
    def get_key(cls) -> str:
        """
        Key the back-end is registered under in the
        :class:`proton.vpn.core.registry.Registry`.
        """

    @classmethod
    @abstractmethod
    def get_priority(cls) -> int:
        """
        Priority of the back-end. Lower values indicate higher priority:
        the valid back-end with the lowest value is the one used.
        """

    @classmethod
    def supports_vpn_protocol(cls, protocol: str) -> bool:  # pylint: disable=unused-argument
        """
        Whether the back-end can protect a VPN connection of the given protocol,
        e.g. "wireguard" or "openvpn-udp" (the connection back-ends' keys).

        By default, all protocols are assumed to be supported, so this method
        returns `True`. Back-ends limited to some protocols should override it.
        """
        return True

    @classmethod
    @abstractmethod
    def validate(cls) -> bool:
        """
        Whether the back-end can be used on this system. Which VPN protocols
        it can protect is a separate question: see `supports_vpn_protocol`.
        """

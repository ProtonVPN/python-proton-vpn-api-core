"""
The VPN connection protocol back-ends shipped with this package.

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

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from proton.vpn.core.registry import Registry

# Each module exposes a register(registry) function.
VPN_CONNECTION_BACKEND_MODULES = (
    "proton.vpn.backend.networkmanager.protocol.openvpn",
    "proton.vpn.backend.networkmanager.protocol.wireguard",
    "proton.vpn.backend.networkmanager.protocol.protun",
)


def register_vpn_connection_backends(registry: Registry):
    """Registers the VPN connection protocol back-ends in the given registry."""
    for module in VPN_CONNECTION_BACKEND_MODULES:
        registry.register_from_module(module)

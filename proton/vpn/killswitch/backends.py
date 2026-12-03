"""
The kill switch back-ends shipped with this package.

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

from proton.vpn.killswitch.interface import KillSwitch
from proton.vpn.killswitch.interface.exceptions import MissingKillSwitchBackendDetails

if TYPE_CHECKING:
    from proton.vpn.core.registry import Registry

# Each module exposes a register(registry) function. Used by both
# ProtonVPNAPI.create_registry() and killswitch.disable, which must not pull
# in the rest of the API: keep this module's imports light.
KILL_SWITCH_BACKEND_MODULES = (
    "proton.vpn.backend.networkmanager.killswitch.default",
    "proton.vpn.backend.networkmanager.killswitch.wireguard",
    "proton.vpn.backend.firewall_kill_switch",
)


def register_kill_switch_backends(registry: Registry):
    """Registers the kill switch back-ends in the given registry."""
    for module in KILL_SWITCH_BACKEND_MODULES:
        registry.register_from_module(module)


def get_kill_switch_backend(registry: Registry, protocol: str) -> type[KillSwitch]:
    """
    Returns the valid kill switch back-end with the highest priority for the
    given VPN protocol.

    :raises MissingKillSwitchBackendDetails: if no back-end is valid.
    """
    # The protocol check comes first: it's free, while validating may not be
    # (the firewall back-end probes its D-Bus service).
    for backend in registry.iter_all(KillSwitch):
        if backend.supports_vpn_protocol(protocol) and backend.validate():
            return backend

    raise MissingKillSwitchBackendDetails(
        f"No valid kill switch back-end found for protocol {protocol}"
    )

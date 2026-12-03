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
from unittest.mock import patch

import pytest

from proton.vpn.backend.firewall_kill_switch import FirewallKillSwitch
from proton.vpn.backend.networkmanager.killswitch.default import NMKillSwitch
from proton.vpn.backend.networkmanager.killswitch.wireguard import WGKillSwitch
from proton.vpn.backend.networkmanager.protocol.wireguard import Wireguard
from proton.vpn.connection import VPNConnection
from proton.vpn.core.api import ProtonVPNAPI
from proton.vpn.core.registry import Registry
from proton.vpn.killswitch.backends import (
    get_kill_switch_backend, register_kill_switch_backends,
)
from proton.vpn.killswitch.interface import KillSwitch
from proton.vpn.killswitch.interface.exceptions import MissingKillSwitchBackendDetails

BACKENDS = (NMKillSwitch, WGKillSwitch, FirewallKillSwitch)


def _registry() -> Registry:
    registry = Registry()
    register_kill_switch_backends(registry)
    return registry


def test_create_registry_registers_the_kill_switch_backends_next_to_the_protocols():
    registry = ProtonVPNAPI.create_registry()

    assert set(registry.iter_all(KillSwitch)) == set(BACKENDS)
    # The WireGuard kill switch must not take the WireGuard protocol's key.
    # iter_all, not get: get validates, and Wireguard.validate() needs a
    # running NetworkManager, which CI doesn't have.
    assert Wireguard in set(registry.iter_all(VPNConnection))


def test_registry_ranks_firewall_then_wireguard_then_default():
    # The order the loader used (firewall 200 > wireguard 101 > default 100).
    assert list(_registry().iter_all(KillSwitch)) == [
        FirewallKillSwitch, WGKillSwitch, NMKillSwitch,
    ]


ALL = {FirewallKillSwitch, WGKillSwitch, NMKillSwitch}


@pytest.mark.parametrize("valid, protocol, expected, validated", [
    # The protocol check comes first: back-ends that don't support it are
    # never validated (e.g. no firewall D-Bus probe for OpenVPN).
    (ALL, "wireguard", FirewallKillSwitch, [FirewallKillSwitch]),
    ({WGKillSwitch, NMKillSwitch}, "wireguard", WGKillSwitch, [FirewallKillSwitch, WGKillSwitch]),
    ({NMKillSwitch}, "protun-udp", NMKillSwitch, [FirewallKillSwitch, WGKillSwitch, NMKillSwitch]),
    (ALL, "openvpn-udp", NMKillSwitch, [NMKillSwitch]),
])
def test_get_kill_switch_backend_picks_the_valid_backend_with_highest_priority(
        valid, protocol, expected, validated
):
    registry = _registry()
    seen = []

    def fake_validate(cls):
        def validate():
            seen.append(cls)
            return cls in valid
        return validate

    with patch.object(FirewallKillSwitch, "validate", fake_validate(FirewallKillSwitch)), \
            patch.object(WGKillSwitch, "validate", fake_validate(WGKillSwitch)), \
            patch.object(NMKillSwitch, "validate", fake_validate(NMKillSwitch)):
        assert get_kill_switch_backend(registry, protocol) is expected

    # Validated in priority order, stopping at the first valid one.
    assert seen == validated


def test_get_kill_switch_backend_raises_when_no_backend_is_valid():
    with pytest.raises(MissingKillSwitchBackendDetails):
        get_kill_switch_backend(Registry(), "wireguard")

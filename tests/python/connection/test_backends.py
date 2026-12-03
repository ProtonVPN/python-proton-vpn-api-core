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
from proton.vpn.backend.networkmanager.protocol.openvpn import OpenVPNTCP, OpenVPNUDP
from proton.vpn.backend.networkmanager.protocol.protun import (
    ProtunSmart, ProtunTCP, ProtunTLS, ProtunUDP,
)
from proton.vpn.backend.networkmanager.protocol.wireguard import Wireguard
from proton.vpn.connection import VPNConnection
from proton.vpn.connection.backends import register_vpn_connection_backends
from proton.vpn.core.api import ProtonVPNAPI
from proton.vpn.core.registry import Registry

BACKENDS = {
    OpenVPNUDP, OpenVPNTCP, Wireguard, ProtunUDP, ProtunTCP, ProtunTLS, ProtunSmart,
}


def test_register_vpn_connection_backends_registers_every_protocol():
    registry = Registry()
    register_vpn_connection_backends(registry)

    assert set(registry.iter_all(VPNConnection)) == BACKENDS


def test_create_registry_registers_every_protocol():
    assert set(ProtonVPNAPI.create_registry().iter_all(VPNConnection)) == BACKENDS

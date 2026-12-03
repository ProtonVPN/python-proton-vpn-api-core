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
from unittest.mock import AsyncMock, Mock, call

import pytest

from proton.vpn.backend.firewall_kill_switch import FirewallKillSwitch
from proton.vpn.backend.firewall_kill_switch.fwks import FEATURE_FLAG


@pytest.fixture
def vpn_server():
    vpn_server_mock = Mock()
    vpn_server_mock.server_ip = "1.1.1.1"

    return vpn_server_mock


def fake_client(service_available: bool):
    """Returns a stand-in client that answers without touching D-Bus."""
    class FakeDBusClient:
        @staticmethod
        def is_service_available():
            return service_available

    return FakeDBusClient


@pytest.mark.asyncio
async def test_enable_without_vpn_server_does_not_send_a_server_ip():
    dbus_client = AsyncMock()

    await FirewallKillSwitch(dbus_client).enable()

    assert dbus_client.method_calls == [
        call.enable(server_ip=None, permanent=False)
    ]


@pytest.mark.asyncio
async def test_enable_with_vpn_server_sends_its_ip(vpn_server):
    dbus_client = AsyncMock()

    await FirewallKillSwitch(dbus_client).enable(vpn_server)

    assert dbus_client.method_calls == [
        call.enable(server_ip="1.1.1.1", permanent=False)
    ]


@pytest.mark.asyncio
async def test_enable_in_permanent_mode_forwards_the_flag():
    dbus_client = AsyncMock()

    await FirewallKillSwitch(dbus_client).enable(permanent=True)

    # Quietly falling back to a non-permanent kill switch would leave the user
    # less protected than they asked for, so the flag has to reach the service.
    assert dbus_client.method_calls == [
        call.enable(server_ip=None, permanent=True)
    ]


@pytest.mark.asyncio
async def test_disable_removes_the_rules():
    dbus_client = AsyncMock()

    await FirewallKillSwitch(dbus_client).disable()

    assert dbus_client.method_calls == [call.disable()]


@pytest.mark.asyncio
async def test_enable_ipv6_leak_protection_delegates_to_the_dbus_client():
    dbus_client = AsyncMock()

    await FirewallKillSwitch(dbus_client).enable_ipv6_leak_protection()

    assert dbus_client.method_calls == [call.enable_ipv6_leak_protection()]


@pytest.mark.asyncio
async def test_disable_ipv6_leak_protection_delegates_to_the_dbus_client():
    dbus_client = AsyncMock()

    await FirewallKillSwitch(dbus_client).disable_ipv6_leak_protection()

    assert dbus_client.method_calls == [call.disable_ipv6_leak_protection()]


@pytest.mark.asyncio
async def test_disable_leaves_ipv6_leak_protection_alone():
    # They are separate tables with independent lifetimes: the client asks for
    # leak protection when the kill switch is off, so disabling the kill switch
    # must not take it down.
    dbus_client = AsyncMock()

    await FirewallKillSwitch(dbus_client).disable()

    assert call.disable_ipv6_leak_protection() not in dbus_client.method_calls


@pytest.mark.parametrize("protocol, expected", [
    (None, False),
    ("openvpn-udp", False),
    ("openvpn-tcp", False),
    ("wireguard", True),
    ("protun-udp", True),
    ("protun-tcp", True),
])
def test_supports_vpn_protocol_only_wireguard_and_protun(protocol, expected):
    assert FirewallKillSwitch.supports_vpn_protocol(protocol) is expected


def test_validate_rejects_when_the_feature_flag_is_not_set(monkeypatch):
    monkeypatch.delenv(FEATURE_FLAG, raising=False)

    assert FirewallKillSwitch.validate(
        dbus_client=fake_client(True)
    ) is False


def test_validate_does_not_probe_the_bus_when_the_flag_is_not_set(monkeypatch):
    # Probing connects to D-Bus on a worker thread and can block for seconds,
    # so the cheap checks have to come first.
    monkeypatch.delenv(FEATURE_FLAG, raising=False)

    class RecordingDBusClient:
        """Records whether validate got as far as probing the bus."""

        called = False

        @classmethod
        def is_service_available(cls):
            cls.called = True
            return True

    FirewallKillSwitch.validate(
        dbus_client=RecordingDBusClient
    )

    assert not RecordingDBusClient.called


def test_validate_rejects_when_the_service_does_not_answer(monkeypatch):
    monkeypatch.setenv(FEATURE_FLAG, "1")

    assert FirewallKillSwitch.validate(
        dbus_client=fake_client(False)
    ) is False


def test_validate_accepts_when_flag_is_set_and_service_answers(monkeypatch):
    monkeypatch.setenv(FEATURE_FLAG, "1")

    assert FirewallKillSwitch.validate(dbus_client=fake_client(True)) is True

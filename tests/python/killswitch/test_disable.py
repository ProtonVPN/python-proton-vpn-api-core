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
from unittest.mock import AsyncMock, call, patch

import pytest
from proton.vpn.killswitch.disable import disable_all
from proton.vpn.killswitch.interface import KillSwitch

BOTH_CALLS = [call.disable(), call.disable_ipv6_leak_protection()]


@pytest.mark.asyncio
async def test_disable_all_disables_every_backend():
    backends = [AsyncMock(), AsyncMock()]

    assert await disable_all(backends) == 0
    for backend in backends:
        assert backend.method_calls == BOTH_CALLS


@pytest.mark.asyncio
async def test_disable_all_disables_ipv6_even_when_the_kill_switch_call_fails():
    backend = AsyncMock()
    backend.disable.side_effect = RuntimeError("no bus")

    assert await disable_all([backend]) == 1
    assert backend.method_calls == BOTH_CALLS


@pytest.mark.asyncio
async def test_disable_all_keeps_going_when_a_whole_backend_fails():
    failing, working = AsyncMock(), AsyncMock()
    failing.disable.side_effect = RuntimeError("no bus")
    failing.disable_ipv6_leak_protection.side_effect = RuntimeError("no bus")

    assert await disable_all([failing, working]) == 2
    assert working.method_calls == BOTH_CALLS


@pytest.mark.asyncio
async def test_disable_all_defaults_to_every_registered_backend_even_invalid_ones():
    created = []

    def fake_backend(key, priority):
        class FakeBackend(KillSwitch):
            def __init__(self):
                created.append(key)

            async def enable(self, vpn_server=None, permanent=False):
                pass

            async def enable_ipv6_leak_protection(self):
                pass

            @classmethod
            def get_key(cls):
                return key

            @classmethod
            def get_priority(cls):
                return priority

            @classmethod
            def validate(cls):
                # A back-end that is unusable now may still have left rules behind.
                return False

            async def disable(self):
                pass

            async def disable_ipv6_leak_protection(self):
                pass

        return FakeBackend

    def register_fakes(registry):
        registry.register(fake_backend("second", 2))
        registry.register(fake_backend("first", 1))

    with patch(
        "proton.vpn.killswitch.disable.register_kill_switch_backends",
        side_effect=register_fakes,
    ):
        assert await disable_all() == 0

    assert created == ["first", "second"]

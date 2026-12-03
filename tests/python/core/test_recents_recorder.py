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
from unittest.mock import Mock

import pytest

from proton.vpn.connection.states import Connected, Connecting, Disconnected, Error, StateContext
from proton.vpn.core.connection_request import ConnectionRequest
from proton.vpn.core.recents import Recents, RecentsPersistence
from proton.vpn.core.recents_recorder import RecentsRecorder

DE = ConnectionRequest(country="DE")
FR = ConnectionRequest(country="FR")


def _persistence():
    cache_handler_mock = Mock()
    cache_handler_mock.load.return_value = None
    return RecentsPersistence(cache_handler_mock), cache_handler_mock


def _recorder():
    persistence, cache_handler_mock = _persistence()
    return RecentsRecorder(persistence), cache_handler_mock


def _saved(cache_handler_mock):
    """The recents written to disk, one entry per save."""
    return [Recents.from_dict(call.args[0]) for call in cache_handler_mock.save.call_args_list]


def _connected(server_id):
    return Connected(StateContext(connection=Mock(server_id=server_id)))


async def _send(recorder, *connection_states):
    for state in connection_states:
        await recorder.status_update(state)


@pytest.mark.asyncio
async def test_recent_is_saved_when_the_connection_to_the_same_server_succeeds():
    recorder, cache_handler_mock = _recorder()
    recorder.capture("server-de", DE)

    await _send(recorder, Connecting(), _connected("server-de"))

    assert _saved(cache_handler_mock) == [Recents((DE,))]


@pytest.mark.asyncio
async def test_recent_is_saved_only_once_when_connected_is_published_again():
    recorder, cache_handler_mock = _recorder()
    recorder.capture("server-de", DE)

    await _send(recorder, _connected("server-de"), _connected("server-de"))

    assert _saved(cache_handler_mock) == [Recents((DE,))]


@pytest.mark.asyncio
@pytest.mark.parametrize("states_before_disconnecting", [(), (Error(),)])
async def test_recent_is_not_saved_when_the_user_disconnects_before_it_succeeds(
    states_before_disconnecting
):
    recorder, cache_handler_mock = _recorder()
    recorder.capture("server-de", DE)

    await _send(
        recorder, Connecting(), *states_before_disconnecting,
        Disconnected(), _connected("server-de")
    )

    assert _saved(cache_handler_mock) == []


@pytest.mark.asyncio
async def test_recent_is_saved_when_an_error_recovers_to_connected():
    """E.g. an expired certificate is refreshed on the same connection."""
    recorder, cache_handler_mock = _recorder()
    recorder.capture("server-de", DE)

    await _send(recorder, Connecting(), Error(), _connected("server-de"))

    assert _saved(cache_handler_mock) == [Recents((DE,))]


@pytest.mark.asyncio
async def test_recent_is_saved_when_the_reconnector_retries_the_same_server_after_an_error():
    recorder, cache_handler_mock = _recorder()
    recorder.capture("server-de", DE)

    retrying = Disconnected(StateContext(reconnection=Mock()))
    await _send(recorder, Connecting(), Error(), retrying, Connecting(), _connected("server-de"))

    assert _saved(cache_handler_mock) == [Recents((DE,))]


@pytest.mark.asyncio
async def test_recent_is_not_saved_when_another_server_connects():
    recorder, cache_handler_mock = _recorder()
    recorder.capture("server-fr", FR)

    await _send(recorder, _connected("server-de"))

    assert _saved(cache_handler_mock) == []


@pytest.mark.asyncio
async def test_only_the_latest_intent_is_saved_when_the_user_connects_again_before_the_first_succeeds():
    recorder, cache_handler_mock = _recorder()
    recorder.capture("server-de", DE)
    recorder.capture("server-fr", FR)

    await _send(recorder, _connected("server-de"), _connected("server-fr"))

    assert _saved(cache_handler_mock) == [Recents((FR,))]


@pytest.mark.asyncio
async def test_intent_survives_the_disconnection_while_switching_servers():
    recorder, cache_handler_mock = _recorder()
    recorder.capture("server-fr", FR)

    switching = Disconnected(StateContext(reconnection=Mock()))
    await _send(recorder, switching, Connecting(), _connected("server-fr"))

    assert _saved(cache_handler_mock) == [Recents((FR,))]


@pytest.mark.asyncio
async def test_nothing_is_saved_when_the_connection_should_not_be_recorded():
    recorder, cache_handler_mock = _recorder()
    recorder.capture("server-de", DE)
    recorder.capture("server-de", None)

    await _send(recorder, _connected("server-de"))

    assert _saved(cache_handler_mock) == []


@pytest.mark.asyncio
async def test_failing_to_save_the_recent_is_not_raised():
    recorder, cache_handler_mock = _recorder()
    cache_handler_mock.save.side_effect = OSError("disk full")
    recorder.capture("server-de", DE)

    await _send(recorder, _connected("server-de"))

    cache_handler_mock.save.assert_called_once()


def test_active_recent_is_captured_for_the_current_connection():
    recorder, _ = _recorder()

    recorder.capture("server-de", DE)

    assert recorder.active == DE


@pytest.mark.asyncio
async def test_active_recent_is_forgotten_when_the_user_disconnects():
    recorder, _ = _recorder()
    recorder.capture("server-de", DE)

    await _send(recorder, _connected("server-de"), Disconnected())

    assert recorder.active is None


def test_active_recent_is_forgotten_when_a_connection_that_is_not_recorded_starts():
    recorder, _ = _recorder()
    recorder.capture("server-de", DE)

    recorder.capture("server-de", None)

    assert recorder.active is None

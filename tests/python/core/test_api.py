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
from unittest.mock import AsyncMock, Mock, patch

import pytest
from proton.session.exceptions import ProtonAPIError

from proton.vpn.connection.states import Connected, Disconnected, StateContext
from proton.vpn.core.api import ProtonVPNAPI
from proton.vpn.core.connection_request import ConnectionRequest
from proton.vpn.core.recents import Recents, RecentsPersistence
from proton.vpn.core.session_holder import ClientTypeMetadata
from proton.vpn.core.vpnconnector import VPNConnector
from proton.vpn.session import FREE_RESCOPE_FLAG, FeatureFlags, ServerList, VPNSession
from proton.vpn.session.dataclasses import LoginResult
from proton.vpn.session.exceptions import ServerNotFoundError
from proton.vpn.session.human_verification import BrowserHumanVerification
from proton.vpn.session.servers import LogicalServer, TierEnum


def _server(server_id, exit_country, score):
    return LogicalServer({
        "ID": server_id,
        "Name": f"{exit_country}#{server_id}",
        "Status": 1,
        "Servers": [{"Status": 1}],
        "Score": score,
        "Tier": int(TierEnum.FREE),  # connectable by free and paid users
        "ExitCountry": exit_country,
        "City": "City",
        "Features": 0,
    })


DE_SLOW = _server("de-slow", "DE", score=2.0)
DE_FAST = _server("de-fast", "DE", score=1.0)
CH_FASTEST = _server("ch-fastest", "CH", score=0.5)

DE = ConnectionRequest(country="DE")
CH = ConnectionRequest(country="CH")

CLIENT_CONFIG = Mock()


def _session(free_rescope_enabled=True, user_tier=TierEnum.PLUS):
    """A loaded session: by default, a paid user with Recents enabled."""
    return VPNSession(
        vpn_account=Mock(max_tier=user_tier),
        server_list=ServerList(user_tier=user_tier, logicals=[DE_SLOW, DE_FAST, CH_FASTEST]),
        client_config=CLIENT_CONFIG,
        feature_flags=FeatureFlags({"toggles": [
            {"name": FREE_RESCOPE_FLAG, "enabled": free_rescope_enabled}
        ]}),
        notifications=Mock(),
    )


async def _api_with_connector(
        free_rescope_enabled=True, user_tier=TierEnum.PLUS, cache_handler_mock=None
):
    """An API over `_session(free_rescope_enabled, user_tier)` whose connector
    is a mock. Returns the API, the connector and the subscriber the API
    registered on the connector."""
    if cache_handler_mock is None:
        cache_handler_mock = Mock()
        cache_handler_mock.load.return_value = None

    # The platform logger is set up once per process; test_logging.py
    # expects to be the one setting it up.
    with patch("proton.vpn.core.api.init_platform_logger"):
        api = ProtonVPNAPI(
            ClientTypeMetadata(type="gui"),
            recents_persistence=RecentsPersistence(cache_handler_mock),
            session=_session(free_rescope_enabled, user_tier),
        )
    connector_mock = Mock()
    connector_mock.connect = AsyncMock()
    with patch.object(VPNConnector, "get", AsyncMock(return_value=connector_mock)):
        await api.get_vpn_connector()

    connector_mock.register.assert_called_once()
    subscriber = connector_mock.register.call_args.args[0]
    return api, connector_mock, subscriber


def _connected(server):
    return Connected(StateContext(connection=Mock(server_id=server.id)))


def _assert_connected_to(connector_mock, server):
    connector_mock.get_vpn_server.assert_called_once_with(server, CLIENT_CONFIG)
    connector_mock.connect.assert_awaited_once_with(connector_mock.get_vpn_server.return_value)


@pytest.mark.parametrize("request_, server", [
    (ConnectionRequest(server_name="DE#de-slow"), DE_SLOW),
    (ConnectionRequest(country="DE"), DE_FAST),
    (ConnectionRequest(), CH_FASTEST),
])
@pytest.mark.asyncio
async def test_connect_connects_to_the_server_the_request_resolves_to(
    request_, server
):
    api, connector_mock, _ = await _api_with_connector()

    # Returns nothing: the GUI bubbles up errors with GLib.idle_add(future.result),
    # which keeps calling it while it returns a truthy value.
    assert await api.connect(request_) is None

    _assert_connected_to(connector_mock, server)


@pytest.mark.parametrize("request_", [
    ConnectionRequest(server_name="DE#gone"),
    ConnectionRequest(country="FR"),
])
@pytest.mark.asyncio
async def test_connect_raises_and_does_not_connect_when_no_server_matches(request_):
    api, connector_mock, _ = await _api_with_connector()

    with pytest.raises(ServerNotFoundError):
        await api.connect(request_)

    connector_mock.connect.assert_not_awaited()


@pytest.mark.asyncio
async def test_server_is_saved_once_the_connection_succeeds():
    api, _, subscriber = await _api_with_connector()
    request = ConnectionRequest(server_name="DE#de-slow")

    await api.connect(request, record_recent=True)
    await subscriber.status_update(_connected(DE_SLOW))

    assert await api.load_recents() == Recents((
        request,
    ))


@pytest.mark.asyncio
async def test_recent_servers_missing_from_the_server_list_are_left_out_but_stay_stored():
    cache_handler_mock = Mock()
    cache_handler_mock.load.return_value = {"recents": [
        {"server_name": "XX#1"},
        {"server_name": "DE#de-slow"},
        {"country": "FR"},  # Kept: countries aren't checked.
    ]}
    api, _, subscriber = await _api_with_connector(cache_handler_mock=cache_handler_mock)

    assert await api.load_recents() == Recents((
        ConnectionRequest(server_name="DE#de-slow"),
        ConnectionRequest(country="FR"),
    ))

    await api.connect_to_country("CH", record_recent=True)
    await subscriber.status_update(_connected(CH_FASTEST))

    saved = cache_handler_mock.save.call_args.args[0]
    assert {"server_name": "XX#1"} in saved["recents"]


@pytest.mark.asyncio
async def test_server_passed_in_lowercase_is_saved_with_the_server_name():
    api, _, subscriber = await _api_with_connector()

    await api.connect(ConnectionRequest(server_name="de#de-slow"), record_recent=True)
    await subscriber.status_update(_connected(DE_SLOW))

    assert await api.load_recents() == Recents((
        ConnectionRequest(server_name="DE#de-slow"),
    ))


@pytest.mark.asyncio
async def test_connect_saves_nothing_unless_asked_to():
    api, _, subscriber = await _api_with_connector()

    await api.connect(ConnectionRequest(server_name="DE#de-slow"))
    await subscriber.status_update(_connected(DE_SLOW))

    assert await api.load_recents() == Recents()


@pytest.mark.asyncio
async def test_connect_to_country_connects_to_the_fastest_server_in_the_country():
    api, connector_mock, _ = await _api_with_connector()

    await api.connect_to_country("DE")

    _assert_connected_to(connector_mock, DE_FAST)


@pytest.mark.asyncio
async def test_connect_to_fastest_server_connects_to_the_fastest_server_in_any_country():
    api, connector_mock, _ = await _api_with_connector()

    await api.connect_to_fastest_server()

    _assert_connected_to(connector_mock, CH_FASTEST)


@pytest.mark.asyncio
async def test_connect_to_server_connects_to_the_server_with_that_name():
    api, connector_mock, _ = await _api_with_connector()

    await api.connect_to_server("DE#de-slow")

    _assert_connected_to(connector_mock, DE_SLOW)


@pytest.mark.asyncio
async def test_connect_to_country_raises_and_does_not_connect_when_no_server_is_available():
    api, connector_mock, _ = await _api_with_connector()

    with pytest.raises(ServerNotFoundError):
        await api.connect_to_country("FR")

    connector_mock.connect.assert_not_awaited()


@pytest.mark.asyncio
async def test_country_is_saved_once_the_connection_to_its_fastest_server_succeeds():
    api, _, subscriber = await _api_with_connector()
    # Loaded before the save, as the app does at startup: the recorder
    # must update the copy the API keeps in memory, not only the file.
    assert await api.load_recents() == Recents()

    await api.connect_to_country("DE", record_recent=True)
    await subscriber.status_update(_connected(DE_FAST))

    assert await api.load_recents() == Recents((DE,))


@pytest.mark.asyncio
async def test_country_passed_in_lowercase_is_saved_as_the_server_country():
    api, _, subscriber = await _api_with_connector()

    # The server list's country rows pass lowercase codes.
    await api.connect_to_country("de", record_recent=True)
    await subscriber.status_update(_connected(DE_FAST))

    assert await api.load_recents() == Recents((DE,))


@pytest.mark.asyncio
async def test_fastest_server_is_saved_as_its_country():
    api, _, subscriber = await _api_with_connector()

    await api.connect_to_fastest_server(record_recent=True)
    await subscriber.status_update(_connected(CH_FASTEST))

    assert await api.load_recents() == Recents((CH,))


@pytest.mark.asyncio
async def test_active_recent_is_the_recorded_country_until_the_user_disconnects():
    api, _, subscriber = await _api_with_connector()

    await api.connect_to_country("DE", record_recent=True)

    assert api.active_recent == DE

    await subscriber.status_update(Disconnected())

    assert api.active_recent is None


@pytest.mark.parametrize("connect, server", [
    (lambda api: api.connect_to_country("DE"), DE_FAST),
    (lambda api: api.connect_to_fastest_server(), CH_FASTEST),
    (lambda api: api.connect_to_server("DE#de-fast"), DE_FAST),
])
@pytest.mark.asyncio
async def test_connections_not_asked_to_be_recorded_replace_the_pending_recent(connect, server):
    api, _, subscriber = await _api_with_connector()
    await api.connect_to_country("DE", record_recent=True)

    await connect(api)
    await subscriber.status_update(_connected(server))

    assert api.active_recent is None
    assert await api.load_recents() == Recents()


@pytest.mark.parametrize("free_rescope_enabled, user_tier, expected", [
    (True, TierEnum.PLUS, True),
    (True, TierEnum.FREE, False),
    (False, TierEnum.PLUS, False),
])
@pytest.mark.asyncio
async def test_recents_are_enabled_only_with_the_flag_on_and_a_paid_user(
    free_rescope_enabled, user_tier, expected
):
    api, _, _ = await _api_with_connector(free_rescope_enabled, user_tier)

    assert api.recents_enabled is expected


@pytest.mark.parametrize("free_rescope_enabled, user_tier", [
    (False, TierEnum.PLUS),
    (True, TierEnum.FREE),
])
@pytest.mark.parametrize("connect, server", [
    (lambda api: api.connect(
        ConnectionRequest(server_name="DE#de-slow"), record_recent=True), DE_SLOW),
    (lambda api: api.connect_to_country("DE", record_recent=True), DE_FAST),
    (lambda api: api.connect_to_fastest_server(record_recent=True), CH_FASTEST),
])
@pytest.mark.asyncio
async def test_connections_are_not_recorded_when_recents_are_disabled(
    connect, server, free_rescope_enabled, user_tier
):
    api, _, subscriber = await _api_with_connector(free_rescope_enabled, user_tier)

    await connect(api)
    await subscriber.status_update(_connected(server))

    assert api.active_recent is None
    assert await api.load_recents() == Recents()


def _api_with_session_mock(session_mock):
    with patch("proton.vpn.core.api.init_platform_logger"):
        api = ProtonVPNAPI(ClientTypeMetadata(type="gui"))
    api._session_holder = Mock(session=session_mock, get_session_for=Mock(return_value=session_mock))
    return api


HELD_ERROR = ProtonAPIError(422, {}, {
    "Code": 9001,
    "Error": "Human verification required",
    "Details": {
        "HumanVerificationToken": "hv-token",
        "WebUrl": "https://verify.proton.me/?methods=ownership-email%2Cownership-sms",
    },
})
VERIFY = BrowserHumanVerification(
    "https://verify.proton.me/?methods=ownership-email%2Cownership-sms",
    "hv-token", "ownership-email,ownership-sms",
)


@pytest.mark.asyncio
async def test_login_returns_the_verification_the_api_asks_for_while_loading_the_vpn_data():
    session_mock = Mock(loaded=False)
    session_mock.login = AsyncMock(
        return_value=LoginResult(success=True, authenticated=True, twofa_required=False)
    )
    session_mock.fetch_session_data = AsyncMock(side_effect=HELD_ERROR)
    api = _api_with_session_mock(session_mock)

    with patch.object(ProtonVPNAPI, "_update_default_settings") as update_default_settings:
        result = await api.login("username", "password")

    assert result == LoginResult(
        success=False, authenticated=True, twofa_required=False,
        human_verification_required=True, human_verification=VERIFY,
    )
    update_default_settings.assert_not_called()


@pytest.mark.asyncio
async def test_submit_human_verification_loads_the_vpn_data_once_the_session_is_released():
    released = LoginResult(success=True, authenticated=True, twofa_required=False)
    session_mock = Mock(loaded=False)
    session_mock.provide_human_verification = AsyncMock(return_value=released)
    session_mock.fetch_session_data = AsyncMock()
    api = _api_with_session_mock(session_mock)

    with patch.object(ProtonVPNAPI, "_update_default_settings") as update_default_settings:
        result = await api.submit_human_verification(VERIFY)

    assert result == released
    session_mock.provide_human_verification.assert_awaited_once_with(VERIFY)
    session_mock.fetch_session_data.assert_awaited_once()
    update_default_settings.assert_called_once()


@pytest.mark.asyncio
async def test_login_raises_other_errors_while_loading_the_vpn_data():
    error = ProtonAPIError(500, {}, {"Code": 2500, "Error": "Internal error"})
    session_mock = Mock(loaded=False)
    session_mock.login = AsyncMock(
        return_value=LoginResult(success=True, authenticated=True, twofa_required=False)
    )
    session_mock.fetch_session_data = AsyncMock(side_effect=error)
    api = _api_with_session_mock(session_mock)

    with pytest.raises(ProtonAPIError) as raised:
        await api.login("username", "password")

    assert raised.value is error

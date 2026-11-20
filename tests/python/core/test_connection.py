"""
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
from proton.vpn.core.refresher import VPNDataRefresher
from proton.vpn.core.registry import Registry
from proton.vpn.session.servers import LogicalServer
from proton.vpn.session.client_config import ClientConfig
from proton.vpn.core.vpnconnector import VPNConnector
from proton.vpn.core.settings import SettingsPersistence
from proton.vpn.core.settings.settings import DEFAULT_FREE_PROTOCOL
from proton.vpn.session.feature_flags_fetcher import (
    PROTUN_DEFAULT_FOR_FREE_FLAG
)
from proton.vpn.connection import events, exceptions, states
from proton.vpn.connection.enum import KillSwitchSetting
from proton.vpn.connection import VPNConnection
from proton.vpn.connection.persistence import ConnectionPersistence, ConnectionParameters
from proton.vpn.core.settings.split_tunneling import SplitTunneling as SplitTunnelingSetting
from proton.vpn.killswitch.interface.exceptions import KillSwitchPermissionError
from proton.vpn.connection.publisher import Publisher
from unittest.mock import Mock, AsyncMock, call
import pytest
import asyncio
import dataclasses

from tests.python.connection.test_vpnconnection import DummyVPNConnection


class _ProtonProtocol(DummyVPNConnection):
    protocol = "proton_protocol"

    @classmethod
    def get_protocol_group(cls):
        return "proton"


class _ProtunSmartProtocol(DummyVPNConnection):
    protocol = DEFAULT_FREE_PROTOCOL

    @classmethod
    def get_protocol_group(cls):
        return "protun"


class _GenericProtocol(DummyVPNConnection):
    protocol = "generic_protocol"

    @classmethod
    def get_protocol_group(cls):
        return "generic"


LOGICAL_SERVER_DATA = {
  "Name": "IS#1",
  "ID": "OYB-3pMQQA2Z2Qnp5s5nIvTVO2alU6h82EGLXYHn1mpbsRvE7UfyAHbt0_EilRjxhx9DCAUM9uXfM2ZUFjzPXw==",
  "Status": 1,
  "Servers": [
    {
      "EntryIP": "185.159.158.1",
      "Domain": "node-is-01.protonvpn.net",
      "X25519PublicKey": "yKbYe2XwbeNN9CuPZcwMF/lJp6a62NEGiHCCfpfxrnE=",
      "Status": 1,
    }
  ],
  "Label": "3",
}


def test_get_vpn_server_returns_vpn_server_built_from_logical_server_and_client_config():
    vpn_connector_wrapper = VPNConnector(
      session_holder=None,
      settings_persistence=None,
      usage_reporting=None,
      registry=Registry(),
    )

    logical_server = LogicalServer(data=LOGICAL_SERVER_DATA)
    client_config = ClientConfig.default()

    vpn_server = vpn_connector_wrapper.get_vpn_server(logical_server, client_config)

    physical_server = logical_server.physical_servers[0]
    assert vpn_server.server_ip == physical_server.entry_ip
    assert vpn_server.domain == physical_server.domain
    assert vpn_server.x25519pk == physical_server.x25519_pk
    assert vpn_server.openvpn_ports.udp == client_config.openvpn_ports.udp
    assert vpn_server.openvpn_ports.tcp == client_config.openvpn_ports.tcp
    assert vpn_server.wireguard_ports.udp == client_config.wireguard_ports.udp
    assert vpn_server.wireguard_ports.tcp == client_config.wireguard_ports.tcp
    assert vpn_server.server_id == logical_server.id
    assert vpn_server.server_name == logical_server.name
    assert vpn_server.label == physical_server.label


@pytest.mark.asyncio
async def test__on_connection_event_swallows_and_does_not_report_policy_errors():
    vpn_connector_wrapper = VPNConnector(
      session_holder=None,
      settings_persistence=None,
      usage_reporting=Mock(),
      registry=Registry(),
      state=states.Connected(),
    )

    event = events.Disconnected()
    event.context.error = exceptions.FeaturePolicyError("Policy error")

    await vpn_connector_wrapper._on_connection_event(event)

    vpn_connector_wrapper._usage_reporting.report_error.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [
    exceptions.FeatureError("generic feature error"),
    exceptions.FeatureSyntaxError("Feature syntax error")
])
async def test__on_connection_event_reports_feature_syntax_errors_but_no_other_feature_error(error):
    vpn_connector_wrapper = VPNConnector(
        session_holder=None,
        settings_persistence=None,
        usage_reporting=Mock(),
        registry=Registry(),
        state=states.Connected(),
    )

    event = events.Disconnected()
    event.context.error = error

    await vpn_connector_wrapper._on_connection_event(event)
    if isinstance(error, exceptions.FeatureSyntaxError):
        vpn_connector_wrapper._usage_reporting.report_error.assert_called_once_with(event.context.error)
    elif isinstance(error, exceptions.FeatureError):
        vpn_connector_wrapper._usage_reporting.report_error.assert_not_called()
    else:
        raise ValueError(f"Unexpected test parameter: {error}")


@pytest.mark.asyncio
async def test__on_connection_event_reports_unexpected_errors_and_transitions_to_error_state():
    connection = Mock()
    connection.add_persistence = AsyncMock()
    vpn_connector_wrapper = VPNConnector(
        session_holder=None,
        settings_persistence=None,
        usage_reporting=Mock(),
        registry=Registry(),
        state=states.Connected(states.StateContext(connection=connection)),
    )

    error = Exception("Unexpected error")
    event = events.UnexpectedError(events.EventContext(connection=connection, error=error))

    await vpn_connector_wrapper._on_connection_event(event)

    vpn_connector_wrapper._usage_reporting.report_error.assert_called_once_with(error)
    assert isinstance(vpn_connector_wrapper.current_state, states.Error)
    assert vpn_connector_wrapper.current_state.context.event is event


@pytest.fixture(autouse=True)
def _restore_state_context_class_variables():
    """
    The connector configures the kill switch and split tunneling as StateContext class
    variables. They're restored after each test so that they don't leak into other tests.
    """
    # Annotated attributes that aren't dataclass fields are the ClassVar ones.
    field_names = {field.name for field in dataclasses.fields(states.StateContext)}
    class_variable_names = set(states.StateContext.__annotations__) - field_names
    saved = {name: getattr(states.StateContext, name) for name in class_variable_names}
    yield
    for name, value in saved.items():
        setattr(states.StateContext, name, value)


def _restored_connection_type(initial_state_type):
    """
    Returns a VPN connection type that, when restored from the persisted connection,
    starts in the given state.
    """
    class RestoredConnection(VPNConnection):
        """VPN connection restored at startup, with its own persistence faked."""
        backend = "dummy"
        protocol = "restored-protocol"

        def __init__(self, *args, **kwargs):
            super().__init__(*args, connection_persistence=Mock(ConnectionPersistence), **kwargs)
            self.start_calls = 0
            self.stop_calls = 0

        def _initialize_persisted_connection(self, connection_id: str) -> states.State:
            return initial_state_type(states.StateContext(connection=self))

        async def start(self):
            self.start_calls += 1

        async def stop(self):
            self.stop_calls += 1

        @classmethod
        def validate(cls) -> bool:
            return True

        @classmethod
        def get_priority(cls) -> int:
            return 100

        @classmethod
        def get_key(cls) -> str:
            return cls.protocol

        @classmethod
        def get_protocol_group(cls) -> str:
            return "dummy"

    return RestoredConnection


def _connector(
        kill_switch,
        restored_connection_type=None,
        kill_switch_setting=KillSwitchSetting.ON,
) -> VPNConnector:
    """
    Returns a connector built with fakes, so that initialize_state runs for real: it
    restores a connection of the given type if any (otherwise it starts in Disconnected).
    """
    session_holder = Mock()
    session_holder.user_tier = 1
    session_holder.session.logged_in = True
    session_holder.session.feature_flags.get.return_value = False
    session_holder.session.update_and_set_location_if_necessary = AsyncMock()

    settings = Mock()
    settings.killswitch = kill_switch_setting.value
    settings.protocol = "restored-protocol"
    settings.features.split_tunneling = SplitTunnelingSetting.from_dict({"enabled": False})
    settings_persistence = Mock()
    settings_persistence.get.return_value = settings

    registry = Registry()
    connection_persistence = Mock(ConnectionPersistence)
    connection_persistence.load.return_value = None
    if restored_connection_type:
        registry.register(restored_connection_type)
        connection_persistence.load.return_value = ConnectionParameters(
            connection_id="connection-id",
            backend=restored_connection_type.backend,
            protocol=restored_connection_type.protocol,
            server=Mock(),
        )

    return VPNConnector(
        session_holder=session_holder,
        settings_persistence=settings_persistence,
        usage_reporting=Mock(),
        registry=registry,
        connection_persistence=connection_persistence,
        kill_switch=kill_switch,
        port_forward_file_handler=Mock(),
    )


def _new_connection():
    connection = Mock()
    connection.start = AsyncMock()
    connection.add_persistence = AsyncMock()
    return connection


@pytest.mark.asyncio
@pytest.mark.parametrize("error, expected_event_type", [
    (RuntimeError("kill switch failure"), events.StateTaskFailed),
    (KillSwitchPermissionError("owned by another user"), events.KillSwitchPermissionDenied),
])
async def test__on_connection_event_reports_state_task_failures_and_transitions_to_error_state(
        error, expected_event_type
):
    """
    A kill switch failure while connecting used to leave the state machine stuck in
    Connecting state. Now it's reported and leads to the Error state, with the specific
    event when the kill switch is owned by another user (VPNLINUX-2019).
    """
    kill_switch = AsyncMock()
    connector = _connector(kill_switch)
    await connector.initialize_state()
    kill_switch.enable.side_effect = error

    connection = _new_connection()
    await connector._on_connection_event(events.Up(events.EventContext(connection=connection)))

    connection.start.assert_not_called()
    connector._usage_reporting.report_error.assert_called_once_with(error)
    assert isinstance(connector.current_state, states.Error)
    assert type(connector.current_state.context.event) is expected_event_type
    assert connector.current_state.context.event.context.error is error


@pytest.mark.asyncio
async def test_disconnecting_from_error_stops_the_connection():
    """
    E.g. after the kill switch failed while connecting: disconnecting goes through the
    Disconnecting state, which stops the connection, and then to Disconnected once the
    connection reports it's down.
    """
    kill_switch = AsyncMock()
    connector = _connector(kill_switch)
    await connector.initialize_state()
    kill_switch.enable.side_effect = RuntimeError("kill switch failure")
    connection = _new_connection()
    connection.stop = AsyncMock()
    connection.remove_persistence = AsyncMock()
    await connector._on_connection_event(events.Up(events.EventContext(connection=connection)))
    assert isinstance(connector.current_state, states.Error)

    await connector.disconnect()

    assert isinstance(connector.current_state, states.Disconnecting)
    connection.stop.assert_called_once()

    await connector._on_connection_event(
        events.Disconnected(events.EventContext(connection=connection))
    )

    assert isinstance(connector.current_state, states.Disconnected)
    connection.remove_persistence.assert_called_once()


@pytest.mark.asyncio
async def test_error_state_task_failures_are_reported_without_leading_to_a_new_error_state():
    kill_switch = AsyncMock()
    connector = _connector(kill_switch)
    await connector.initialize_state()
    connecting_error = RuntimeError("kill switch failure")
    kill_switch.enable.side_effect = connecting_error
    persistence_error = RuntimeError("persistence failure")
    connection = _new_connection()
    connection.add_persistence.side_effect = persistence_error

    await connector._on_connection_event(events.Up(events.EventContext(connection=connection)))

    # Both failures are reported: the one leading to the Error state, and the one of the
    # Error state's own tasks, which doesn't lead to a new Error state.
    assert connector._usage_reporting.report_error.call_args_list == [
        call(connecting_error), call(persistence_error)
    ]
    assert isinstance(connector.current_state, states.Error)
    assert connector.current_state.context.event.context.error is connecting_error
    connection.add_persistence.assert_called_once()


@pytest.mark.asyncio
async def test_initialize_state_reports_initial_state_task_failures_and_transitions_to_error_state():
    """E.g. a restored Connected connection whose kill switch can't be enabled at startup."""
    kill_switch = AsyncMock()
    error = RuntimeError("kill switch failure")
    kill_switch.enable.side_effect = error
    connector = _connector(kill_switch, _restored_connection_type(states.Connected))

    await connector.initialize_state()

    assert isinstance(connector.current_state, states.Error)
    assert connector.current_state.context.event.context.error is error
    connector._usage_reporting.report_error.assert_called_once_with(error)


@pytest.mark.asyncio
async def test_initialize_state_does_not_transition_when_initial_state_tasks_succeed():
    connector = _connector(AsyncMock(), _restored_connection_type(states.Connected))

    await connector.initialize_state()

    connector._usage_reporting.report_error.assert_not_called()
    assert isinstance(connector.current_state, states.Connected)
    assert connector.current_state.context.event.type is events.Initialized.type


@pytest.mark.asyncio
async def test_initialize_state_makes_connection_events_wait_for_the_initial_state_tasks():
    """
    The connection is registered before the initial state's tasks run, so a connection
    event (e.g. the VPN dropping) can arrive meanwhile. It's only processed once the
    initial tasks are done, instead of running concurrently with them.
    """
    calls = []
    initial_tasks_blocked = asyncio.Event()
    unblock_initial_tasks = asyncio.Event()

    async def enable(*_args, **_kwargs):
        initial_tasks_blocked.set()
        await unblock_initial_tasks.wait()
        calls.append("enable")

    kill_switch = AsyncMock()
    kill_switch.enable.side_effect = enable
    kill_switch.disable.side_effect = lambda: calls.append("disable")
    connector = _connector(kill_switch, _restored_connection_type(states.Connected))

    initialization = asyncio.create_task(connector.initialize_state())
    await initial_tasks_blocked.wait()
    initial_state = connector.current_state
    connection = connector.current_connection

    # The VPN drops while the initial Connected tasks are still running.
    disconnection = asyncio.create_task(connector._on_connection_event(
        events.Disconnected(events.EventContext(connection=connection))
    ))
    await asyncio.sleep(0)
    assert connector.current_state is initial_state

    unblock_initial_tasks.set()
    await asyncio.gather(initialization, disconnection)

    assert isinstance(connector.current_state, states.Disconnected)
    # The Disconnected tasks only disabled the kill switch after the initial Connected tasks
    # enabled it.
    assert calls == ["enable", "disable"]


@pytest.mark.asyncio
async def test_initialize_state_keeps_the_kill_switch_as_it_was_when_restoring_an_error_state():
    """
    A restored Error state means the previous run ended in Error (or the connection failed
    while the app wasn't running): the kill switch is kept as the previous run left it, as
    the Error state does at runtime.
    """
    kill_switch = AsyncMock()
    connector = _connector(kill_switch, _restored_connection_type(states.Error))

    await connector.initialize_state()

    assert isinstance(connector.current_state, states.Error)
    assert kill_switch.method_calls == []


@pytest.mark.asyncio
async def test_state_changes_require_the_lock_to_be_held():
    """
    The methods changing the state rely on their callers taking the lock, so they check
    it instead of silently processing events concurrently.
    """
    connector = _connector(AsyncMock())
    event = events.Up(events.EventContext(connection=_new_connection()))

    for change_state in (
        lambda: connector._process_event_chain(event),
        lambda: connector._handle_on_event(event),
        lambda: connector._update_state(states.Disconnected()),
    ):
        with pytest.raises(RuntimeError):
            await change_state()


def _connector_publisher(session_holder_mock):
    publisher = Publisher()
    VPNConnector(
        session_holder=session_holder_mock,
        settings_persistence=None,
        usage_reporting=None,
        registry=Registry(),
        connection_persistence=Mock(),
        publisher=publisher,
        port_forward_file_handler=Mock(),
    )
    return publisher

@pytest.mark.asyncio
async def test_on_state_change_updates_location_when_disconnected_after_a_connection():
    session_holder_mock = Mock()
    session_holder_mock.session.update_and_set_location_if_necessary = AsyncMock()

    publisher = _connector_publisher(session_holder_mock)
    disconnected_state = states.Disconnected(
        context=states.StateContext(
            event=events.Disconnected(),
            connection=Mock()
        )
    )

    publisher.notify(disconnected_state)

    # Give the event loop a chance to run the scheduled task
    await asyncio.sleep(0)

    session_holder_mock.session.update_and_set_location_if_necessary.assert_awaited_once()

@pytest.mark.asyncio
async def test_on_state_change_does_not_update_location_on_initial_disconnected_state():
    session_holder_mock = Mock()
    session_holder_mock.session.update_and_set_location_if_necessary = AsyncMock()

    publisher = _connector_publisher(session_holder_mock)
    initial_state = states.Disconnected()

    publisher.notify(initial_state)

    # Give the event loop a chance to run any scheduled task
    await asyncio.sleep(0)

    session_holder_mock.session.update_and_set_location_if_necessary.assert_not_called()


def test_on_state_change_notifies_port_forwarding_file_handler_with_new_state():
    publisher_mock = Mock()
    session_holder_mock = Mock()
    port_forwarding_file_handler_mock = Mock(name="port_forwarding_file_handler_mock")
    new_connection_details = events.ConnectionDetails(
        device_ip="192.168.0.1",
        device_country="PT",
        server_ipv4="0.0.0.0",
        server_ipv6=None,
    )
    _ = VPNConnector(
        session_holder=session_holder_mock,
        settings_persistence=None,
        usage_reporting=None,
        registry=Registry(),
        connection_persistence=Mock(),
        publisher=publisher_mock,
        port_forward_file_handler=port_forwarding_file_handler_mock
    )

    on_state_change_update_port_callback = publisher_mock.register.call_args_list[1][0][0]

    connected_event = events.Connected(
        context=events.EventContext(
            connection=Mock(),
            connection_details=new_connection_details
        )
    )
    connected_state = states.Connected(context=states.StateContext(connected_event))
    on_state_change_update_port_callback(connected_state)

    port_forwarding_file_handler_mock.on_state_change_update_port.assert_called_once_with(connected_state)


@pytest.mark.asyncio
@pytest.mark.parametrize("state_class, update_credentials_expected", [
    (states.Connected, True),
    (states.Error, True),
    (states.Disconnected, False),
    (states.Connecting, False),
    (states.Disconnecting, False),
])
async def test_connector_updates_connection_credentials_when_certificate_is_refreshed_and_current_state_is_connected_or_error(
        state_class, update_credentials_expected
):
    session_holder = Mock()
    current_state = state_class(states.StateContext(connection=AsyncMock()))

    connector = VPNConnector(
        session_holder=session_holder,
        settings_persistence=Mock(),
        usage_reporting=Mock(),
        registry=Registry(),
        connection_persistence=Mock(),
        state=current_state
    )

    refresher = VPNDataRefresher(
        session_holder=session_holder, scheduler=Mock()
    )
    connector.subscribe_to_certificate_updates(refresher)

    # Trigger certificated updated callback
    await refresher._certificate_refresher.certificate_updated_callback()

    assert current_state.context.connection.update_credentials.called is update_credentials_expected

    if update_credentials_expected:
        current_state.context.connection.update_credentials.assert_called_once_with(session_holder.vpn_credentials)


def test_iter_available_protocols_returns_only_protocols_matching_group():
    registry = Registry()
    registry.register(_ProtonProtocol)
    registry.register(_GenericProtocol)

    connector = VPNConnector(
        session_holder=None,
        settings_persistence=None,
        usage_reporting=None,
        registry=registry,
    )

    result = list(connector.iter_available_protocols("proton"))

    assert result == [_ProtonProtocol]


def test_iter_available_protocols_returns_empty_when_no_protocols_match_group():
    registry = Registry()
    registry.register(_ProtonProtocol)
    registry.register(_GenericProtocol)

    connector = VPNConnector(
        session_holder=None,
        settings_persistence=None,
        usage_reporting=None,
        registry=registry,
    )

    result = list(connector.iter_available_protocols("nonexistent"))

    assert result == []


@pytest.mark.asyncio
async def test_get_settings_defaults_free_users_to_protun_when_available():
    registry = Registry()
    registry.register(_ProtunSmartProtocol)

    session_holder = Mock()
    session_holder.user_tier = None  # session not loaded yet: free tier
    session_holder.session.feature_flags.get = Mock(
        side_effect=lambda name: name == PROTUN_DEFAULT_FOR_FREE_FLAG
    )
    cache_handler = Mock()
    cache_handler.load.return_value = None

    connector = VPNConnector(
        session_holder=session_holder,
        settings_persistence=SettingsPersistence(cache_handler),
        usage_reporting=None,
        registry=registry,
    )

    settings = await connector.get_settings()

    assert settings.protocol == DEFAULT_FREE_PROTOCOL

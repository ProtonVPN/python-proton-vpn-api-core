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
from typing import Type
from unittest.mock import Mock, call, AsyncMock

import pytest

from proton.vpn.connection import states, events
from proton.vpn.connection.enum import KillSwitchSetting
from proton.vpn.connection.exceptions import ConcurrentConnectionsError
from proton.vpn.killswitch.interface.exceptions import KillSwitchPermissionError
from proton.vpn.core.settings.split_tunneling import SplitTunneling as SplitTunnelingSetting
from proton.vpn.split_tunneling.exceptions import SplitTunnelingError


def test_state_subclass_raises_exception_when_missing_state():
    class DummyState(states.State):
        pass

    with pytest.raises(TypeError):
        DummyState(states.StateContext())


def test_state_on_event_logs_warning_when_event_did_not_cause_state_transition(caplog):
    class DummyState(states.State):
        type = Mock()

        def _on_event(self, event: events.Event) -> states.State:
            return self

        async def _run_tasks(self):
            return None

    state = DummyState(states.StateContext())

    new_state = state.on_event(events.Up(events.EventContext(connection=Mock())))

    assert new_state is state
    warnings = [record for record in caplog.records if record.levelname == "WARNING"]
    assert len(warnings) == 1
    assert "state received unexpected event" in warnings[0].message


@pytest.mark.parametrize(
    "event_type, concurrent_connections_error_expected", [
        (event_type, event_type != events.Up) for event_type in events.EVENT_TYPES
    ]
)
def test_state_on_event_raises_concurrent_connections_error_when_multiple_connections_are_detected(
        event_type, concurrent_connections_error_expected
):
    """
    All state instance raise an exception if they receive an event carrying a connection that's not
    the same as the one the state instance already has on its context. The reason for this is that
    the current state should be receiving state updates from the same connection that led to this
    state.

    The exception to this rule is the Up event, since the goal of the Up event is to start a new
    connection.
    """
    # In this case, the concrete state instance doesn't matter, since this check is done in
    # the base State class.
    state = states.Connected(states.StateContext(connection=Mock()))
    event = event_type(events.EventContext(connection=Mock()))

    try:
        state.on_event(event)
        error_raised = False
    except ConcurrentConnectionsError:
        error_raised = True

    assert error_raised is concurrent_connections_error_expected


def assert_state_transition(
        state_type: Type[states.State],
        event_type: Type[events.Event],
        expected_next_state_type: Type[states.State]
):
    """Asserts that when calling the `on_event` method on an instance of `state_type` passing it
    an instance of `event_type` then the result is an instance of `expected_next_state_type`."""
    connection = Mock()
    state = state_type(states.StateContext(connection=connection))
    event = event_type(events.EventContext(connection=connection))

    next_state = state.on_event(event)

    assert isinstance(next_state, expected_next_state_type)

    if next_state is not state:
        # The new state should keep the event that led to it in its context.
        assert next_state.context.event is event


@pytest.mark.parametrize("state_type, event_type, expected_next_state_type", [
    (states.Disconnected, events.Up, states.Connecting),
    (states.Connecting, events.Connected, states.Connected),
    (states.Connected, events.Down, states.Disconnecting),
    (states.Disconnecting, events.Disconnected, states.Disconnected)
])
def test_happy_flow_state_transitions(state_type, event_type, expected_next_state_type):
    """
    {DISCONNECTED} --Up--> {CONNECTING} --Connected--> {CONNECTED}
    --Down--> {DISCONNECTING} --Disconnected--> {DISCONNECTED}
    """
    assert_state_transition(state_type, event_type, expected_next_state_type)


@pytest.mark.parametrize("event_type, expected_next_state_type", [
    (events.Up, states.Connecting),
    (events.Down, states.Disconnected),
    (events.Disconnected, states.Disconnected),
    (events.Connected, states. Disconnected),  # Invalid event.
    (events.UnexpectedError, states.Disconnected),  # Invalid event.
    (events.StateTaskFailed, states.Disconnected)  # Invalid event.
])
def test_disconnected_on_event_transitions(event_type, expected_next_state_type):
    assert_state_transition(states.Disconnected, event_type, expected_next_state_type)


@pytest.mark.parametrize("event_type, expected_next_state_type", [
    (events.Connected, states.Connected),
    (events.Down, states.Disconnecting),
    (events.UnexpectedError, states.Error),
    (events.StateTaskFailed, states.Error),
    (events.Up, states.Disconnecting),  # Reconnection.
    (events.Disconnected, states.Disconnected)
])
def test_connecting_on_event_transitions(event_type, expected_next_state_type):
    assert_state_transition(states.Connecting, event_type, expected_next_state_type)


@pytest.mark.parametrize("event_type, expected_next_state_type", [
    (events.Down, states.Disconnecting),
    (events.Up, states.Disconnecting),  # Reconnection.
    (events.UnexpectedError, states.Error),
    (events.StateTaskFailed, states.Error),
    (events.Disconnected, states.Disconnected),
    (events.Connected, states.Connected)
])
def test_connected_on_event_transitions(event_type, expected_next_state_type):
    assert_state_transition(states.Connected, event_type, expected_next_state_type)


@pytest.mark.parametrize("event_type, expected_next_state_type", [
    (events.Disconnected, states.Disconnected),
    (events.Up, states.Disconnecting),  # Reconnection.
    (events.Down, states.Disconnecting),
    (events.UnexpectedError, states.Disconnected),  # Errors events also signal VPN disconnection
    (events.StateTaskFailed, states.Error),  # Except when stopping the connection failed.
    (events.Connected, states.Disconnecting)  # Invalid event.
])
def test_disconnecting_on_event_transitions(event_type, expected_next_state_type):
    assert_state_transition(states.Disconnecting, event_type, expected_next_state_type)


def test_disconnecting_passes_the_pending_reconnection_to_disconnected():
    connection = Mock()
    reconnection = Mock()
    disconnecting = states.Disconnecting(
        states.StateContext(connection=connection, reconnection=reconnection)
    )

    disconnected = disconnecting.on_event(
        events.Disconnected(events.EventContext(connection=connection))
    )

    assert isinstance(disconnected, states.Disconnected)
    assert disconnected.context.reconnection is reconnection


@pytest.mark.parametrize("event_type, expected_next_state_type", [
    (events.Down, states.Disconnecting),  # The connection may still be up: it's stopped.
    (events.Up, states.Disconnecting),
    (events.UnexpectedError, states.Error),
    (events.StateTaskFailed, states.Error),  # Its own task failures: stays in the same state.
    (events.Connected, states.Connected),
    (events.Disconnected, states.Error)  # Invalid event.
])
def test_error_on_event_transitions(event_type, expected_next_state_type):
    assert_state_transition(states.Error, event_type, expected_next_state_type)


def test_error_goes_through_disconnecting_on_down_to_stop_the_connection():
    """
    The connection may still be up in Error (e.g. a task failed while connected), so Down
    leads to Disconnecting, which stops it, instead of straight to Disconnected.
    """
    connection = Mock()
    error_state = states.Error(states.StateContext(connection=connection))
    down = events.Down(events.EventContext(connection=connection))

    disconnecting = error_state.on_event(down)

    assert isinstance(disconnecting, states.Disconnecting)
    assert disconnecting.context.connection is connection
    assert disconnecting.context.reconnection is None
    assert disconnecting.context.event is down


@pytest.mark.parametrize("active_state_type", [
    states.Connecting, states.Connected, states.Disconnecting, states.Error
])
def test_reconnection_is_triggered_when_up_event_is_received_while_a_connection_is_active(
        active_state_type
):
    """
    A connection is active while in Connecting, Connected and Disconnecting
    states. When one of these states receives an Up event then a reconnection
    will be triggered. That means that, the current state will transition to
    Disconnecting state (to start disconnection) while keeping the new connection
    to be started (carried by the Up event) once the Disconnected state is reached.
    """
    active_state = active_state_type(states.StateContext(connection=Mock()))
    up = events.Up(events.EventContext(connection=Mock()))

    disconnecting = active_state.on_event(up)

    assert isinstance(disconnecting, states.Disconnecting)
    # The connection to disconnect from is the same we were connecting to.
    assert disconnecting.context.connection is active_state.context.connection
    # The connection that we want to reconnect to is the one carried by the up event.
    assert disconnecting.context.reconnection is up.context.connection


@pytest.mark.asyncio
async def test_disconnected_run_tasks_when_reconnection_is_not_requested_and_kill_switch_is_not_permanent():
    """
    When reconnection is not requested and the kill switch is not set to permanent,
    the disconnected state should run the following tasks:
     - Remove persisted connection parameters.
     - Disable kill switch.
     - Disable IPv6 leak protection.
    """
    context = Mock(spec=states.StateContext)
    context.reconnection = None  # Reconnection not requested
    context.kill_switch_setting = KillSwitchSetting.ON
    context.kill_switch.disable_ipv6_leak_protection = AsyncMock(return_value=None)
    context.kill_switch.disable = AsyncMock(return_value=None)
    context.connection.remove_persistence = AsyncMock(return_value=None)
    context.split_tunneling.clear_config = AsyncMock(return_value=None)

    disconnected = states.Disconnected(context=context)
    generated_event = await disconnected.run_tasks()

    assert context.method_calls == [
        call.connection.remove_persistence(),
        call.kill_switch.disable(),
        call.kill_switch.disable_ipv6_leak_protection(),
        call.split_tunneling.clear_config()
    ]

    assert generated_event is None


@pytest.mark.asyncio
async def test_disconnected_run_tasks_does_not_disable_the_kill_switch_when_set_to_permanent():
    """
    When the kill switch is not set to permanent, the disconnected state should
    **not** disable the kill switch.
    """
    context = AsyncMock()
    context.reconnection = None  # Reconnection not requested
    context.kill_switch_setting = KillSwitchSetting.PERMANENT
    context.connection.remove_persistence = AsyncMock(return_value=None)
    context.split_tunneling.clear_config = AsyncMock(return_value=None)

    disconnected = states.Disconnected(context=context)
    generated_event = await disconnected.run_tasks()

    assert context.method_calls == [
        call.connection.remove_persistence(),
        call.kill_switch.enable(permanent=True),
        call.split_tunneling.clear_config()
    ]

    assert generated_event is None


@pytest.mark.asyncio
@pytest.mark.parametrize("kill_switch_setting", [
    KillSwitchSetting.PERMANENT, KillSwitchSetting.ON, KillSwitchSetting.OFF
])
async def test_disconnected_run_tasks_when_reconnection_is_requested_and_should_return_up_event(
        kill_switch_setting
):
    """
    When reconnection **is** requested while on the disconnected state then:
     - No connection tasks should be performed. It's very important that
       IPv6 leak protection or the kill switch are **not** disabled.AsyncMock
     - An Up event should be returned with the new connection to be started.
    """
    context = AsyncMock()
    context.reconnection = Mock()
    context.kill_switch_setting = kill_switch_setting
    disconnected = states.Disconnected(context=context)

    generated_event = await disconnected.run_tasks()

    assert context.method_calls == [
        call.connection.remove_persistence(),
    ]
    assert isinstance(generated_event, events.Up)
    assert generated_event.context.connection is context.reconnection


@pytest.mark.asyncio
async def test_disconnected_run_tasks_when_there_is_no_connection():
    """
    When there is no current connection and reconnection was not requested,
    the disconnect state should run the following taks:
     - disable the kill switch
     - disable IPv6 leak protection.
     """
    context = AsyncMock()
    context.connection = None
    context.reconnection = None
    disconnected = states.Disconnected(context=context)

    generated_event = await disconnected.run_tasks()

    assert context.method_calls == [
        call.kill_switch.disable(),
        call.kill_switch.disable_ipv6_leak_protection(),
        call.split_tunneling.clear_config()
    ]
    assert generated_event is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "kill_switch_setting", [KillSwitchSetting.ON, KillSwitchSetting.PERMANENT, KillSwitchSetting.OFF]
)
async def test_connecting_run_tasks(kill_switch_setting):
    """
    The connecting state tasks are the following ones, in the specified order:

     1. Enable IPv6 leak protection.
     2. Enable kill switch if it's set to be enabled.
     3. Start the connection.

    It's very important that IPv6 leak protection (and kill switch) is enabled
    before starting the connection.
    """
    context = AsyncMock()
    context.kill_switch_setting = kill_switch_setting

    connecting = states.Connecting(context=context)

    generated_event = await connecting.run_tasks()
    assert generated_event is None  # No task failed.

    permanent_ks = kill_switch_setting == KillSwitchSetting.PERMANENT
    assert context.method_calls == [
        call.kill_switch.enable(context.connection.server, permanent=permanent_ks),
        call.connection.start()
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "kill_switch_setting", [KillSwitchSetting.ON, KillSwitchSetting.PERMANENT, KillSwitchSetting.OFF]
)
async def test_connected_run_tasks(kill_switch_setting):
    """The tasks to be run while on the connected state is to persist the connection parameters and
    enable kill switch if it's set to be enabled."""
    context = AsyncMock(name="context")
    context.kill_switch_setting = kill_switch_setting
    context.event.context.forwarded_port = None
    context.split_tunneling_setting = Mock(name="split_tunneling_setting")

    connected = states.Connected(context)

    generated_event = await connected.run_tasks()
    assert generated_event is None  # No task failed.

    if kill_switch_setting == KillSwitchSetting.ON:
        assert context.method_calls == [
            call.kill_switch.enable(permanent=False),
            call.connection.add_persistence()
        ]
    elif kill_switch_setting == KillSwitchSetting.PERMANENT:
        assert context.method_calls == [
            call.kill_switch.enable(permanent=True),
            call.connection.add_persistence()
        ]
    else:  # Kill switch OFF.
        assert context.method_calls == [
            call.kill_switch.enable_ipv6_leak_protection(),
            call.kill_switch.disable(),
            call.split_tunneling.set_config(context.split_tunneling_setting.get_config()),
            call.connection.add_persistence(),
        ]


@pytest.mark.asyncio
async def test_disconnecting_run_tasks_only_stops_connection_when_reconnection_is_not_requested():
    """On a regular disconnection, the kill switch is handled by the Disconnected state."""
    context = AsyncMock()
    context.reconnection = None
    disconnecting = states.Disconnecting(context=context)

    generated_event = await disconnecting.run_tasks()
    assert generated_event is None  # No task failed.

    assert context.method_calls == [call.connection.stop()]


@pytest.mark.asyncio
@pytest.mark.parametrize("kill_switch_setting, expected_permanent", [
    (KillSwitchSetting.PERMANENT, True),
    (KillSwitchSetting.ON, False),
    (KillSwitchSetting.OFF, False),
])
async def test_disconnecting_run_tasks_enables_kill_switch_before_stopping_connection_on_reconnection(
        kill_switch_setting, expected_permanent
):
    """The KS is enabled before stopping the connection, regardless of the KS setting."""
    context = AsyncMock()
    context.reconnection = Mock()
    context.kill_switch_setting = kill_switch_setting
    disconnecting = states.Disconnecting(context=context)

    generated_event = await disconnecting.run_tasks()
    assert generated_event is None  # No task failed.

    assert context.method_calls == [
        call.kill_switch.enable(permanent=expected_permanent),
        call.connection.stop()
    ]


@pytest.mark.asyncio
async def test_connected_run_tasks_swallows_split_tunneling_errors():
    connection = Mock()
    connection.add_persistence = AsyncMock()
    context = states.StateContext(connection=connection)
    context.kill_switch = AsyncMock()
    context.kill_switch_setting = KillSwitchSetting.OFF
    context.split_tunneling = AsyncMock()
    context.split_tunneling_setting = SplitTunnelingSetting.from_dict({"enabled": True})
    context.split_tunneling.set_config = AsyncMock(side_effect=SplitTunnelingError("forced error"))
    connected = states.Connected(context)

    generated_event = await connected.run_tasks()

    # The split tunneling exception shouldn't have bubbled up when applying ST config
    context.split_tunneling.set_config.assert_called_once()
    assert generated_event is None


@pytest.mark.asyncio
async def test_disconnected_run_tasks_swallows_split_tunneling_errors():
    context = states.StateContext(connection=None, reconnection=None)
    context.kill_switch = AsyncMock()
    context.kill_switch_setting = KillSwitchSetting.OFF
    context.split_tunneling = AsyncMock()
    context.split_tunneling_setting = SplitTunnelingSetting.from_dict({"enabled": True})
    context.split_tunneling.clear_config = AsyncMock(side_effect=SplitTunnelingError("forced error"))
    disconnected = states.Disconnected(context)

    generated_event = await disconnected.run_tasks()

    # The split tunneling exception shouldn't have bubbled up when clearing ST config
    context.split_tunneling.clear_config.assert_called_once()
    assert generated_event is None


@pytest.mark.asyncio
async def test_error_state_run_tasks_persists_connection():
    """The only task to be run while in the error state is to persist the connection."""
    connection = AsyncMock()
    error_state = states.Error(states.StateContext(connection=connection))

    generated_event = await error_state.run_tasks()
    assert generated_event is None  # No task failed.

    connection_calls = connection.method_calls
    assert len(connection_calls) == 1
    connection.add_persistence.assert_called_once()


def _context_with_failing_kill_switch(error: Exception) -> states.StateContext:
    connection = Mock()
    connection.start = AsyncMock()
    connection.add_persistence = AsyncMock()
    context = states.StateContext(connection=connection)
    # Instance attributes, to not leak into the StateContext class variables.
    context.kill_switch = AsyncMock()
    context.kill_switch.enable = AsyncMock(side_effect=error)
    context.kill_switch_setting = KillSwitchSetting.ON
    return context


@pytest.mark.asyncio
@pytest.mark.parametrize("state_type", [states.Connecting, states.Connected])
async def test_run_tasks_failure_transitions_to_error_state_carrying_the_original_exception(
        state_type, caplog
):
    """
    When a state task raises, run_tasks returns a StateTaskFailed event carrying
    the original exception, which makes the state machine transition to Error
    instead of staying stuck in the current state.
    """
    error = RuntimeError("kill switch failure")
    state = state_type(_context_with_failing_kill_switch(error))

    generated_event = await state.run_tasks()

    assert isinstance(generated_event, events.StateTaskFailed)
    assert generated_event.context.error is error
    assert generated_event.context.connection is state.context.connection

    new_state = state.on_event(generated_event)

    assert isinstance(new_state, states.Error)
    assert new_state.context.event is generated_event

    # The original exception is logged at error level, with its traceback.
    errors = [record for record in caplog.records if record.levelname == "ERROR"]
    assert len(errors) == 1
    assert errors[0].exc_info[1] is error


@pytest.mark.asyncio
async def test_error_state_task_failures_dont_lead_to_a_new_error_state():
    """
    A failure of the Error state's own tasks is returned as StateTaskFailed (so that it's
    reported), but the Error state stays as it is: a new Error state would run the same
    failing tasks again, over and over.
    """
    connection = AsyncMock()
    error = RuntimeError("persistence failure")
    connection.add_persistence = AsyncMock(side_effect=error)
    error_state = states.Error(states.StateContext(connection=connection))

    generated_event = await error_state.run_tasks()

    assert isinstance(generated_event, events.StateTaskFailed)
    assert generated_event.context.error is error
    assert error_state.on_event(generated_event) is error_state


@pytest.mark.asyncio
async def test_disconnecting_transitions_to_error_when_stopping_the_connection_fails():
    """
    The connection may still be up when stopping it failed, so Error is reached instead
    of Disconnected, which would tear down the kill switch. The pending reconnection,
    if any, is dropped.
    """
    connection = Mock()
    error = RuntimeError("stop failure")
    connection.stop = AsyncMock(side_effect=error)
    context = states.StateContext(connection=connection, reconnection=Mock())
    # Instance attributes, to not leak into the StateContext class variables.
    context.kill_switch = AsyncMock()
    context.kill_switch_setting = KillSwitchSetting.OFF
    disconnecting = states.Disconnecting(context)

    generated_event = await disconnecting.run_tasks()

    assert isinstance(generated_event, events.StateTaskFailed)
    assert generated_event.context.error is error

    new_state = disconnecting.on_event(generated_event)

    assert isinstance(new_state, states.Error)
    assert new_state.context.connection is connection
    assert new_state.context.reconnection is None
    assert new_state.context.event is generated_event


@pytest.mark.asyncio
async def test_disconnecting_transitions_to_error_when_enabling_the_kill_switch_for_a_reconnection_fails():
    """
    Since VPNLINUX-1955, Disconnecting enables the kill switch before stopping the
    connection when a reconnection is requested. If that fails, the connection is not
    stopped and Error is reached.
    """
    connection = Mock()
    connection.stop = AsyncMock()
    context = states.StateContext(connection=connection, reconnection=Mock())
    error = RuntimeError("kill switch failure")
    context.kill_switch = AsyncMock()
    context.kill_switch.enable = AsyncMock(side_effect=error)
    context.kill_switch_setting = KillSwitchSetting.OFF
    disconnecting = states.Disconnecting(context)

    generated_event = await disconnecting.run_tasks()

    connection.stop.assert_not_called()
    assert isinstance(generated_event, events.StateTaskFailed)
    assert generated_event.context.error is error
    assert isinstance(disconnecting.on_event(generated_event), states.Error)


@pytest.mark.asyncio
@pytest.mark.parametrize("state_type", [states.Connecting, states.Connected])
async def test_run_tasks_returns_kill_switch_permission_denied_when_the_kill_switch_is_owned_by_another_user(
        state_type
):
    """
    KillSwitchPermissionDenied is a StateTaskFailed, so it transitions like any other
    task failure, while letting clients react to it specifically.
    """
    error = KillSwitchPermissionError("owned by another user")
    state = state_type(_context_with_failing_kill_switch(error))

    generated_event = await state.run_tasks()

    assert isinstance(generated_event, events.KillSwitchPermissionDenied)
    assert isinstance(generated_event, events.StateTaskFailed)
    assert generated_event.context.error is error

    new_state = state.on_event(generated_event)

    assert isinstance(new_state, states.Error)
    assert new_state.context.event is generated_event


@pytest.mark.asyncio
async def test_disconnecting_transitions_to_error_on_kill_switch_permission_denied():
    connection = Mock()
    connection.stop = AsyncMock()
    context = states.StateContext(connection=connection, reconnection=Mock())
    error = KillSwitchPermissionError("owned by another user")
    context.kill_switch = AsyncMock()
    context.kill_switch.enable = AsyncMock(side_effect=error)
    context.kill_switch_setting = KillSwitchSetting.OFF
    disconnecting = states.Disconnecting(context)

    generated_event = await disconnecting.run_tasks()

    assert isinstance(generated_event, events.KillSwitchPermissionDenied)
    assert isinstance(disconnecting.on_event(generated_event), states.Error)

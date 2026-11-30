"""Steps of kill_switch_ownership.feature."""
import os
import time

from behave import given, then, when
from kill_switch_helpers import (
    kill_switch_tables,
    owner_uid,
    run_disable_script,
    try_to_connect,
    turn_on_kill_switch_as_root,
)

ROOT_UID = 0


def wait_until(condition, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > deadline:
            return False
        time.sleep(0.5)
    return True


@given("another user turned on the kill switch")
def step_another_user_turned_on(context):
    context.kill_switch_touched = True
    turn_on_kill_switch_as_root()
    assert owner_uid() == ROOT_UID


@when("I try to connect")
def step_try_to_connect(context):
    context.connection_state = try_to_connect()


@then("connecting fails because I do not own the kill switch")
def step_connecting_fails(context):
    from proton.vpn.connection import events, states

    state = context.connection_state
    assert isinstance(state, states.Error), f"{type(state).__name__}, not Error"
    assert isinstance(state.context.event, events.KillSwitchPermissionDenied), type(state.context.event).__name__


@then("connecting turns on my kill switch")
def step_connecting_turns_on_mine(context):
    from proton.vpn.connection import states

    state = context.connection_state
    assert isinstance(state, states.Connecting), f"{type(state).__name__}: {state.context.event!r}"
    assert owner_uid() == os.getuid()


@when("root runs the script that turns off the kill switch")
def step_root_runs_script(context):
    context.script_result = run_disable_script(as_root_user=True)
    assert context.script_result.returncode == 0, context.script_result.stderr


@when("I run the script that turns off the kill switch")
def step_i_run_script(context):
    context.script_result = run_disable_script(as_root_user=False)


@then("the script fails")
def step_script_fails(context):
    assert context.script_result.returncode != 0, context.script_result.stdout


@then("the kill switch is owned by another user")
def step_owned_by_another_user(context):
    assert owner_uid() == ROOT_UID, f"owner uid {owner_uid()}"
    assert kill_switch_tables(), "no kill switch tables"


@then("the kill switch is off")
def step_kill_switch_off(context):
    assert wait_until(lambda: not kill_switch_tables(), 30), f"still on: {kill_switch_tables()}"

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
import pytest

from proton.vpn.killswitch.disabler import (
    CommandResult, DisableOutcome, KillSwitchDisabler, run_command
)


class FakeRun:
    """Records the commands it's asked to run and returns a preset result."""
    def __init__(self, returncode=0, exception=None):
        self.commands = []
        self._returncode = returncode
        self._exception = exception

    async def __call__(self, command):
        self.commands.append(list(command))
        if self._exception:
            raise self._exception
        return CommandResult(self._returncode, b"out", b"err")


@pytest.mark.asyncio
async def test_disable_runs_the_disable_script_with_pkexec_by_absolute_path():
    run = FakeRun()

    await KillSwitchDisabler(run).disable()

    assert run.commands == [["/usr/bin/pkexec", "/usr/libexec/proton-vpn-disable-kill-switch"]]


@pytest.mark.asyncio
@pytest.mark.parametrize("returncode, expected_outcome", [
    (0, DisableOutcome.DISABLED),
    (126, DisableOutcome.NOT_AUTHORIZED),  # Authentication dialog dismissed.
    (127, DisableOutcome.NOT_AUTHORIZED),  # Not authorized.
    (1, DisableOutcome.FAILED),  # The script failed.
])
async def test_disable_returns_the_outcome_matching_the_exit_code(returncode, expected_outcome):
    assert await KillSwitchDisabler(FakeRun(returncode)).disable() == expected_outcome


@pytest.mark.asyncio
async def test_disable_returns_failed_when_the_command_cannot_run():
    run = FakeRun(exception=FileNotFoundError("/usr/bin/pkexec"))

    assert await KillSwitchDisabler(run).disable() == DisableOutcome.FAILED


@pytest.mark.asyncio
async def test_run_command_returns_the_exit_code_and_output():
    result = await run_command(["/bin/sh", "-c", "echo out; echo err >&2; exit 3"])

    assert result == CommandResult(3, b"out\n", b"err\n")

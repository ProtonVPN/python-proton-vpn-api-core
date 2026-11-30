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

Turns off a kill switch owned by another user, asking for an administrator password.

The kill switch is machine-wide and only the user who turned it on (or root) can change it
(KillSwitchPermissionError otherwise). This runs, through pkexec, the script shipped in
resources/ (proton-vpn-disable-kill-switch, i.e. `python3 -m proton.vpn.killswitch.disable`
as root). Its PolicyKit action, me.proton.vpn.kill-switch.disable, is tied to the script's
path and asks for an administrator password.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from enum import Enum, auto
from typing import Awaitable, Callable, Optional, Sequence

from proton.vpn import logging

logger = logging.getLogger(__name__)

# Absolute paths only: pkexec resolves a relative program name with the caller's PATH,
# before elevating.
PKEXEC_PATH = "/usr/bin/pkexec"
DISABLE_KILL_SWITCH_PATH = "/usr/libexec/proton-vpn-disable-kill-switch"
DISABLE_KILL_SWITCH_COMMAND = (PKEXEC_PATH, DISABLE_KILL_SWITCH_PATH)

# pkexec's own exit codes. Any other code is the script's: 0 done, 1 something failed.
PKEXEC_AUTH_DISMISSED = 126  # The user dismissed the authentication dialog.
PKEXEC_NOT_AUTHORIZED = 127  # Not authorized, or the authentication failed.


class DisableOutcome(Enum):
    """How an attempt to turn off the kill switch ended."""
    DISABLED = auto()
    NOT_AUTHORIZED = auto()  # Authentication dismissed, denied or failed: still on.
    FAILED = auto()  # The command couldn't run, or the script failed.


@dataclass
class CommandResult:
    """What running a command returned."""
    returncode: int
    stdout: bytes = b""
    stderr: bytes = b""


CommandRunner = Callable[[Sequence[str]], Awaitable[CommandResult]]


async def run_command(command: Sequence[str]) -> CommandResult:
    """Runs a command and waits for it, capturing its output."""
    # Only ever given DISABLE_KILL_SWITCH_COMMAND (absolute paths, no shell) or a test's own runner.
    process = await asyncio.create_subprocess_exec(  # nosemgrep: python.lang.security.audit.dangerous-asyncio-create-exec-audit.dangerous-asyncio-create-exec-audit # noqa: E501 # pylint: disable=line-too-long
        *command,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await process.communicate()
    return CommandResult(process.returncode, stdout, stderr)


class KillSwitchDisabler:  # pylint: disable=too-few-public-methods
    """
    Turns off the kill switch and IPv6 leak protection of every backend (the firewall one and
    NetworkManager's), whoever turned them on.

    Afterwards nobody owns the kill switch, so the next user to turn it on (e.g. by
    connecting) becomes its owner.
    """

    def __init__(self, run: Optional[CommandRunner] = None):
        """
        :param run: runs a command; `run_command` by default.
        """
        self._run = run or run_command

    async def disable(self) -> DisableOutcome:
        """
        Turns off the kill switch as root, asking for an administrator password.

        It never raises: errors running the command are a FAILED outcome.
        """
        logger.info("Turning off the kill switch as root.")
        try:
            result = await self._run(DISABLE_KILL_SWITCH_COMMAND)
        except Exception:  # pylint: disable=broad-except
            logger.exception("Couldn't run the command to turn off the kill switch.")
            return DisableOutcome.FAILED

        if result.returncode == 0:
            logger.info("Kill switch turned off.")
            return DisableOutcome.DISABLED

        if result.returncode in (PKEXEC_AUTH_DISMISSED, PKEXEC_NOT_AUTHORIZED):
            logger.info(
                "Kill switch not turned off: authentication dismissed or denied "
                f"(exit code {result.returncode})."
            )
            return DisableOutcome.NOT_AUTHORIZED

        logger.warning(
            f"Couldn't turn off the kill switch (exit code {result.returncode}).\n"
            f"stdout: {_decode(result.stdout)}\nstderr: {_decode(result.stderr)}"
        )
        return DisableOutcome.FAILED


def _decode(output: Optional[bytes]) -> str:
    return (output or b"").decode("utf-8", errors="replace")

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
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from proton.vpn.session.human_verification import BrowserHumanVerification


@dataclass
class LoginResult:  # pylint: disable=missing-class-docstring
    success: bool
    authenticated: bool
    twofa_required: bool
    # The API asks the user to complete a human verification in a browser: the one in
    # human_verification, or, when that is None, a new one, since the API rejected the last.
    human_verification_required: bool = False
    human_verification: Optional[BrowserHumanVerification] = None

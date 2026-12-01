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
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional
from urllib.parse import parse_qs, urlparse

from proton.session.exceptions import ProtonAPIError

HUMAN_VERIFICATION_REQUIRED_CODE = 9001
# A verification that wasn't completed, has expired or was already used.
INVALID_HUMAN_VERIFICATION_TOKEN_CODE = 12087


@dataclass(frozen=True)
class BrowserHumanVerification:
    """A human verification the user completes in a browser: a CAPTCHA, or a code sent to the
    account's recovery email or phone."""
    url: str
    token: str
    token_type: str

    @classmethod
    def from_error(
        cls: type[BrowserHumanVerification], error: ProtonAPIError
    ) -> Optional[BrowserHumanVerification]:
        """Returns the verification the API asks for, or None if the browser can't complete
        any of its methods."""
        details = (error.json_data or {}).get("Details") or {}
        url, token = details.get("WebUrl"), details.get("HumanVerificationToken")
        if not url or not token or urlparse(url).scheme != "https":
            return None

        methods = ",".join(parse_qs(urlparse(url).query).get("methods", [])).split(",")
        if "captcha" in methods:
            return cls(url, token, "captcha")
        # The app can't tell which recovery method the user completed, so it sends all of them.
        recovery = [method for method in ("ownership-email", "ownership-sms") if method in methods]
        return cls(url, token, ",".join(recovery)) if recovery else None


def is_human_verification_error(error: ProtonAPIError) -> bool:
    """Whether the API asks for a human verification, or rejects the completed one."""
    return (error.http_code == 422 and error.body_code == HUMAN_VERIFICATION_REQUIRED_CODE) \
        or error.body_code == INVALID_HUMAN_VERIFICATION_TOKEN_CODE

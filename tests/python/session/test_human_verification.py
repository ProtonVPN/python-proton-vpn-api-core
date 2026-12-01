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
from proton.session.exceptions import ProtonAPIHumanVerificationNeeded

from proton.vpn.session.human_verification import BrowserHumanVerification


def _error(**details):
    return ProtonAPIHumanVerificationNeeded(422, {}, {
        "Code": 9001, "Error": "Human verification required", "Details": details
    })


@pytest.mark.parametrize("methods", ["captcha", "captcha,email,sms", "ownership-email,captcha"])
def test_a_captcha_comes_first(methods):
    url = f"https://verify.proton.me/?methods={methods}&token=hv-token"

    verification = BrowserHumanVerification.from_error(
        _error(HumanVerificationToken="hv-token", WebUrl=url)
    )

    assert verification == BrowserHumanVerification(url, "hv-token", "captcha")


@pytest.mark.parametrize("methods, token_type", [
    ("ownership-email", "ownership-email"),
    ("ownership-sms", "ownership-sms"),
    ("ownership-sms,ownership-email", "ownership-email,ownership-sms"),
    ("ownership-email%2Cownership-sms", "ownership-email,ownership-sms"),
])
def test_without_a_captcha_it_sends_back_the_recovery_methods(methods, token_type):
    url = f"https://verify.proton.me/?methods={methods}&token=hv-token"

    verification = BrowserHumanVerification.from_error(
        _error(HumanVerificationToken="hv-token", WebUrl=url)
    )

    assert verification == BrowserHumanVerification(url, "hv-token", token_type)


@pytest.mark.parametrize("url", [
    "https://verify.proton.me/?methods=email,sms&token=hv-token",
    "https://verify.proton.me/?methods=&token=hv-token",
    "http://verify.proton.me/?methods=captcha&token=hv-token",
    None,
])
def test_none_when_the_browser_cant_complete_it(url):
    assert BrowserHumanVerification.from_error(
        _error(HumanVerificationToken="hv-token", WebUrl=url)
    ) is None


def test_none_without_a_token_or_details():
    assert BrowserHumanVerification.from_error(
        _error(WebUrl="https://verify.proton.me/?methods=captcha")
    ) is None
    assert BrowserHumanVerification.from_error(
        ProtonAPIHumanVerificationNeeded(422, {}, {"Code": 9001, "Error": "Human verification required"})
    ) is None

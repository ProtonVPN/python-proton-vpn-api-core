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
import asyncio
import logging
import tempfile
from os.path import basename
from unittest.mock import AsyncMock, patch, Mock, PropertyMock, call

import pytest
from proton.session import Session
from proton.session.exceptions import ProtonAPIError, ProtonAPINotReachable
from proton.session.transports import TransportFactory

from proton.vpn.session import VPNSession
from proton.vpn.session.exceptions import AppVersionNotSupportedError
from proton.vpn.session.session import _client_headers
from proton.vpn.session.human_verification import BrowserHumanVerification
from proton.vpn.session.dataclasses import BugReportForm
from proton.vpn.session.dataclasses.notifications.nps_survey_response import NPSSurveyResponse

MOCK_ISP = "Proton ISP"
MOCK_COUNTRY = "Middle Earth"
MOCK_TIMEZONE = "Europe/Zurich"


def create_mock_vpn_account(is_location_expired: bool = False):
    vpn_account = Mock
    vpn_account.location = Mock()
    vpn_account.location.ISP = MOCK_ISP
    vpn_account.location.Country = MOCK_COUNTRY
    vpn_account.location.is_expired = is_location_expired
    return vpn_account


@pytest.mark.asyncio
async def test_submit_report():
    s = VPNSession()
    s._vpn_account = create_mock_vpn_account()
    attachments = []

    with tempfile.NamedTemporaryFile(mode="rb") as attachment1, tempfile.NamedTemporaryFile(mode="rb") as attachment2:
        attachments.append(attachment1)
        attachments.append(attachment2)

        bug_report = BugReportForm(
            username="test_user",
            email="email@pm.me",
            title="This is a title example",
            description="This is a description example",
            client_version="1.0.0",
            client="Example",
            attachments=attachments
        )

        with patch.object(s, "async_api_request") as patched_async_api_request:
            await s.submit_bug_report(bug_report)

            patched_async_api_request.assert_called_once()
            api_request_kwargs = patched_async_api_request.call_args.kwargs

        assert api_request_kwargs["endpoint"] == s.BUG_REPORT_ENDPOINT

        submitted_data = api_request_kwargs["data"]

        assert len(submitted_data.fields) == 13

        form_field = submitted_data.fields[0]
        assert form_field.name == "OS"
        assert form_field.value == bug_report.os

        form_field = submitted_data.fields[1]
        assert form_field.name == "OSVersion"
        assert form_field.value == bug_report.os_version

        form_field = submitted_data.fields[2]
        assert form_field.name == "Client"
        assert form_field.value == bug_report.client

        form_field = submitted_data.fields[3]
        assert form_field.name == "ClientVersion"
        assert form_field.value == bug_report.client_version

        form_field = submitted_data.fields[4]
        assert form_field.name == "ClientType"
        assert form_field.value == bug_report.client_type

        form_field = submitted_data.fields[5]
        assert form_field.name == "Title"
        assert form_field.value == bug_report.title

        form_field = submitted_data.fields[6]
        assert form_field.name == "Description"
        assert form_field.value == bug_report.description

        form_field = submitted_data.fields[7]
        assert form_field.name == "Username"
        assert form_field.value == bug_report.username

        form_field = submitted_data.fields[8]
        assert form_field.name == "Email"
        assert form_field.value == bug_report.email

        form_field = submitted_data.fields[9]
        assert form_field.name == "ISP"
        assert form_field.value == MOCK_ISP

        form_field = submitted_data.fields[10]
        assert form_field.name == "Country"
        assert form_field.value == MOCK_COUNTRY

        form_field = submitted_data.fields[11]
        assert form_field.name == "Attachment-0"
        assert form_field.value == bug_report.attachments[0]
        assert form_field.filename == basename(form_field.value.name)

        form_field = submitted_data.fields[12]
        assert form_field.name == "Attachment-1"
        assert form_field.value == bug_report.attachments[1]
        assert form_field.filename == basename(form_field.value.name)


# ---------------------------------------------------------------------------
# submit_nps_response
# ---------------------------------------------------------------------------

@pytest.fixture
def mock_transport():
    transport = Mock()
    transport.async_api_request = AsyncMock(return_value={"Code": 1000})
    return transport


@pytest.fixture
def nps_session(mock_transport):
    s = VPNSession()
    s.transport_factory = TransportFactory(lambda _: mock_transport)
    s._vpn_account = create_mock_vpn_account()
    return s


@pytest.mark.asyncio
async def test_submit_nps_response_submit_uses_submit_endpoint(nps_session, mock_transport):
    response = NPSSurveyResponse(
        user_score=9,
        user_comments="Great service",
        response_type=NPSSurveyResponse.ResponseType.SUBMIT,
    )
    await nps_session.submit_nps_response(response)

    endpoint = mock_transport.async_api_request.call_args.args[0]
    assert endpoint == VPNSession.NPS_SURVEY_SUBMIT_ENDPOINT


# ---------------------------------------------------------------------------
# location translations kept in sync with the server list
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_fetch_location_names_stores_and_returns_the_new_translations():
    s = VPNSession()
    translations = Mock()
    s._fetcher = Mock()
    s._fetcher.fetch_location_names = AsyncMock(return_value=translations)

    result = await s.fetch_location_names()

    s._fetcher.fetch_location_names.assert_awaited_once_with()
    assert result is translations
    assert s.location_names is translations




@pytest.mark.asyncio
async def test_fetch_server_list_applies_current_translations_to_new_list():
    s = VPNSession()
    translations = Mock()
    s._location_names = translations
    s._feature_flags = Mock()  # used by the endpoint-version lookup
    new_server_list = Mock()
    s._fetcher = Mock()
    s._fetcher.fetch_server_list = AsyncMock(return_value=new_server_list)

    await s.fetch_server_list()

    new_server_list.set_location_translations.assert_called_once_with(translations)


@pytest.mark.asyncio
async def test_submit_nps_response_submit_sends_score_and_comment(nps_session, mock_transport):
    response = NPSSurveyResponse(
        user_score=8,
        user_comments="Very good",
        response_type=NPSSurveyResponse.ResponseType.SUBMIT,
    )
    await nps_session.submit_nps_response(response)

    jsondata = mock_transport.async_api_request.call_args.args[1]
    assert jsondata["Score"] == 8
    assert jsondata["Comment"] == "Very good"


@pytest.mark.asyncio
async def test_submit_nps_response_dismiss_uses_dismiss_endpoint(nps_session, mock_transport):
    response = NPSSurveyResponse(user_score=0, user_comments="")
    await nps_session.submit_nps_response(response)

    endpoint = mock_transport.async_api_request.call_args.args[0]
    assert endpoint == VPNSession.NPS_SURVEY_DISMISS_ENDPOINT


@pytest.mark.asyncio
async def test_submit_nps_response_dismiss_sends_empty_data(nps_session, mock_transport):
    response = NPSSurveyResponse(user_score=0, user_comments="")
    await nps_session.submit_nps_response(response)

    jsondata = mock_transport.async_api_request.call_args.args[1]
    assert jsondata == {}


@pytest.mark.asyncio
async def test_submit_nps_response_includes_country_header(nps_session, mock_transport):
    response = NPSSurveyResponse(user_score=5, user_comments="OK")
    await nps_session.submit_nps_response(response)

    additional_headers = mock_transport.async_api_request.call_args.args[3]
    assert additional_headers["x-pm-country"] == MOCK_COUNTRY


@pytest.mark.asyncio
async def test_submit_nps_response_uses_post_method(nps_session, mock_transport):
    response = NPSSurveyResponse()
    await nps_session.submit_nps_response(response)

    method = mock_transport.async_api_request.call_args.args[4]
    assert method == "post"


# ---------------------------------------------------------------------------
# x-pm-locale and x-pm-timezone headers
# ---------------------------------------------------------------------------

def test_client_headers_sends_the_locale_as_a_language_tag():
    """The session holds a catalog locale ("fr_FR"), the header wants a tag."""
    assert _client_headers("fr_FR", MOCK_TIMEZONE) == {
        "x-pm-locale": "fr-FR",
        "x-pm-timezone": MOCK_TIMEZONE,
    }


def test_client_headers_omits_the_values_that_could_not_be_resolved():
    assert _client_headers(None, None) == {}


@pytest.fixture
def build_session(mock_transport):
    """Builds a session with an injected locale and timezone, so that these tests
    don't depend on the environment of the machine running them."""
    def build(locale=None, timezone=None):
        session = VPNSession(locale=locale, timezone=timezone)
        session.transport_factory = TransportFactory(lambda _: mock_transport)
        session._vpn_account = create_mock_vpn_account()
        return session
    return build


@pytest.mark.asyncio
async def test_api_request_accepts_the_positional_arguments_of_the_base_session(
    build_session, mock_transport
):
    """The base Session takes jsondata, data and additional_headers positionally,
    so the override must keep accepting them that way."""
    session = build_session(locale="fr_FR", timezone=MOCK_TIMEZONE)

    await session.async_api_request("/foo", None, None, {"x-pm-country": MOCK_COUNTRY})

    additional_headers = mock_transport.async_api_request.call_args.args[3]
    assert additional_headers == {
        "x-pm-country": MOCK_COUNTRY,
        "x-pm-locale": "fr-FR",
        "x-pm-timezone": MOCK_TIMEZONE,
    }


@pytest.mark.asyncio
async def test_api_request_lets_the_caller_win_on_a_conflicting_header(
    build_session, mock_transport
):
    session = build_session(locale="fr_FR", timezone=MOCK_TIMEZONE)

    await session.async_api_request("/foo", None, None, {"x-pm-locale": "de-DE"})

    assert mock_transport.async_api_request.call_args.args[3]["x-pm-locale"] == "de-DE"


@pytest.mark.asyncio
async def test_api_request_omits_the_headers_that_could_not_be_resolved(
    build_session, mock_transport
):
    session = build_session(locale=None, timezone=None)

    await session.submit_nps_response(NPSSurveyResponse())

    additional_headers = mock_transport.async_api_request.call_args.args[3]
    assert "x-pm-locale" not in additional_headers
    assert "x-pm-timezone" not in additional_headers


def test_session_logs_the_headers_once_when_it_is_created(caplog):
    """QA verifies this feature from the client logs. Logged at creation so that
    the auth requests, which never reach async_api_request, are covered too."""
    with caplog.at_level(logging.INFO):
        VPNSession(locale="fr_FR", timezone=MOCK_TIMEZONE)

    assert f"x-pm-locale: fr-FR, x-pm-timezone: {MOCK_TIMEZONE}" in caplog.text


def test_session_logs_the_headers_it_could_not_resolve_as_omitted(caplog):
    with caplog.at_level(logging.INFO):
        VPNSession()

    assert "x-pm-locale: omitted, x-pm-timezone: omitted" in caplog.text


@pytest.mark.asyncio
async def test_api_request_logs_the_endpoint(build_session, caplog):
    session = build_session(locale="fr_FR", timezone=MOCK_TIMEZONE)

    with caplog.at_level(logging.INFO):
        await session.submit_nps_response(NPSSurveyResponse())

    assert VPNSession.NPS_SURVEY_DISMISS_ENDPOINT in caplog.text


# ---------------------------------------------------------------------------
# The three auth requests that never reach async_api_request
# ---------------------------------------------------------------------------

class RecordingAuthSession(VPNSession):
    """Records the headers the base Session is handed, without reaching a transport.

    The auth requests are made by proton-core below async_api_request, so the
    only thing worth asserting here is what VPNSession passes down to it.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.received_headers = None

    async def async_authenticate(  # pylint: disable=too-many-arguments
            self, username, password, client_secret=None,
            no_condition_check=False, additional_headers=None
    ):
        self.received_headers = additional_headers
        return False

    async def async_validate_2fa_code(self, code, no_condition_check=False,
                                      additional_headers=None):
        self.received_headers = additional_headers
        return False

    async def async_validate_2fa_fido2(self, fido2_assertion, no_condition_check=False,
                                       additional_headers=None):
        self.received_headers = additional_headers
        return False


EXPECTED_AUTH_HEADERS = {"x-pm-locale": "fr-FR", "x-pm-timezone": MOCK_TIMEZONE}


@pytest.fixture
def auth_session():
    session = RecordingAuthSession(locale="fr_FR", timezone=MOCK_TIMEZONE)
    # provide_2fa_fido2 refuses to run without a FIDO2 library, which CI has no
    # reason to install. These tests are about the headers, not about key support.
    session._u2f_keys = Mock()
    return session


@pytest.mark.asyncio
async def test_login_sends_the_client_headers(auth_session):
    await auth_session.login("username", "password")

    assert auth_session.received_headers == EXPECTED_AUTH_HEADERS


CAPTCHA = BrowserHumanVerification("https://verify.proton.me/?methods=captcha", "hv-token", "captcha")
HUMAN_VERIFICATION_HEADERS = {
    "x-pm-human-verification-token": "hv-token",
    "x-pm-human-verification-token-type": "captcha",
}


@pytest.mark.asyncio
async def test_login_with_a_human_verification_sends_its_token_with_the_client_headers(
        auth_session
):
    await auth_session.login("username", "password", human_verification=CAPTCHA)

    assert auth_session.received_headers == {**EXPECTED_AUTH_HEADERS, **HUMAN_VERIFICATION_HEADERS}


def _human_verification_error(methods, http_code=422, body_code=9001):
    return ProtonAPIError(http_code, {}, {
        "Code": body_code,
        "Error": "Human verification required",
        "Details": {
            "HumanVerificationToken": "hv-token",
            "WebUrl": f"https://verify.proton.me/?methods={methods}",
        },
    })


@pytest.mark.asyncio
async def test_login_returns_the_human_verification_the_api_asks_for(auth_session):
    auth_session.async_authenticate = AsyncMock(side_effect=_human_verification_error("captcha"))

    result = await auth_session.login("username", "password")

    assert not result.success
    assert not result.authenticated
    assert result.human_verification_required
    assert result.human_verification == BrowserHumanVerification(
        "https://verify.proton.me/?methods=captcha", "hv-token", "captcha"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("http_code", [400, 422])
async def test_login_returns_no_verification_when_the_api_rejects_the_completed_one(
        auth_session, http_code
):
    auth_session.async_authenticate = AsyncMock(side_effect=ProtonAPIError(
        http_code, {}, {"Code": 12087, "Error": "Invalid verification token"}
    ))

    result = await auth_session.login("username", "password", human_verification=CAPTCHA)

    assert result.human_verification_required
    assert result.human_verification is None


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [
    _human_verification_error("email"),
    ProtonAPIError(422, {}, {"Code": 8002, "Error": "Incorrect login credentials"}),
])
async def test_login_raises_errors_it_cannot_turn_into_a_verification(auth_session, error):
    auth_session.async_authenticate = AsyncMock(side_effect=error)

    with pytest.raises(ProtonAPIError) as raised:
        await auth_session.login("username", "password")

    assert raised.value is error


@pytest.mark.asyncio
async def test_login_when_signed_in_sends_nothing(auth_session):
    with patch.object(VPNSession, "logged_in", new_callable=PropertyMock, return_value=True), \
            patch("proton.session.api.Session.async_api_request", new_callable=AsyncMock) as request:
        result = await auth_session.login("username", "password", human_verification=CAPTCHA)

    assert result.success
    assert auth_session.received_headers is None
    request.assert_not_awaited()


VERIFY = BrowserHumanVerification(
    "https://verify.proton.me/?methods=ownership-email", "hv-token", "ownership-email"
)


@pytest.mark.asyncio
async def test_provide_human_verification_releases_the_held_session_with_its_token(auth_session):
    with patch("proton.session.api.Session.async_api_request", new_callable=AsyncMock) as request:
        result = await auth_session.provide_human_verification(VERIFY)

    assert result.success
    assert result.authenticated
    endpoint, _jsondata, _data, headers, *_ = request.await_args.args
    assert endpoint == "/vpn/v2"
    assert headers == {
        **EXPECTED_AUTH_HEADERS,
        "x-pm-human-verification-token": "hv-token",
        "x-pm-human-verification-token-type": "ownership-email",
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("error, human_verification", [
    (ProtonAPIError(400, {}, {"Code": 12087, "Error": "Invalid verification token"}), None),
    (
        _human_verification_error("ownership-email%2Cownership-sms"),
        BrowserHumanVerification(
            "https://verify.proton.me/?methods=ownership-email%2Cownership-sms",
            "hv-token", "ownership-email,ownership-sms",
        ),
    ),
])
async def test_provide_human_verification_returns_what_the_api_still_asks_for(
        auth_session, error, human_verification
):
    with patch("proton.session.api.Session.async_api_request", new_callable=AsyncMock,
               side_effect=error):
        result = await auth_session.provide_human_verification(VERIFY)

    assert not result.success
    assert result.authenticated
    assert result.human_verification_required
    assert result.human_verification == human_verification


@pytest.mark.asyncio
async def test_provide_human_verification_raises_other_errors(auth_session):
    error = ProtonAPIError(500, {}, {"Code": 2500, "Error": "Internal error"})
    with patch("proton.session.api.Session.async_api_request", new_callable=AsyncMock,
               side_effect=error), \
            pytest.raises(ProtonAPIError) as raised:
        await auth_session.provide_human_verification(VERIFY)

    assert raised.value is error


@pytest.mark.asyncio
async def test_2fa_after_a_human_verification_login_does_not_send_the_token(auth_session):
    await auth_session.login("username", "password", human_verification=CAPTCHA)
    await auth_session.provide_2fa_code("123456")

    assert auth_session.received_headers == EXPECTED_AUTH_HEADERS


@pytest.mark.asyncio
async def test_provide_2fa_code_sends_the_client_headers(auth_session):
    await auth_session.provide_2fa_code("123456")

    assert auth_session.received_headers == EXPECTED_AUTH_HEADERS


@pytest.mark.asyncio
async def test_provide_2fa_fido2_sends_the_client_headers(auth_session):
    await auth_session.provide_2fa_fido2(Mock())

    assert auth_session.received_headers == EXPECTED_AUTH_HEADERS

@pytest.mark.asyncio
async def test_loads_are_not_recalculated_when_location_is_still_valid(build_session):
    session = build_session()
    session._vpn_account = create_mock_vpn_account(is_location_expired=False)
    session._fetcher = Mock()
    session._fetcher.fetch_location = AsyncMock()

    await session.update_and_set_location_if_necessary()

    session._fetcher.fetch_location.assert_not_awaited()

@pytest.mark.asyncio
async def test_on_location_change_loads_are_recalculated_and_the_callback_is_notified(build_session):
    session = build_session()
    session._vpn_account = create_mock_vpn_account(is_location_expired=True)
    fresh_list = Mock()
    session.server_loads_updated_callback = Mock()

    session._fetcher = Mock()
    new_location = Mock(name="new-location")
    session._fetcher.fetch_location = AsyncMock(return_value=new_location)
    session._fetcher.refresh_server_loads_from_cached_status = Mock(return_value=fresh_list)

    await session.update_and_set_location_if_necessary()

    assert session._vpn_account.location is new_location
    assert session._server_list is fresh_list
    session.server_loads_updated_callback.assert_called_once()


# ---------------------------------------------------------------------------
# App version no longer supported by the API
# ---------------------------------------------------------------------------

def api_error(http_code=422, body_code=5003) -> ProtonAPIError:
    return ProtonAPIError(http_code, {}, {
        "Code": body_code,
        "Error": "This version of the app is no longer supported, "
                 "please update to continue using the app",
    })


@pytest.mark.parametrize("body_code", [5002, 5003])
@pytest.mark.asyncio
async def test_api_request_raises_app_version_not_supported_error(
    build_session, mock_transport, body_code
):
    mock_transport.async_api_request.side_effect = api_error(422, body_code)
    session = build_session()

    with pytest.raises(AppVersionNotSupportedError) as error:
        await session.async_api_request("/foo")

    # Still a ProtonAPIError, so the code handling those keeps working.
    assert isinstance(error.value, ProtonAPIError)
    assert error.value.error == api_error(422, body_code).error


@pytest.mark.parametrize("body_code", [5002, 5003])
@pytest.mark.asyncio
async def test_api_request_clears_the_session_when_the_app_version_is_not_supported(
    mock_transport, body_code
):
    session = logged_in_session(mock_transport)
    mock_transport.async_api_request.side_effect = api_error(422, body_code)
    keyring = Mock()  # Stands in for ProtonSSO, which stores the session in the keyring.
    session.register_persistence_observer(keyring)

    with pytest.raises(AppVersionNotSupportedError):
        await session.async_api_request("/foo")

    assert not session.authenticated
    # Empty session data makes ProtonSSO delete the session from the keyring.
    assert keyring.mock_calls[-1] == call._release_session_lock("username", {})


@pytest.mark.asyncio
async def test_api_request_keeps_the_session_on_other_api_errors(mock_transport):
    session = logged_in_session(mock_transport)
    mock_transport.async_api_request.side_effect = api_error(422, 2001)

    with pytest.raises(ProtonAPIError):
        await session.async_api_request("/foo")

    assert session.authenticated


@pytest.mark.asyncio
async def test_api_request_does_not_lock_the_session_to_clear_it_with_no_condition_check(
    mock_transport
):
    """The caller already holds the session lock: taking it again would block,
    as ProtonSSO's lock is a blocking file lock."""
    session = logged_in_session(mock_transport)
    mock_transport.async_api_request.side_effect = api_error()
    keyring = Mock()
    session.register_persistence_observer(keyring)

    with pytest.raises(AppVersionNotSupportedError):
        await session.async_api_request("/foo", no_condition_check=True)

    assert not session.authenticated
    keyring._acquire_session_lock.assert_not_called()


@pytest.mark.asyncio
async def test_api_request_waits_for_the_session_lock_before_clearing_the_session(
    mock_transport
):
    """E.g. a token refresh takes the session lock while the request is in
    flight: clearing the session waits for it instead of blocking on it."""
    session = logged_in_session(mock_transport)
    keyring = Mock()
    session.register_persistence_observer(keyring)

    async def lock_the_session_and_reject_the_app_version(*_args, **_kwargs):
        session._requests_lock()  # The token refresh starts.
        raise api_error()
    mock_transport.async_api_request.side_effect = lock_the_session_and_reject_the_app_version

    request = asyncio.create_task(session.async_api_request("/foo"))
    for _ in range(5):
        await asyncio.sleep(0)

    assert not request.done()
    assert keyring._acquire_session_lock.call_count == 1

    session._requests_unlock()  # The token refresh ends.
    with pytest.raises(AppVersionNotSupportedError):
        await request

    assert not session.authenticated
    assert keyring._acquire_session_lock.call_count == 2


@pytest.mark.parametrize("http_code,body_code", [(422, 2001), (400, 5003)])
@pytest.mark.asyncio
async def test_api_request_raises_other_api_errors_unchanged(
    build_session, mock_transport, http_code, body_code
):
    mock_transport.async_api_request.side_effect = api_error(http_code, body_code)
    session = build_session()

    with pytest.raises(ProtonAPIError) as error:
        await session.async_api_request("/foo")

    assert not isinstance(error.value, AppVersionNotSupportedError)


def logged_in_session(mock_transport) -> VPNSession:
    session = VPNSession()
    # Session.__setstate__ only, to restore a logged-in session without
    # VPNSession loading the VPN data caches from disk.
    Session.__setstate__(session, {
        "UID": "uid", "AccessToken": "access-token", "RefreshToken": "refresh-token",
        "AccountName": "username",
    })
    session.transport_factory = TransportFactory(lambda _: mock_transport)
    return session


@pytest.mark.parametrize("error", [
    api_error(422, 5003),
    api_error(400, 2001),
    ProtonAPINotReachable("Network unreachable"),
    RuntimeError("Unexpected error"),
])
@pytest.mark.asyncio
async def test_logout_logs_the_error_and_clears_the_session_locally_when_the_request_fails(
    mock_transport, error, caplog
):
    session = logged_in_session(mock_transport)
    mock_transport.async_api_request.side_effect = error
    keyring = Mock()  # Stands in for ProtonSSO, which stores the session in the keyring.
    session.register_persistence_observer(keyring)

    assert await session.logout() is True

    assert not session.authenticated
    assert session._vpn_account is None
    # Empty session data makes ProtonSSO delete the session from the keyring.
    assert keyring.mock_calls[-1] == call._release_session_lock("username", {})
    assert "Logout request failed" in caplog.text
    assert str(error) in caplog.text

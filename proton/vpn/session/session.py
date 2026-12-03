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
from os.path import basename
from threading import Event
from typing import Optional, Callable

from proton.session import Session, FormData, FormField
from proton.session.api import Fido2Assertion, Fido2AssertionParameters

from proton.vpn import logging
from proton.vpn.session.account import VPNAccount
from proton.vpn.session.fetcher import (VPNSessionFetcher, EndpointVersion)
from proton.vpn.session.client_config import ClientConfig
from proton.vpn.session.credentials import VPNSecrets
from proton.vpn.session.dataclasses import \
    BugReportForm, \
    LoginResult, \
    NPSSurveyResponse, \
    VPNCertificate, \
    VPNLocation, \
    VPNSettings
from proton.session.exceptions import ProtonAPIError, ProtonAPINotReachable
from proton.vpn.session.exceptions import (
    AppVersionNotSupportedError, VPNAccountDecodeError, ServerListDecodeError
)
from proton.vpn.session.human_verification import (
    BrowserHumanVerification, INVALID_HUMAN_VERIFICATION_TOKEN_CODE, is_human_verification_error
)
from proton.vpn.session.servers.logicals import ServerList
from proton.vpn.session.location_names_fetcher import LocationTranslations
from proton.vpn.session.feature_flags_fetcher import FeatureFlags
from proton.vpn.session.notifications_fetcher import Notifications
from proton.vpn.session.u2f_interaction import UserInteraction

logger = logging.getLogger(__name__)

BINARY_SERVER_STATUS = "BinaryServerStatus"
LOCALE_HEADER = "x-pm-locale"
TIMEZONE_HEADER = "x-pm-timezone"
HUMAN_VERIFICATION_TOKEN_HEADER = (
    "x-pm-human-verification-token"  # nosec B105 # nosemgrep: gitlab.bandit.B105
)
HUMAN_VERIFICATION_TOKEN_TYPE_HEADER = f"{HUMAN_VERIFICATION_TOKEN_HEADER}-type"


def human_verification_result(error: ProtonAPIError, authenticated: bool) -> Optional[LoginResult]:
    """
    The login result for an API error asking for a human verification, or rejecting the completed
    one. None for any other error, and when the browser can't complete the verification asked for.
    """
    if not is_human_verification_error(error):
        return None

    verification = None
    if error.body_code != INVALID_HUMAN_VERIFICATION_TOKEN_CODE:
        verification = BrowserHumanVerification.from_error(error)
        if not verification:
            return None

    return LoginResult(
        success=False, authenticated=authenticated, twofa_required=False,
        human_verification_required=True, human_verification=verification
    )


def _human_verification_headers(human_verification: Optional[BrowserHumanVerification]) -> dict:
    if not human_verification:
        return {}
    return {
        HUMAN_VERIFICATION_TOKEN_HEADER: human_verification.token,
        HUMAN_VERIFICATION_TOKEN_TYPE_HEADER: human_verification.token_type,
    }


def _client_headers(locale: Optional[str], timezone: Optional[str]) -> dict:
    """The headers describing this client.

    Carried by requests that go through async_api_request, and by the auth requests
    those headers are passed to. Each header is omitted when its value can't be resolved.
    """
    # The locale is a catalog locale (e.g. "fr_FR"), sent in tag form ("fr-FR").
    return {
        **({LOCALE_HEADER: locale.replace("_", "-")} if locale else {}),
        **({TIMEZONE_HEADER: timezone} if timezone else {}),
    }


# pylint: disable=too-many-public-methods,too-many-instance-attributes
class VPNSession(Session):
    """
    Augmented Session that provides helpers to a persistent offline keyring
    access to user account information available from the PROTON VPN REST API.

    Usage example:

    .. code-block::

        from proton.vpn.session import VPNSession
        from proton.sso import ProtonSSO

        sso = ProtonSSO()
        session=sso.get_session(username, override_class=VPNSession)

        session.authenticate('USERNAME','PASSWORD')

        if session.authenticated:
            pubkey_credentials = session.vpn_account.vpn_credentials.pubkey_credentials
            wireguard_private_key = pubkey_credentials.wg_private_key
            api_pem_certificate = pubkey_credentials.certificate_pem

    """

    BUG_REPORT_ENDPOINT = "/core/v4/reports/bug"

    NPS_SURVEY_SUBMIT_ENDPOINT = "/vpn/v1/nps/submit"
    NPS_SURVEY_DISMISS_ENDPOINT = "/vpn/v1/nps/dismiss"

    def __init__(
            self, *args,
            fetcher: Optional[VPNSessionFetcher] = None,
            vpn_account: Optional[VPNAccount] = None,
            server_list: Optional[ServerList] = None,
            client_config: Optional[ClientConfig] = None,
            feature_flags: Optional[FeatureFlags] = None,
            notifications: Optional[Notifications] = None,
            location_names: Optional[LocationTranslations] = None,
            locale: Optional[str] = None,
            timezone: Optional[str] = None,
            **kwargs
    ):  # pylint: disable=too-many-arguments
        self._fetcher = fetcher or VPNSessionFetcher(session=self)

        try:
            # pylint: disable=import-outside-toplevel
            from proton.vpn.session.u2f import U2FKeys
            self._u2f_keys = U2FKeys()
        except ImportError as error:
            self._u2f_keys = None
            logger.warning(error)

        self._vpn_account = vpn_account
        self._server_list = server_list
        self._client_config = client_config
        self._feature_flags = feature_flags
        self._notifications = notifications
        self._location_names = location_names
        self._locale = locale
        self._client_headers = _client_headers(locale, timezone)
        self.server_loads_updated_callback: Optional[Callable] = None
        super().__init__(*args, **kwargs)

        # Logged here rather than per request, auth requests never reach async_api_request.
        # Both values are fixed for the lifetime of the session.
        logger.info(
            f"{LOCALE_HEADER}: {self._client_headers.get(LOCALE_HEADER, 'omitted')}, "
            f"{TIMEZONE_HEADER}: {self._client_headers.get(TIMEZONE_HEADER, 'omitted')}",
            category="api", event="headers"
        )

    @property
    def locale(self) -> Optional[str]:
        """The locale (e.g. "fr_FR") this session requests translations in."""
        return self._locale

    @property
    def loaded(self) -> bool:
        """:returns: whether the VPN session data was already loaded or not."""
        return self._vpn_account \
            and self._server_list \
            and self._client_config \
            and self._feature_flags \
            and self._notifications

    def __setstate__(self, data):
        """This method is called when deserializing the session."""
        # It might be useful to load feature flags cache/defaults, even in logged out state.
        self._feature_flags = self._fetcher.load_feature_flags_from_cache()

        if 'vpn' in data:
            try:
                self._vpn_account = VPNAccount.from_dict(data['vpn'])
            except VPNAccountDecodeError:
                logger.warning("VPN account could not be deserialized", exc_info=True)

            try:
                self._server_list = self._fetcher.load_server_list_from_cache()
            except ServerListDecodeError:
                logger.warning("Server list could not be deserialized", exc_info=True)

            self._client_config = self._fetcher.load_client_config_from_cache()

            self._notifications = self._fetcher.load_notifications_from_cache()

            self._location_names = self._fetcher.load_location_names_from_cache()
            if self._server_list is not None:
                self._server_list.set_location_translations(self._location_names)

        super().__setstate__(data)

    def __getstate__(self):
        """This method is called to retrieve the session data to be serialized in the keyring."""
        state = super().__getstate__()

        if state and self._vpn_account:
            state['vpn'] = self._vpn_account.to_dict()

        # Note the server list is not persisted to the keyring

        return state

    async def login(
            self, username: str, password: str,
            human_verification: Optional[BrowserHumanVerification] = None
    ) -> LoginResult:
        """
        Logs the user in.
        :param human_verification: the verification the user completed in a browser, after a
            previous login returned human_verification_required without being authenticated.
        :returns: the login result, indicating whether it was successful, whether 2FA is
            required and whether a human verification is required.
        :raises ProtonAPIError: also when the API asks for a human verification the browser
            can't complete.
        """
        if self.logged_in:
            return LoginResult(success=True, authenticated=True, twofa_required=False)

        # The token is single-use, so only this request carries it, not 2FA or later requests.
        headers = self._client_headers | _human_verification_headers(human_verification)
        try:
            authenticated = await self.async_authenticate(
                username, password, additional_headers=headers
            )
        except ProtonAPIError as error:
            result = human_verification_result(error, authenticated=False)
            if result is None:
                raise
            return result

        if not authenticated:
            return LoginResult(success=False, authenticated=False, twofa_required=False)

        if self.needs_twofa:
            return LoginResult(success=False, authenticated=True, twofa_required=True)

        return LoginResult(success=True, authenticated=True, twofa_required=False)

    async def provide_human_verification(
            self, human_verification: BrowserHumanVerification
    ) -> LoginResult:
        """
        Submits the human verification the user completed in a browser, after a login returned
        human_verification_required for an authenticated session: the API holds such a session
        until the user verifies it's them, and any request with the verification releases it.
        The API doesn't hold sign-ins of accounts with 2FA, so this never follows the 2FA step.
        :returns: the login result, indicating whether the API released the session.
        :raises ProtonAPIError: also when the API asks for a human verification the browser
            can't complete.
        """
        try:
            await self.async_api_request(
                "/vpn/v2", additional_headers=_human_verification_headers(human_verification)
            )
        except ProtonAPIError as error:
            result = human_verification_result(error, authenticated=True)
            if result is None:
                raise
            return result

        return LoginResult(success=True, authenticated=True, twofa_required=False)

    async def provide_2fa_code(self, code: str) -> LoginResult:
        """
        Submits the 2FA code.
        :returns: whether the 2FA was successful or not.
        """
        valid_code = await self.async_validate_2fa_code(
            code, additional_headers=self._client_headers
        )

        if not valid_code:
            return LoginResult(success=False, authenticated=True, twofa_required=True)

        return LoginResult(success=True, authenticated=True, twofa_required=False)

    @property
    def fido2_lib_available(self) -> Fido2AssertionParameters:
        """
        :returns: whether the expected FIDO2 library is available or not.
        """
        return bool(self._u2f_keys)

    async def generate_2fa_fido2_assertion(
            self,
            user_interaction: Optional[UserInteraction] = None,
            cancel_assertion: Optional[Event] = None
    ) -> Fido2Assertion:
        """
        Scans for U2F/FIDO2 keys and generates a FIDO2 assertion.

        :param user_interaction: object handling any required user interaction
            while generating the assertion.
        :param cancel_assertion: optional event that can be set to cancel the
        fido 2 assertion process.
        :returns: the generated FIDO2 assertion.
        """
        if not self.fido2_lib_available:
            raise RuntimeError("U2F/FIDO2 support is not available on this platform")

        return await self._u2f_keys.scan_keys_and_get_assertion(
            self, user_interaction, cancel_assertion
        )

    async def provide_2fa_fido2(self, fido2_assertion: Fido2Assertion) -> LoginResult:
        """
        Submits the 2FA FIDO2 assertion.
        :returns: whether the 2FA was successful or not.
        """
        if not self.fido2_lib_available:
            raise RuntimeError("U2F/FIDO2 support is not available on this platform")

        valid_assertion = await self.async_validate_2fa_fido2(
            fido2_assertion, additional_headers=self._client_headers
        )

        if not valid_assertion:
            return LoginResult(success=False, authenticated=True, twofa_required=True)

        return LoginResult(success=True, authenticated=True, twofa_required=False)

    async def async_api_request(  # pylint: disable=too-many-arguments
            self, endpoint, jsondata=None, data=None, additional_headers=None,
            method=None, params=None, no_condition_check=False, return_raw=False
    ):
        """
        Adds client headers to API requests going through this method.

        Sent whether or not the endpoint uses them, API ignores when not needed.
        `auth` requests don't come through here, they have headers attached by hand.

        :raises AppVersionNotSupportedError: if the API no longer supports this app
            version. The session is cleared first, as the user has to log in again.
        """
        # Caller's headers unpacked last, they win on conflict.
        additional_headers = {**self._client_headers, **(additional_headers or {})}

        logger.info(f"'{endpoint}'", category="api", event="request")

        try:
            return await super().async_api_request(
                endpoint, jsondata, data, additional_headers, method, params,
                no_condition_check, return_raw
            )
        except ProtonAPIError as error:
            if AppVersionNotSupportedError.matches(error):
                # Same as when the session can't be refreshed: the session is
                # cleared and the user has to log in again (with an updated app).
                logger.warning("App version not supported by the API: clearing the session.")
                await self._clear_session_locally(no_condition_check)
                raise AppVersionNotSupportedError.from_proton_api_error(error) from error
            raise

    async def logout(self, no_condition_check=False, additional_headers=None) -> bool:
        """
        Log out and reset session data.

        If the logout request fails (e.g. the API is not reachable, or it no
        longer supports this app version), the session is only cleared locally.
        """
        try:
            result = await super().async_logout(no_condition_check, additional_headers)
        # Logging out must always work, whatever the logout request failed with.
        except Exception:  # pylint: disable=broad-except
            logger.exception("Logout request failed: clearing the session locally.")
            await self._clear_session_locally(no_condition_check)
            result = True
        self._vpn_account = None
        self._server_list = None
        self._client_config = None
        self._feature_flags = None
        self._notifications = None
        self._location_names = None
        self._fetcher.clear_cache()
        return result

    async def _clear_session_locally(self, no_condition_check: bool):
        # Session.async_logout only clears the session once the API accepts the
        # logout request. These are the same steps without the request:
        # _requests_unlock persists the cleared session to the keyring
        # (see fetch_session_data).
        # The lock is a blocking file lock: wait until whoever holds it (e.g. a
        # token refresh) releases it, as Session.async_refresh does, instead of
        # blocking the event loop on it. Nothing runs between the wait and the
        # lock, as there's no await in between.
        await self._requests_wait(no_condition_check)
        self._requests_lock(no_condition_check)
        account_name = self.AccountName
        try:
            self._clear_local_data()
        finally:
            self._requests_unlock(no_condition_check, account_name)

    @property
    def logged_in(self) -> bool:
        """
        :returns: whether the user already logged in or not.
        """
        return self.authenticated and not self.needs_twofa

    async def fetch_session_data(self, features: Optional[dict] = None):
        """
        Fetches the required session data from Proton's REST APIs.
        """

        # We have to use `no_condition_check=True` with `_requests_lock`
        # because otherwise all requests after that will be blocked
        # until the lock created by `_requests_lock` is released.
        # Since the previous lock is only released at the end of the try/except/finally the
        # requests will never be executed, thus blocking and never releasing the lock.

        # Each request in `proton.session.api.Session` already creates and holds the lock by itself,
        # but the problem here is that we want to add additional data to be stored to the keyring.
        # Thus we need to resort to some manual
        # triggering of `_requests_lock` and `_requests_unlock`.
        # The former caches keyring data to memory while the latter does three different things:
        #   1. It checks if the new data is different from the old one
        #   2. If they are different then it proceeds to delete old one from keyring
        #   3. Add new data to the keyring
        # So if we want to add additional data to the keyring, as in VPN relevant data,
        # we must ensure that we always call `_requests_unlock()` after any requests
        # because this is currently the only way to store data that is attached
        # to a specific account.

        # So the consequence for passing `no_condition_check=True` is that the keyring data will
        # not get cached to memory, for later to be compared (as previously described).
        # This means that later when the comparison will be made, the "old" data will just be empty,
        # forcing it to always be replaced by the new data to keyring. Thus this solution is just a
        # temporary hack until a better approach is found.

        # For further clarification on how these methods see the following, in the specified order:
        #     `proton.session.api.Session._requests_lock`
        #     `proton.sso.sso.ProtonSSO._acquire_session_lock`
        #     `proton.session.api.Session._requests_unlock`
        #     `proton.sso.sso.ProtonSSO._release_session_lock`

        self._requests_lock(no_condition_check=True)
        try:
            secrets = (
                VPNSecrets(
                    ed25519_privatekey=self._vpn_account.vpn_credentials
                    .pubkey_credentials.ed_255519_private_key
                )
                if self._vpn_account
                else VPNSecrets()
            )

            vpninfo, certificate, location, client_config, location_names = \
                await asyncio.gather(
                    self._fetcher.fetch_vpn_info(),
                    self._fetcher.fetch_certificate(
                        client_public_key=secrets.ed25519_pk_pem, features=features),
                    self._fetcher.fetch_location(),
                    self._fetcher.fetch_client_config(),
                    self._fetcher.fetch_location_names()
                )

            self._vpn_account = VPNAccount(
                vpninfo=vpninfo, certificate=certificate, secrets=secrets, location=location
            )
            self._client_config = client_config
            self._location_names = location_names

            # The feature flags must be fetched before the server list,
            # since the server list can be fetched differently depending on
            # what feature flags are enabled.
            self._feature_flags = await self._fetcher.fetch_feature_flags()

            # The server list should be retrieved after the VPNAccount object
            # has been created, since it requires the location, and it should
            # be retrieved after the feature flags have been fetched, since it
            # depends in them for chosing the fetch method.
            await self.fetch_server_list()

            self._notifications = await self._fetcher.fetch_notifications()

        finally:
            # IMPORTANT: apart from releasing the lock, _requests_unlock triggers the
            # serialization of the session to the keyring.
            self._requests_unlock()

    async def fetch_certificate(self, features: Optional[dict] = None) -> VPNCertificate:
        """Fetches new certificate from API."""

        self._requests_lock(no_condition_check=True)
        try:
            secrets = (
                VPNSecrets(
                    ed25519_privatekey=self._vpn_account.vpn_credentials
                    .pubkey_credentials.ed_255519_private_key
                )
            )
            new_certificate = await self._fetcher.fetch_certificate(
                client_public_key=secrets.ed25519_pk_pem,
                features=features
            )
            self._vpn_account.set_certificate(new_certificate)

            return new_certificate
        finally:
            self._requests_unlock()

    @property
    def vpn_account(self) -> VPNAccount:
        """
        Information related to the VPN user account.
        If it was not loaded yet then None is returned instead.
        """
        return self._vpn_account

    async def update_and_set_vpn_info(self):
        """Refresh VPN info and store it."""
        self.set_vpn_info(await self._fetcher.fetch_vpn_info())

    def set_vpn_info(self, vpninfo: VPNSettings):
        """Save VPN info to keyring."""
        self._requests_lock(no_condition_check=False)
        try:
            self._vpn_account.set_vpn_info(vpninfo)
        finally:
            self._requests_unlock()

    async def update_and_set_location_if_necessary(self):
        """If location data is expired, update it from API and recalculate loads if successful."""
        if self.vpn_account is None:
            # logged out
            return
        current_location = self.vpn_account.location
        if current_location.is_expired:
            try:
                new_location = await self._fetcher.fetch_location()
            except (ProtonAPIError, ProtonAPINotReachable):
                logger.warning("Location could not be refreshed")
                return
            self.set_location(new_location)
            # update server list with new location
            refreshed_serverlist = self._fetcher.refresh_server_loads_from_cached_status()
            if not refreshed_serverlist:
                return

            self._server_list = refreshed_serverlist
            if callable(self.server_loads_updated_callback):
                self.server_loads_updated_callback()

    def set_location(self, location: VPNLocation):
        """Set new location data and store it."""
        self._requests_lock(no_condition_check=False)
        try:
            self._vpn_account.location = location
        finally:
            self._requests_unlock()

    def _serverlist_endpoint_version(self) -> EndpointVersion:
        """Returns the endpoint version to be used for server list fetching."""
        if self._feature_flags.get(BINARY_SERVER_STATUS):
            return EndpointVersion.V2
        return EndpointVersion.V1

    async def fetch_server_list(self) -> ServerList:
        """
        Fetches the server list from the REST API.
        """
        self._server_list = await self._fetcher.fetch_server_list(
            self._serverlist_endpoint_version()
        )
        self._server_list.set_location_translations(self._location_names)
        return self._server_list

    @property
    def server_list(self) -> ServerList:
        """The current server list."""
        return self._server_list

    async def update_server_loads(self) -> ServerList:
        """
        Fetches the server loads from the REST API and updates the current
        server list with them.
        """
        self._server_list = await self._fetcher.update_server_loads(
            self._serverlist_endpoint_version()
        )
        self._server_list.set_location_translations(self._location_names)
        return self._server_list

    async def fetch_client_config(self) -> ClientConfig:
        """Fetches the client configuration from the REST api."""
        self._client_config = await self._fetcher.fetch_client_config()
        return self._client_config

    @property
    def client_config(self) -> ClientConfig:
        """The current client configuration."""
        return self._client_config

    async def fetch_feature_flags(self) -> FeatureFlags:
        """Fetches API features that dictates which features are to be enabled or not."""
        self._feature_flags = await self._fetcher.fetch_feature_flags()
        return self._feature_flags

    @property
    def feature_flags(self) -> FeatureFlags:
        """Fetches general client configuration to connect to VPN servers."""
        if self._feature_flags is None:
            return FeatureFlags.default()
        return self._feature_flags

    async def fetch_notifications(self) -> Notifications:
        """Fetches pull notifications."""
        self._notifications = await self._fetcher.fetch_notifications()
        return self._notifications

    async def fetch_location_names(self) -> LocationTranslations:
        """Fetches the localized location names for the session locale."""
        self._location_names = await self._fetcher.fetch_location_names()
        return self._location_names

    @property
    def location_names(self) -> LocationTranslations:
        """The localized location names for the last refreshed locale."""
        return self._location_names or LocationTranslations.default()

    @property
    def notifications(self) -> Notifications:
        """Returns fetched pull notifications."""
        return self._notifications

    def set_notification_seen(self, notification_id: str):
        """Marks a notification as seen and persists the change to disk."""
        self._fetcher.set_notification_seen(notification_id)

    async def submit_bug_report(self, bug_report: BugReportForm):
        """Submits a bug report to customer support."""
        data = FormData()
        data.add(FormField(name="OS", value=bug_report.os))
        data.add(FormField(name="OSVersion", value=bug_report.os_version))
        data.add(FormField(name="Client", value=bug_report.client))
        data.add(FormField(name="ClientVersion", value=bug_report.client_version))
        data.add(FormField(name="ClientType", value=bug_report.client_type))
        data.add(FormField(name="Title", value=bug_report.title))
        data.add(FormField(name="Description", value=bug_report.description))
        data.add(FormField(name="Username", value=bug_report.username))
        data.add(FormField(name="Email", value=bug_report.email))

        if self._vpn_account:
            location = self._vpn_account.location
            data.add(FormField(name="ISP", value=location.ISP))
            data.add(FormField(name="Country", value=location.Country))

        for i, attachment in enumerate(bug_report.attachments):
            data.add(FormField(
                name=f"Attachment-{i}", value=attachment,
                filename=basename(attachment.name)
            ))

        return await self.async_api_request(
            endpoint=VPNSession.BUG_REPORT_ENDPOINT, data=data
        )

    async def submit_nps_response(self, response: NPSSurveyResponse):
        """Submits an NPS Survey response"""
        data = {}
        nps_response_endpoint = self.NPS_SURVEY_DISMISS_ENDPOINT
        additional_headers = {
            'x-pm-country': self._vpn_account.location.Country,
        }

        if response.response_type is NPSSurveyResponse.ResponseType.SUBMIT:
            data = {
                "Score": response.user_score,
                "Comment": response.user_comments
            }
            nps_response_endpoint = self.NPS_SURVEY_SUBMIT_ENDPOINT

        return await self.async_api_request(
            nps_response_endpoint,
            data,
            method="post",
            additional_headers=additional_headers
        )

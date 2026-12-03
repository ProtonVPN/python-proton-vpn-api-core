"""
Proton VPN API.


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
import copy
import time
from threading import Event
from typing import Optional

from proton.vpn import logging
from proton.vpn.core.vpnconnector import VPNConnector
from proton.vpn.core.registry import Registry
from proton.vpn.connection.backends import register_vpn_connection_backends
from proton.vpn.killswitch.backends import register_kill_switch_backends
from proton.vpn.core.refresher.scheduler import Scheduler
from proton.vpn.core.refresher.telemetry_publisher import (
    TELEMETRY_QUEUE_CAP, TelemetryPublisher,
)
from proton.vpn.core.refresher.vpn_data_refresher import VPNDataRefresher
from proton.vpn.core.connection_request import ConnectionRequest
from proton.vpn.core.recents import Recents, RecentsPersistence, recent_for
from proton.vpn.core.recents_recorder import RecentsRecorder
from proton.vpn.core.settings import Settings, SettingsPersistence
from proton.vpn.core.session_holder import SessionHolder, ClientTypeMetadata
from proton.vpn.session.dataclasses import LoginResult, BugReportForm, NPSSurveyResponse
from proton.vpn.session.account import VPNAccount
from proton.vpn.session.location_names_fetcher import LocationTranslations
from proton.vpn.session import FeatureFlags, FREE_RESCOPE_FLAG, VPNSession
from proton.vpn.session.servers import LogicalServer, TierEnum
from proton.vpn.core.protun_default import is_default_for_free_users
from proton.vpn.core.usage import UsageReporting
from proton.vpn.connection.vpnconnection import VPNConnection

from proton.session.api import Fido2Assertion
from proton.session.exceptions import ProtonAPIError

from proton.vpn.session.u2f_interaction import UserInteraction
from proton.vpn.session.human_verification import BrowserHumanVerification
from proton.vpn.session.session import human_verification_result

import proton.vpn.platform.local_agent  # pylint: disable=no-name-in-module, import-error, line-too-long
from proton.vpn.platform.telemetry import (  # pylint: disable=no-name-in-module, import-error
    TelemetryEvents,
)

logger = logging.getLogger(__name__)

PLATFORM_LOGGER = None


# Initialize proton.vpn.platform and direct it to output
# using our custom logger.

def init_platform_logger(get_logger=proton.vpn.logging.getLogger):
    """
    Inits the logger for proton.vpn.platform
    """
    global PLATFORM_LOGGER  # pylint: disable=global-statement
    if PLATFORM_LOGGER is None:
        PLATFORM_LOGGER = proton.vpn.platform.init_logger(  # pylint: disable=no-member, line-too-long
            get_logger
        )
    return PLATFORM_LOGGER


class ProtonVPNAPI:  # pylint: disable=too-many-public-methods, too-many-instance-attributes
    """Class exposing the Proton VPN facade."""
    def __init__(self, client_type_metadata: ClientTypeMetadata,  # pylint: disable=too-many-arguments
                 registry: Optional[Registry] = None,
                 locale: Optional[str] = None,
                 recents_persistence: Optional[RecentsPersistence] = None,
                 session: Optional[VPNSession] = None):
        init_platform_logger()

        self._session_holder = SessionHolder(
            client_type_metadata=client_type_metadata,
            session=session,
            locale=locale
        )
        self._settings_persistence = SettingsPersistence()
        self._recents_persistence = recents_persistence or RecentsPersistence()
        # Must save through the same persistence as load_recents(), which
        # serves its in-memory copy.
        self._recents_recorder = RecentsRecorder(self._recents_persistence)
        self._vpn_connector = None
        self._usage_reporting = UsageReporting(
            client_type_metadata=client_type_metadata)
        self._telemetry_events = TelemetryEvents(TELEMETRY_QUEUE_CAP)
        self.refresher = VPNDataRefresher(
            self._session_holder, Scheduler(),
            telemetry_publisher=TelemetryPublisher(
                self._session_holder, self._telemetry_events,
            ),
        )
        self._split_tunneling_client = None
        self._registry = registry or self.create_registry()

    @staticmethod
    def create_registry() -> Registry:
        """
        Creates and returns a VPN registry with the supported VPN
        protocols and kill switch back-ends registered.
        """
        registry = Registry()

        # We stopped using proton.Loader in favor of a simpler approach to load connection
        # protocol and kill switch back-ends. For now we don't need dynamic plugin discovery,
        # that's why we load them explicitly. The day we need dynamic plugin discovery we'll
        # modify the registry to support it.

        register_vpn_connection_backends(registry)
        register_kill_switch_backends(registry)

        return registry

    async def get_vpn_connector(self) -> VPNConnector:
        """Returns an object that wraps around the raw VPN connection object.

        This will provide some additional helper methods
        related to VPN connections and VPN servers.
        """
        if self._vpn_connector:
            return self._vpn_connector

        # Loading the settings enables usage reporting according to the user's setting, so
        # that failures while initializing the connector (e.g. in the initial state's tasks)
        # can be reported. The connector reads the same (cached) settings anyway.
        await self.load_settings()

        self._vpn_connector = await VPNConnector.get(
            session_holder=self._session_holder,
            settings_persistence=self._settings_persistence,
            usage_reporting=self._usage_reporting,
            registry=self._registry,
            telemetry=self._telemetry_events,
        )
        self._vpn_connector.subscribe_to_certificate_updates(self.refresher)
        self._vpn_connector.register(self._recents_recorder)

        return self._vpn_connector

    def validate_connection_availability(self) -> bool:
        """Checks if at least one VPN backend is available."""
        start_time = time.perf_counter()

        result = self._registry.has_any_valid(interface=VPNConnection)

        elapsed_ms = (time.perf_counter() - start_time) * 1000
        logger.info("VPN backend startup check took %.2f ms", elapsed_ms)

        return result

    async def load_settings(self) -> Settings:
        """
        Returns a copy of the settings saved to disk, or the defaults if they
        are not found. Be sure to call save_settings if you want to apply changes.
        """
        # Default to free user settings if the session is not loaded yet.
        # pylint: disable=duplicate-code
        user_tier = self._session_holder.user_tier or 0
        protun_available = is_default_for_free_users(
            self._registry, self.feature_flags
        )

        loop = asyncio.get_running_loop()
        settings = await loop.run_in_executor(
            None, self._settings_persistence.get,
            user_tier,
            protun_available
        )
        self._usage_reporting.enabled = settings.anonymous_crash_reports
        self._telemetry_events.enable(settings.telemetry)

        # We have to return a copy of the settings to force the caller to
        # use the `save_settings` method to apply the changes.
        return copy.deepcopy(settings)

    async def save_settings(self, settings: Settings):
        """
        Saves the settings to disk.

        Certain actions might be triggered by the VPN connector. For example, the
        kill switch might also be enabled/disabled depending on the setting value.
        """
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, self._settings_persistence.save, settings)
        await self._vpn_connector.apply_settings(settings)
        self._usage_reporting.enabled = settings.anonymous_crash_reports
        self._telemetry_events.enable(settings.telemetry)

    async def load_recents(self) -> Recents:
        """Returns the user's recent connections, most recent first.

        Servers missing from the server list are left out.
        """
        loop = asyncio.get_running_loop()
        recents = await loop.run_in_executor(None, self._recents_persistence.get)
        server_list = self.server_list
        return Recents(tuple(
            recent for recent in recents.items
            if not recent.server_name
            or server_list.has_server(recent.server_name)
        ))

    @property
    def recents_enabled(self) -> bool:
        """Whether recent connections are recorded and shown."""
        # Recents read the FreeRescope flag only here. When the flag retires,
        # drop its check: `return self.user_tier != TierEnum.FREE`.
        tier = self._session_holder.user_tier  # None when the session isn't loaded
        return bool(self.feature_flags.get(FREE_RESCOPE_FLAG)) and tier not in (None, TierEnum.FREE)

    @property
    def active_recent(self) -> Optional[ConnectionRequest]:
        """The recent the current connection was started from, or None if it
        wasn't recorded (tray, autoconnect...) or the user disconnected."""
        return self._recents_recorder.active

    async def connect(
        self, request: ConnectionRequest, record_recent: bool = False
    ) -> LogicalServer:
        """Connects to the server the request resolves to, and returns it.

        :param record_recent: Whether to save the request as a recent
            connection once the connection succeeds. Ignored unless
            `recents_enabled`.
        :raises ServerNotFoundError: if no server matches the request.
        """
        server = request.resolve(self.server_list)
        await self._connect(server, recent_for(request, server) if record_recent else None)
        return server

    async def connect_to_country(self, country_code: str, record_recent: bool = False):
        """Connects to the fastest available server in the country.

        :param country_code: The ISO3166 code of the country.
        :param record_recent: Whether to add the country to the recent
            connections once the connection succeeds. Ignored unless
            `recents_enabled`.
        :raises ServerNotFoundError: if no server is available in the country.
        """
        await self.connect(ConnectionRequest(country=country_code), record_recent=record_recent)

    async def connect_to_fastest_server(self, record_recent: bool = False):
        """Connects to the fastest available server.

        :param record_recent: Whether to add the country of the server to the
            recent connections once the connection succeeds. Ignored unless
            `recents_enabled`.
        :raises ServerNotFoundError: if no server is available.
        """
        await self.connect(ConnectionRequest(), record_recent=record_recent)

    async def connect_to_server(self, server_name: str):
        """Connects to the server with the given name.

        :raises ServerNotFoundError: if there is no server with that name.
        """
        await self.connect(ConnectionRequest(server_name=server_name))

    async def _connect(self, server: LogicalServer, recent: Optional[ConnectionRequest]):
        if self.recents_enabled:
            # Every connection replaces the pending intent, so that one which
            # shouldn't be recorded never commits an earlier one.
            self._recents_recorder.capture(server.id, recent)
        vpn_connector = await self.get_vpn_connector()
        vpn_server = vpn_connector.get_vpn_server(server, self.client_config)
        await vpn_connector.connect(vpn_server)

    def _update_default_settings(self):
        # Default to free user settings if the session is not loaded yet.
        # pylint: disable=duplicate-code
        user_tier = self._session_holder.user_tier or 0

        self._settings_persistence.update_defaults(
            user_tier,
            is_default_for_free_users(self._registry, self.feature_flags)
        )

    async def login(
            self, username: str, password: str,
            human_verification: Optional[BrowserHumanVerification] = None
    ) -> LoginResult:
        """
        Logs the user in provided the right credentials.
        :param username: Proton account username.
        :param password: Proton account password.
        :param human_verification: the verification the user completed in a browser, after a
            previous login returned human_verification_required without being authenticated.
        :return: The login result. When it requires a human verification and is authenticated,
            the API holds the session until submit_human_verification sends the completed one.
        """
        session = self._session_holder.get_session_for(username)

        result = await session.login(username, password, human_verification)
        if result.success and not session.loaded:
            return await self._load_session_data(session, result)

        return result

    async def submit_human_verification(
            self, human_verification: BrowserHumanVerification
    ) -> LoginResult:
        """
        Submits the human verification the user completed in a browser, after a login returned
        human_verification_required while authenticated.
        :param human_verification: the completed verification.
        :return: The login result.
        """
        session = self._session_holder.session
        result = await session.provide_human_verification(human_verification)
        if result.success and not session.loaded:
            return await self._load_session_data(session, result)

        return result

    async def _load_session_data(self, session: VPNSession, result: LoginResult) -> LoginResult:
        try:
            await session.fetch_session_data()
        except ProtonAPIError as error:
            # Signed in, but the API holds the session until the user verifies it's them.
            held = human_verification_result(error, authenticated=True)
            if held is None:
                raise
            return held

        self._update_default_settings()
        return result

    async def submit_2fa_code(self, code: str) -> LoginResult:
        """
        Submits the 2-factor authentication code.
        :param code: 2FA code.
        :return: The login result.
        """
        session = self._session_holder.session
        result = await session.provide_2fa_code(code)

        if result.success and not session.loaded:
            await session.fetch_session_data()
            self._update_default_settings()

        return result

    async def refresh_vpn_info(self):
        """
        Re-fetches the VPN info (plan name, tier) from
        the REST API and updates the stored account data.
        """
        return await self._session_holder.session.update_and_set_vpn_info()

    @property
    def is_fido2_lib_available(self) -> bool:
        """
        Returns whether we support U2F/FIDO2 security keys for 2FA on this platform.

        This is deprecated, use is_fido2_available instead.
        """
        logger.warning("is_fido2_lib_available is deprecated, use is_fido2_available instead")
        return bool(self._session_holder.session.fido2_lib_available)

    @property
    def supports_fido2(self) -> bool:
        """
        Returns if
        - We support U2F/FIDO2 security keys for 2FA on this platform.
        - The user has fido2 keys registered.

        This only returns True if both conditions are met and if the user
        is currently authenticating a session that requires 2FA.
        """
        lib_available = self.is_fido2_lib_available
        supports_fido2 = self._session_holder.session.supports_fido2
        return bool(lib_available and supports_fido2)

    async def generate_2fa_fido2_assertion(
            self,
            user_interaction: Optional[UserInteraction] = None,
            cancel_assertion: Optional[Event] = None
    ) -> Fido2Assertion:
        """
        Generates a 2FA assertion using a U2F/FIDO2 security key.

        :param user_interaction: object handling any required user interaction
            while generating the assertion.
        :param cancel_assertion: optional event that can be set to cancel the
        fido 2 assertion process.
        :returns: the generated FIDO 2 assertion.
        """
        return await self._session_holder.session.generate_2fa_fido2_assertion(
            user_interaction, cancel_assertion
        )

    async def submit_2fa_fido2(self, fido2_assertion: Fido2Assertion) -> LoginResult:
        """
        Submits the 2-factor authentication using a U2F/FIDO2 security key.
        :return: The login result.
        """
        session = self._session_holder.session
        result = await session.provide_2fa_fido2(fido2_assertion)

        if result.success and not session.loaded:
            await session.fetch_session_data()
            self._update_default_settings()

        return result

    def is_user_logged_in(self) -> bool:
        """Returns True if a user is logged in and False otherwise."""
        return self._session_holder.session.logged_in

    @property
    def account_name(self) -> str:
        """Returns account name."""
        return self._session_holder.session.AccountName

    @property
    def account_data(self) -> VPNAccount:
        """
        Returns account data, which contains information such
        as (but not limited to):
         - Plan name/title
         - Max tier
         - Max connections
         - VPN Credentials
         - Location
        """
        return self._session_holder.session.vpn_account

    @property
    def user_tier(self) -> int:
        """
        Returns the Proton VPN tier.

        Current possible values are:
         * 0: Free
         * 2: Plus
         * 3: Proton employee

        Note: tier 1 is no longer in use.
        """
        return self.account_data.max_tier

    @property
    def vpn_session_loaded(self) -> bool:
        """Returns whether the VPN session data was already loaded or not."""
        return self._session_holder.session.loaded

    @property
    def server_list(self):
        """The last server list fetched from the REST API."""
        return self._session_holder.session.server_list

    @property
    def client_config(self):
        """The last client configuration fetched from the REST API."""
        return self._session_holder.session.client_config

    @property
    def feature_flags(self) -> FeatureFlags:
        """The last feature flags fetched from the REST API."""
        return self._session_holder.session.feature_flags

    @property
    def location_names(self) -> LocationTranslations:
        """The last location translations fetched from the REST API."""
        return self._session_holder.session.location_names

    async def submit_bug_report(self, bug_report: BugReportForm):
        """
        Submits the specified bug report to customer support.
        """
        return await self._session_holder.session.submit_bug_report(bug_report)

    async def submit_nps_response(self, response: NPSSurveyResponse):
        """
        Submits an NPS survey response.
        """
        return await self._session_holder.session.submit_nps_response(response)

    def set_notification_seen(self, notification_id: str):
        """Marks a notification as seen and persists the change to disk."""
        self._session_holder.session.set_notification_seen(notification_id)

    async def logout(self):
        """
        Logs the current user out.
        :raises: VPNConnectionFoundAtLogout if the users is still connected to the VPN.
        """
        await self.refresher.disable()
        await self._session_holder.session.logout()
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(executor=None, func=self._settings_persistence.delete)
        await loop.run_in_executor(executor=None, func=self._recents_persistence.delete)
        vpn_connector = await self.get_vpn_connector()
        await vpn_connector.disconnect()

    @property
    def usage_reporting(self) -> UsageReporting:
        """Returns the usage reporting instance to send anonymous crash reports."""
        return self._usage_reporting

    @property
    def split_tunneling_available(self) -> bool:
        """Deprecated, use VPNConnector.is_split_tunneling_available."""
        logger.warning("Deprecated: use VPNConnector.is_split_tunneling_available instead")
        # nosemgrep: python.lang.maintainability.is-function-without-parentheses.is-function-without-parentheses  # pylint: disable=line-too-long  # noqa: E501
        return self._vpn_connector.is_split_tunneling_available

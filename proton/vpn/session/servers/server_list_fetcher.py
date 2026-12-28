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
from enum import Enum
from pathlib import Path
from typing import Optional, TYPE_CHECKING, Dict, Tuple, List
import hashlib
import re
from proton.utils.environment import VPNExecutionEnvironment

from proton.vpn import logging
from proton.vpn.core.cache_handler import CacheHandler, BinaryCacheHandler
from proton.vpn.session.exceptions import ServerListDecodeError
from proton.vpn.session.servers.types import ServerLoad
from proton.vpn.session.servers.logicals import ServerList, PersistenceKeys
from proton.vpn.session.dataclasses import VPNLocation
from proton.vpn.session.utils import rest_api_request
from proton.vpn.platform.core import ServerStatus  # pylint: disable=E0401, E0611

if TYPE_CHECKING:
    from proton.vpn.session import VPNSession

logger = logging.getLogger(__name__)

NETZONE_HEADER = "X-PM-netzone"
MODIFIED_SINCE_HEADER = "If-Modified-Since"
LAST_MODIFIED_HEADER = "Last-Modified"
NOT_MODIFIED_STATUS = 304


class EndpointVersion(Enum):
    """Used to choose between v1 endpoint or v2"""
    V1 = 1
    V2 = 2


class MixinEndpointV1:  # pylint: disable=R0903
    """
    Mixin class for the v1 endpoints of the Proton VPN REST API.
    """
    LOGICALS = "/vpn/v1/logicals?SecureCoreFilter=all&WithState=true"
    LOADS = "/vpn/v1/loads"

    async def _v1_fetch_logicals(self, modified_since: Optional[str]) -> Tuple[Dict, str]:
        return await self._request_logicals(MixinEndpointV1.LOGICALS, modified_since)

    async def _v1_update_loads(self) -> ServerList:
        """
        Fetches the server loads from the REST API and
        updates the current server list with them."""
        if not self._server_list:
            raise RuntimeError(
                "Server loads can only be updated after fetching the the full server list."
            )

        response = await rest_api_request(
            self._session,
            self.LOADS,
            additional_headers=self._build_additional_headers(),
        )

        server_loads = [ServerLoad(data) for data in response["LogicalServers"]]
        self._server_list.update(server_loads)
        self._save_loads()
        # Otherwise, a location change would bring back the older loads in it.
        self._binary_status_cache_file.remove()

        return self._server_list


class MixinEndpointV2:  # pylint: disable=R0903
    """
    Mixin class for the v2 endpoints of the Proton VPN REST API.
    """
    LOGICALS = "/vpn/v2/logicals?SecureCoreFilter=all&WithState=true"
    STATUS = "/vpn/v2/status/{token}/binary"

    def _convert_load(self, logical_id: str, load: Dict) -> Dict:

        # Going forward we want to properly integrate, IsEnabled, IsVisible and
        # IsAutoconnectable see VPNLINUX-1502.
        score = load["Score"] + (0 if load["IsAutoconnectable"] else 1000)
        return {
            "Load": load["Load"],
            "Score": score,
            "Status": load["IsEnabled"] and load["IsVisible"],
            "ID": logical_id
        }

    async def _v2_fetch_logicals(
            self,
            location: VPNLocation,
            modified_since: Optional[str]) -> Tuple[Dict, str]:
        logicals, last_modified_time =\
            await self._request_logicals(MixinEndpointV2.LOGICALS,
                                         modified_since=modified_since)

        binary_status = await self._request_status(
            MixinEndpointV2.STATUS.format(token=logicals["StatusID"]))
        self._binary_status_cache_file.save(binary_status)
        loads = self._compute_loads(logicals, location, binary_status)
        # Splice the loads into the servers
        servers = logicals["LogicalServers"]
        if len(loads) != len(servers):
            raise RuntimeError(
                "Loads computation produced a different number of servers "
                "than the logicals list. This is unexpected."
            )

        for server, load in zip(servers, loads):
            server.update(self._convert_load(server["ID"], load))

        return logicals, last_modified_time

    async def _v2_update_loads(self, status, location: VPNLocation) -> ServerList:
        """
        Fetches the server loads from the REST API and
        updates the current server list with them."""
        if not self._server_list:
            raise RuntimeError(
                "Server loads can only be updated after fetching the the full server list."
            )

        binary_status = await self._request_status(
            MixinEndpointV2.STATUS.format(token=status)
        )
        self._binary_status_cache_file.save(binary_status)
        computed_loads = self._compute_loads(
            self._server_list.to_dict(), location, binary_status)
        # Only a fresh status from the API resets the loads expiration.
        self._server_list.reset_loads_expiration()
        return self._apply_loads(computed_loads)

    def _compute_loads(
        self,
        logicals: Dict,
        location: VPNLocation,
        binary_status: bytes
    ) -> List:
        """Builds ServerStatus and returns computed loads"""
        server_status = ServerStatus(
            logicals,
            user_location={
                "Latitude": location.Lat,
                "Longitude": location.Long,
            },
            user_country=location.Country,
        )
        loads = server_status.compute_loads(binary_status)
        return loads

    def _apply_loads(self, computed_loads: List) -> ServerList:
        """Applies computed loads to the server list."""
        logicals = self._server_list.logicals
        if len(computed_loads) != len(logicals):
            raise RuntimeError(
                "Loads computation produced a different number of servers "
                "than the logicals list. This is unexpected."
            )

        for logical, load in zip(logicals, computed_loads):
            data = self._convert_load(logical.id, load)
            logical.update(ServerLoad(data))

        self._save_loads()
        return self._server_list


class ServerListFetcher(MixinEndpointV1, MixinEndpointV2):
    """Fetches the server list either from disk or from the REST API."""

    CACHE_PATH = Path(VPNExecutionEnvironment().path_cache) / "serverlist.json"
    LOADS_CACHE_PATH = Path(VPNExecutionEnvironment().path_cache) / "serverloads.json"
    BINARY_STATUS_CACHE_PATH = Path(VPNExecutionEnvironment().path_cache) / "binary_status"

    """Fetches and caches the list of VPN servers from the REST API."""
    def __init__(
            self,
            session: "VPNSession",
            server_list: Optional[ServerList] = None,
            cache_file: Optional[CacheHandler] = None,
            binary_status_cache_file: Optional[BinaryCacheHandler] = None,
            loads_cache_file: Optional[CacheHandler] = None
    ):  # pylint: disable=too-many-arguments
        self._session = session
        self._server_list = server_list
        self._cache_file = cache_file or CacheHandler(self.CACHE_PATH)
        self._binary_status_cache_file = binary_status_cache_file or \
            BinaryCacheHandler(self.BINARY_STATUS_CACHE_PATH)
        self._loads_cache_file = loads_cache_file or CacheHandler(self.LOADS_CACHE_PATH)

    def clear_cache(self):
        """Discards the cache, if existing."""
        self._server_list = None
        self._cache_file.remove()
        self._loads_cache_file.remove()
        self._binary_status_cache_file.remove()

    async def _request_logicals(self,
                                endpoint: str,
                                modified_since: Optional[str]) -> Tuple[Dict, str]:
        raw_response = await rest_api_request(
            self._session,
            endpoint,
            additional_headers=self._build_additional_headers(
                modified_since=modified_since),
            return_raw=True
        )

        if raw_response.status_code == NOT_MODIFIED_STATUS:
            response = self._server_list.to_dict()
        else:
            response = raw_response.json

        # The last modified time
        last_modified_time = raw_response.find_first_header(
            LAST_MODIFIED_HEADER, ServerList.get_epoch_time()
        )

        return response, last_modified_time

    async def _request_status(self, endpoint):
        status_response = await rest_api_request(
            self._session,
            endpoint,
            additional_headers=self._build_additional_headers(),
            return_raw=True
        )

        return status_response.data

    def _v2_validate_location(self) -> Optional["VPNLocation"]:
        location = self._session.vpn_account.location
        if (location.Lat is None or location.Long is None):
            return None

        return location

    async def fetch(self, endpoint_version: EndpointVersion) -> ServerList:
        """Fetches the list of VPN servers. Warning: this is a heavy request."""

        location = self._v2_validate_location()
        use_v2 = endpoint_version == EndpointVersion.V2 \
            and location is not None
        # if there is a server list of different version than the one that
        # will be requested, reset the last_modified_time to force a full refresh
        modified_since = None
        # In case server list is v2 but location is none, use v1
        if self._server_list and self._server_list.version == (2 if use_v2 else 1):
            modified_since = self._server_list.last_modified_time
        if use_v2:
            response, last_modified_time = await self._v2_fetch_logicals(location, modified_since)
        else:
            response, last_modified_time = await self._v1_fetch_logicals(modified_since)

        server_list = self._cache_and_load_server_list(response, last_modified_time)
        return server_list

    def _cache_and_load_server_list(self, response: Dict, last_modified_time: str) -> ServerList:
        Keys = PersistenceKeys
        entries_to_update = {
            Keys.USER_TIER.value: self._session.vpn_account.max_tier,
            Keys.LAST_MODIFIED_TIME.value: last_modified_time,
            Keys.EXPIRATION_TIME.value: ServerList.get_expiration_time(),
            Keys.LOADS_EXPIRATION_TIME.value:
            ServerList.get_loads_expiration_time(),
        }

        response.update(entries_to_update)

        # The loads in the server list are newer than the ones saved separately.
        self._loads_cache_file.remove()
        self._cache_file.save(response)

        self._server_list = ServerList.from_dict(response)

        return self._server_list

    def _save_loads(self):
        """
        Persists only the server loads, since rewriting the whole server list
        each time they are refreshed is expensive (tens of megabytes).
        """
        servers = [server.to_dict() for server in self._server_list.logicals]
        self._loads_cache_file.save({
            PersistenceKeys.LOADS_SERVERS_HASH.value: hash_server_ids(servers),
            PersistenceKeys.LOADS_EXPIRATION_TIME.value: self._server_list.loads_expiration_time,
            PersistenceKeys.LOADS.value: [
                [server.get("Load"), server.get("Score"), server.get("Status")]
                for server in servers
            ]
        }, indent=None)

    def _restore_loads(self, server_list: Dict):
        """
        Updates the server list loaded from the cache with the loads that were saved
        after it. They are ignored if they are malformed or for different servers.
        """
        cache = self._loads_cache_file.load()
        if not cache:
            return

        Keys = PersistenceKeys
        try:
            servers = server_list[Keys.LOGICALS.value]
            if cache[Keys.LOADS_SERVERS_HASH.value] != hash_server_ids(servers) \
                    or len(cache[Keys.LOADS.value]) != len(servers):
                return

            expiration_time = float(cache[Keys.LOADS_EXPIRATION_TIME.value])
            loads = [
                {"Load": int(load), "Score": float(score), "Status": int(status)}
                for load, score, status in cache[Keys.LOADS.value]
            ]
        except (KeyError, TypeError, ValueError):
            logger.warning(
                "Cached server loads are malformed",
                category="cache", event="load", exc_info=True
            )
            return

        for server, load in zip(servers, loads):
            server.update(load)
        server_list[Keys.LOADS_EXPIRATION_TIME.value] = expiration_time

    async def update_loads(self, endpoint_version: EndpointVersion) -> ServerList:
        """
        Queries the REST API for the latest server loads and updates
        the current server list with them, return the updated server list.
        """
        location = self._v2_validate_location()
        status_token = self._server_list.status_token
        if status_token and (endpoint_version == EndpointVersion.V2) \
                and location is not None:
            server_list = await self._v2_update_loads(status_token, location)
        else:
            server_list = await self._v1_update_loads()

        return server_list

    def load_from_cache(self) -> ServerList:
        """
        Loads and returns the server list that was last persisted to the cache.

        :returns: the server list loaded from cache.
        :raises ServerListDecodeError: if the cache is not found or if the
            data stored in the cache is not valid.
        """
        cache = self._cache_file.load()

        if not cache:
            raise ServerListDecodeError("Cached server list was not found")

        self._restore_loads(cache)
        self._server_list = ServerList.from_dict(cache)
        return self._server_list

    def refresh_loads_from_existing_file(self) -> Optional[ServerList]:
        """
        Recomputes server loads from the cached binary status, using the
        user's current location, without any API request.
        Returns None if recompute is not possible (no server list, v1 list,
        no cached binary status, or unusable location).
        """
        if not self._server_list or self._server_list.version != 2:
            return None

        binary_status = self._binary_status_cache_file.load()
        if not binary_status:
            return None

        location = self._v2_validate_location()
        if location is None:
            return None

        computed_loads = self._compute_loads(
            self._server_list.to_dict(), location, binary_status)
        return self._apply_loads(computed_loads)

    def _build_additional_headers(self, modified_since=None) -> Dict[str, str]:
        headers = {}
        headers[NETZONE_HEADER] = self._build_header_netzone()
        if modified_since is None:
            headers[MODIFIED_SINCE_HEADER] = ServerList.get_epoch_time()
        else:
            headers[MODIFIED_SINCE_HEADER] = modified_since

        return headers

    def _build_header_netzone(self) -> str:
        truncated_ip_address = truncate_ip_address(
            self._session.vpn_account.location.IP
        )
        return truncated_ip_address


def hash_server_ids(servers: List[Dict]) -> str:
    """
    Returns a hash that changes if servers are added, removed or reordered.
    """
    return hashlib.sha256("\n".join(str(server["ID"]) for server in servers).encode()).hexdigest()


def truncate_ip_address(ip_address: str) -> str:
    """
    Truncates the last octet of the specified IP address and returns it.
    """
    match = re.match("(\\d+\\.\\d+\\.\\d+)\\.\\d+", ip_address)
    if not match:
        raise ValueError(f"Invalid IPv4 address: {ip_address}")

    # Replace the last byte with a zero to truncate the IP.
    truncated_ip = f"{match[1]}.0"

    return truncated_ip

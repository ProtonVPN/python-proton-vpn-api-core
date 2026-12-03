"""
Describes what the user asked to connect to.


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
from typing import TYPE_CHECKING, Optional

if TYPE_CHECKING:
    from proton.vpn.session.servers import LogicalServer, ServerList


@dataclass(frozen=True)
class ConnectionRequest:
    """What to connect to. Each field narrows the choice; an empty request
    is the fastest server.

    It only describes the choice: the server is picked by
    `ProtonVPNAPI.connect`.
    """
    server_name: Optional[str] = None  # names are stable, so no server ID
    country: Optional[str] = None  # ISO 3166 code

    def __post_init__(self):
        # A specific server excludes every filter.
        if self.server_name and self.country:
            raise ValueError("A server request can't also filter by country")

    def resolve(self, server_list: ServerList) -> LogicalServer:
        """Picks the server to connect to for this request.

        Clients connect with `ProtonVPNAPI.connect`, which calls this:
        picking a server stays in core.

        :raises ServerNotFoundError: if no server matches the request.
        """
        if self.server_name:
            return server_list.get_by_name(self.server_name)
        if self.country:
            return server_list.get_fastest_in_country(self.country)
        return server_list.get_fastest()

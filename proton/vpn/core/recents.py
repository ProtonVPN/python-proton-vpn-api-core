"""
This module manages the user's recent VPN connections.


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

import os
from dataclasses import asdict, dataclass, fields, replace
from typing import Optional, Tuple

from proton.vpn import logging
from proton.utils.environment import VPNExecutionEnvironment
from proton.vpn.core.cache_handler import CacheHandler
from proton.vpn.core.connection_request import ConnectionRequest
from proton.vpn.session.servers import LogicalServer


logger = logging.getLogger(__name__)


RECENTS = os.path.join(
    VPNExecutionEnvironment().path_config,
    "recents.json"
)

# One more than the number of rows displayed, since the active
# connection is stored but not displayed.
STORED_RECENTS_LIMIT = 6


def recent_for(request: ConnectionRequest, server: LogicalServer) -> ConnectionRequest:
    """Returns the recent from the connection request.

    It is saved with the server's own name or country, which also normalises
    the case of what the caller passed, so the same place is never saved twice.
    """
    if request.server_name:
        return replace(request, server_name=server.name)
    # Fastest and country requests are both saved as the server's country.
    return replace(request, country=server.exit_country)


_REQUEST_FIELDS = frozenset(f.name for f in fields(ConnectionRequest))


def _recent_to_dict(recent: ConnectionRequest) -> dict:
    # Fields at their default aren't written, so a field added later only
    # appears on the items that use it, and older versions keep the others.
    return {name: value for name, value in asdict(recent).items() if value is not None}


def _is_valid(data: dict) -> bool:
    # Every field is a non-empty string, and there's exactly one of a server
    # name or a country: a Fastest request is saved as its country.
    return (
        all(isinstance(value, str) and value for value in data.values())
        and bool(data.get("server_name")) != bool(data.get("country"))
    )


def _recent_from_dict(data: dict) -> Optional[ConnectionRequest]:
    """Returns the recent stored in the dict, or None if it can't be read.

    Items with an unknown field are skipped: every request field changes
    where the recent connects to, so ignoring one is never safe.
    """
    unknown_fields = data.keys() - _REQUEST_FIELDS
    if unknown_fields:
        logger.info(
            msg=f"Skipping recent connection with unknown fields {sorted(unknown_fields)}",
            category="recents", event="load"
        )
        return None

    if not _is_valid(data):
        logger.warning(
            msg=f"Dropping malformed recent connection: {data}",
            category="recents", event="load"
        )
        return None

    return ConnectionRequest(**data)


@dataclass(frozen=True)
class Recents:
    """The user's recent connections, most recent first.

    Instances are immutable: methods return a new instance.
    """
    items: Tuple[ConnectionRequest, ...] = ()

    def add(self, recent: ConnectionRequest) -> Recents:
        """Returns a copy with the recent connection moved to the top."""
        others = tuple(item for item in self.items if item != recent)
        return Recents(((recent,) + others)[:STORED_RECENTS_LIMIT])

    def to_dict(self) -> dict:
        """Converts the recent connections to dict."""
        return {"recents": [_recent_to_dict(item) for item in self.items]}

    @staticmethod
    def from_dict(data: Optional[dict]) -> Recents:
        """Creates `Recents` from the provided dict.

        Invalid data results in an empty list rather than an error.
        """
        if not isinstance(data, dict):
            return Recents()

        items = data.get("recents")
        if not isinstance(items, list):
            return Recents()

        recents = (_recent_from_dict(item) for item in items if isinstance(item, dict))
        return Recents(tuple(recent for recent in recents if recent is not None))


class RecentsPersistence:
    """Persists the user's recent connections."""

    def __init__(self, cache_handler: CacheHandler = None):
        self._cache_handler = cache_handler or CacheHandler(RECENTS)
        self._recents: Optional[Recents] = None

    def get(self) -> Recents:
        """Returns the recent connections, loading them from disk the first time."""
        if self._recents is None:
            self._recents = Recents.from_dict(self._cache_handler.load())

        return self._recents

    def add(self, recent: ConnectionRequest) -> Recents:
        """Adds the recent connection, stores the result to disk and returns it."""
        self._recents = self.get().add(recent)
        self._cache_handler.save(self._recents.to_dict())
        return self._recents

    def delete(self):
        """Deletes the file stored on disk containing the recent connections
        and resets the in-memory copy."""
        self._cache_handler.remove()
        self._recents = None

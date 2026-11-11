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
from dataclasses import asdict, dataclass, fields
from typing import ClassVar, Dict, Optional, Tuple, Type

from proton.vpn import logging
from proton.utils.environment import VPNExecutionEnvironment
from proton.vpn.core.cache_handler import CacheHandler


logger = logging.getLogger(__name__)


RECENTS = os.path.join(
    VPNExecutionEnvironment().path_config,
    "recents.json"
)

RECENTS_SCHEMA_VERSION = 1

# One more than the number of rows displayed, since the active
# connection is stored but not displayed.
STORED_RECENTS_LIMIT = 6


@dataclass(frozen=True)
class RecentConnection:
    """A place the user successfully connected to.

    Subclasses define one type of place each. The base class only holds
    fields without defaults, so that subclasses can add required fields.
    """
    TYPE: ClassVar[str]
    exit_country: str

    def __post_init__(self):
        # Raising TypeError lets recent_from_dict skip the item as malformed.
        if not isinstance(self.exit_country, str) or not self.exit_country:
            raise TypeError(f"Invalid exit_country: {self.exit_country!r}")

    @property
    def key(self) -> tuple:
        """Identity of the place, used to drop duplicates."""
        raise NotImplementedError

    def to_dict(self) -> dict:
        """Converts the recent connection to dict."""
        return {"type": self.TYPE, **asdict(self)}


@dataclass(frozen=True)
class CountryRecent(RecentConnection):
    """A connection to a country, from a country row or the fastest server."""
    TYPE: ClassVar[str] = "country"

    @property
    def key(self) -> tuple:
        return (self.TYPE, self.exit_country)


_RECENT_TYPES: Dict[str, Type[RecentConnection]] = {
    cls.TYPE: cls for cls in (CountryRecent,)
}


def recent_from_dict(data: dict) -> Optional[RecentConnection]:
    """Creates a recent connection from the provided dict.

    Returns None if the dict has an unknown type or is malformed.
    Unknown fields are ignored, so that files written by newer
    versions can still be read.
    """
    type_name = data.get("type")
    # Checked before the lookup: a list or dict can't be used as a dict key.
    if not isinstance(type_name, str):
        _log_malformed_recent(data)
        return None

    recent_type = _RECENT_TYPES.get(type_name)
    if recent_type is None:
        return None

    known_fields = {f.name for f in fields(recent_type)}
    try:
        return recent_type(**{k: v for k, v in data.items() if k in known_fields})
    except TypeError:
        _log_malformed_recent(data)
        return None


def _log_malformed_recent(data: dict):
    logger.warning(
        msg=f"Dropping malformed recent connection: {data}",
        category="recents", event="load"
    )


@dataclass(frozen=True)
class Recents:
    """The user's recent connections, most recent first.

    Instances are immutable: methods return a new instance.
    """
    items: Tuple[RecentConnection, ...] = ()

    def add(self, recent: RecentConnection) -> Recents:
        """Returns a copy with the recent connection moved to the top."""
        others = tuple(item for item in self.items if item.key != recent.key)
        return Recents(((recent,) + others)[:STORED_RECENTS_LIMIT])

    def to_dict(self) -> dict:
        """Converts the recent connections to dict."""
        return {
            "version": RECENTS_SCHEMA_VERSION,
            "recents": [item.to_dict() for item in self.items],
        }

    @staticmethod
    def from_dict(data: Optional[dict]) -> Recents:
        """Creates `Recents` from the provided dict.

        Invalid data results in an empty list rather than an error.
        """
        if not isinstance(data, dict) or data.get("version") != RECENTS_SCHEMA_VERSION:
            return Recents()

        items = data.get("recents")
        if not isinstance(items, list):
            return Recents()

        recents = (recent_from_dict(item) for item in items if isinstance(item, dict))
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

    def add(self, recent: RecentConnection) -> Recents:
        """Adds the recent connection, stores the result to disk and returns it."""
        self._recents = self.get().add(recent)
        self._cache_handler.save(self._recents.to_dict())
        return self._recents

    def delete(self):
        """Deletes the file stored on disk containing the recent connections
        and resets the in-memory copy."""
        self._cache_handler.remove()
        self._recents = None

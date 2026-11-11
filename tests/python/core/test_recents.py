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
from unittest.mock import Mock

import pytest

from proton.vpn.core.recents import (
    CountryRecent, Recents, RecentsPersistence, STORED_RECENTS_LIMIT, recent_from_dict
)


def _country(code: str) -> CountryRecent:
    return CountryRecent(exit_country=code)


def test_country_recent_serializes_to_dict_and_back():
    recent = _country("DE")

    data = recent.to_dict()

    assert data == {
        "type": "country",
        "exit_country": "DE",
    }
    assert recent_from_dict(data) == recent


def test_recents_serialize_to_versioned_dict_and_back():
    recents = Recents((_country("DE"), _country("FR")))

    data = recents.to_dict()

    assert data["version"] == 1
    assert [item["exit_country"] for item in data["recents"]] == ["DE", "FR"]
    assert Recents.from_dict(data) == recents


def test_recents_add_puts_the_new_recent_on_top():
    recents = Recents().add(_country("DE")).add(_country("FR"))

    assert [item.exit_country for item in recents.items] == ["FR", "DE"]


def test_recents_add_moves_an_existing_recent_to_the_top_without_duplicating_it():
    recents = Recents().add(_country("DE")).add(_country("FR")).add(_country("DE"))

    assert [item.exit_country for item in recents.items] == ["DE", "FR"]


def test_recents_add_drops_the_oldest_recent_beyond_the_limit():
    recents = Recents()
    codes = ["AD", "BE", "CA", "DE", "ES", "FR", "GR"]
    for code in codes:
        recents = recents.add(_country(code))

    assert len(recents.items) == STORED_RECENTS_LIMIT
    assert [item.exit_country for item in recents.items] == list(reversed(codes))[:STORED_RECENTS_LIMIT]


def test_recents_add_does_not_modify_the_original_instance():
    original = Recents((_country("DE"),))

    original.add(_country("FR"))

    assert [item.exit_country for item in original.items] == ["DE"]


@pytest.mark.parametrize("data", [
    None,
    "not a dict",
    {},
    {"version": 2, "recents": [{"type": "country", "exit_country": "DE"}]},
    {"version": 1, "recents": "not a list"},
])
def test_recents_from_invalid_data_are_empty(data):
    assert Recents.from_dict(data) == Recents()


@pytest.mark.parametrize("item", [
    "not a dict",
    {"type": "unknown", "exit_country": "DE"},
    {"type": [], "exit_country": "DE"},
    {"type": {}, "exit_country": "DE"},
    {"exit_country": "DE"},
    {"type": "country"},
    {"type": "country", "exit_country": None},
    {"type": "country", "exit_country": 123},
    {"type": "country", "exit_country": ["DE"]},
    {"type": "country", "exit_country": ""},
])
def test_recents_from_dict_skip_invalid_items_and_keep_valid_ones(item):
    data = {
        "version": 1,
        "recents": [item, {"type": "country", "exit_country": "FR"}],
    }

    recents = Recents.from_dict(data)

    assert recents.items == (_country("FR"),)


@pytest.mark.parametrize("exit_country", [None, 123, ["DE"], ""])
def test_country_recent_rejects_an_invalid_exit_country(exit_country):
    with pytest.raises(TypeError):
        CountryRecent(exit_country=exit_country)


def test_recent_from_dict_ignores_unknown_fields():
    data = {"type": "country", "exit_country": "DE", "added_in_a_future_version": True}

    assert recent_from_dict(data) == _country("DE")


def test_recents_persistence_get_returns_empty_recents_when_nothing_is_stored():
    cache_handler_mock = Mock()
    cache_handler_mock.load.return_value = None
    rp = RecentsPersistence(cache_handler_mock)

    assert rp.get() == Recents()
    cache_handler_mock.save.assert_not_called()


def test_recents_persistence_get_returns_in_memory_recents_if_they_were_already_loaded():
    cache_handler_mock = Mock()
    cache_handler_mock.load.return_value = Recents((_country("DE"),)).to_dict()
    rp = RecentsPersistence(cache_handler_mock)

    rp.get()
    recents = rp.get()

    assert recents.items == (_country("DE"),)
    cache_handler_mock.load.assert_called_once()


def test_recents_persistence_add_saves_recents_to_disk_and_returns_them():
    cache_handler_mock = Mock()
    cache_handler_mock.load.return_value = Recents((_country("DE"),)).to_dict()
    rp = RecentsPersistence(cache_handler_mock)

    recents = rp.add(_country("FR"))

    assert [item.exit_country for item in recents.items] == ["FR", "DE"]
    cache_handler_mock.save.assert_called_once_with(recents.to_dict())
    assert rp.get() == recents


def test_recents_persistence_delete_removes_persisted_recents_and_resets_the_in_memory_copy():
    cache_handler_mock = Mock()
    cache_handler_mock.load.return_value = Recents((_country("DE"),)).to_dict()
    rp = RecentsPersistence(cache_handler_mock)
    rp.get()

    rp.delete()
    cache_handler_mock.load.return_value = None

    cache_handler_mock.remove.assert_called_once()
    assert rp.get() == Recents()

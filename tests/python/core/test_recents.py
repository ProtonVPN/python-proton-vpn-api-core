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

from proton.vpn.core.connection_request import ConnectionRequest
from proton.vpn.core.recents import (
    Recents, RecentsPersistence, STORED_RECENTS_LIMIT, recent_for
)
from proton.vpn.session.servers import LogicalServer


def _country(code: str) -> ConnectionRequest:
    return ConnectionRequest(country=code)


def _server(name: str) -> ConnectionRequest:
    return ConnectionRequest(server_name=name)


def _logical(server_id: str, name: str, exit_country: str) -> LogicalServer:
    return LogicalServer({
        "ID": server_id, "Name": name, "Status": 1, "Servers": [{"Status": 1}],
        "Score": 1.0, "Tier": 2, "ExitCountry": exit_country, "City": "Zurich",
    })


CH_12 = _logical("ch-12", "CH#12", "CH")


def _countries(recents: Recents) -> list:
    return [item.country for item in recents.items]


def test_recents_are_written_with_fields_at_their_default_left_out():
    recents = Recents((_country("DE"), _server("CH#12")))

    assert recents.to_dict() == {
        "recents": [
            {"country": "DE"},
            {"server_name": "CH#12"},
        ],
    }


def test_recents_are_read_back_as_written():
    recents = Recents((_country("DE"), _server("CH#12")))

    assert Recents.from_dict(recents.to_dict()) == recents


def test_recents_add_puts_the_new_recent_on_top():
    recents = Recents().add(_country("DE")).add(_country("FR"))

    assert _countries(recents) == ["FR", "DE"]


def test_recents_add_moves_an_existing_recent_to_the_top_without_duplicating_it():
    recents = Recents().add(_country("DE")).add(_country("FR")).add(_country("DE"))

    assert _countries(recents) == ["DE", "FR"]


def test_recents_add_moves_an_existing_server_to_the_top_without_duplicating_it():
    recents = Recents().add(_server("CH#12")).add(_country("DE"))

    recents = recents.add(_server("CH#12"))

    assert recents.items == (_server("CH#12"), _country("DE"))


def test_recents_add_keeps_a_server_and_its_country_and_other_servers_in_it_apart():
    recents = Recents().add(_country("CH")).add(_server("CH#12")).add(
        _server("CH#30"))

    assert recents.items == (
        _server("CH#30"), _server("CH#12"), _country("CH")
    )


def test_recents_add_drops_the_oldest_recent_beyond_the_limit():
    recents = Recents()
    codes = ["AD", "BE", "CA", "DE", "ES", "FR", "GR"]
    for code in codes:
        recents = recents.add(_country(code))

    assert len(recents.items) == STORED_RECENTS_LIMIT
    assert _countries(recents) == list(reversed(codes))[:STORED_RECENTS_LIMIT]


def test_recents_add_does_not_modify_the_original_instance():
    original = Recents((_country("DE"),))

    original.add(_country("FR"))

    assert _countries(original) == ["DE"]


@pytest.mark.parametrize("data", [
    None,
    "not a dict",
    {},
    {"version": 1, "recents": [{"type": "country", "exit_country": "DE"}]},
    {"recents": "not a list"},
])
def test_recents_from_invalid_data_are_empty(data):
    assert Recents.from_dict(data) == Recents()


@pytest.mark.parametrize("item", [
    "not a dict",
    {"country": "DE", "state": "Bavaria"},  # a field this version doesn't know
    {"type": "country", "exit_country": "DE"},
    {"server_name": "CH#12", "server_id": "ch-12"},  # written by earlier developer builds
    {},
    {"server_name": "CH#12", "country": "CH"},
    {"country": None},
    {"country": ""},
    {"country": 123},
    {"country": ["DE"]},
    {"server_name": ""},
])
def test_recents_from_dict_skip_invalid_items_and_keep_valid_ones(item):
    data = {"recents": [item, {"country": "FR"}]}

    assert Recents.from_dict(data).items == (_country("FR"),)


def test_recent_for_a_server_is_saved_with_the_server_name():
    assert recent_for(ConnectionRequest(server_name="ch#12"), CH_12) == _server("CH#12")


def test_recent_for_a_country_is_the_country():
    assert recent_for(ConnectionRequest(country="CH"), CH_12) == _country("CH")


def test_recent_for_a_country_is_saved_in_the_case_of_the_server_country():
    # The server list's country rows pass lowercase codes.
    assert recent_for(ConnectionRequest(country="ch"), CH_12) == _country("CH")


def test_recent_for_the_fastest_server_is_its_country():
    assert recent_for(ConnectionRequest(), CH_12) == _country("CH")


@pytest.mark.parametrize("recent", [_country("CH"), _server("CH#12")])
def test_recent_for_its_own_request_is_the_same_recent(recent):
    assert recent_for(recent, CH_12) == recent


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

    assert _countries(recents) == ["FR", "DE"]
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

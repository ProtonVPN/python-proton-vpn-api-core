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
from unittest.mock import AsyncMock, Mock, patch

import pytest

from proton.vpn.core.cache_handler import BinaryCacheHandler, CacheHandler
from proton.vpn.session.servers.server_list_fetcher import (
    EndpointVersion, ServerListFetcher, hash_server_ids, truncate_ip_address
)


def test_truncate_ip_replaces_last_ip_address_byte_with_a_zero():
    assert truncate_ip_address("1.2.3.4") == "1.2.3.0"


def test_truncate_ip_raises_exception_when_ip_address_is_invalid():
    with pytest.raises(ValueError):
        truncate_ip_address("foobar")


def build_mock_server_list(version, last_modified_time):
    if version is None:
        return None
    sl = Mock()
    sl.version = version
    sl.last_modified_time = last_modified_time
    return sl

CASES = [
    #case_id,serverlist_version,endpoint,expect_v2,expected_modified_since

    # v1 list exists, v2 list requested, expected: ModifiedSince is null
    ("sl_v1_req_v2_mismatch", 1, EndpointVersion.V2, True, None),
    # v2 list exists, v1 list requested, expected: ModifiedSince is null
    ("sl_v2_req_v1_mismatch", 2, EndpointVersion.V1, False, None),
    # v2 list exists, v2 list requested, expected: ModifiedSince is used from serverlist
    ("sl_v2_req_v2_match", 2, EndpointVersion.V2, True, "Wed Aug 12 05:01:26 PM EEST 2026"),
    # v1 list exists, v1 list requested, expected: ModifiedSince is used from serverlist
    ("sl_v1_req_v1_match", 1, EndpointVersion.V1, False, "Wed Aug 12 05:01:26 PM EEST 2026"),
    # no serverlist cached, v1 list requested, expected: ModifiedSince is null
    ("no_sl_req_v1", None, EndpointVersion.V1, False, None),
    # no serverlist cached, v2 list requested, expected: ModifiedSince is null
    ("no_sl_req_v2", None, EndpointVersion.V2, True, None),
]

@pytest.mark.parametrize(
    "case_id,serverlist_version,endpoint,expect_v2,expected_modified_since",
    CASES, ids=[c[0] for c in CASES],
)
@pytest.mark.asyncio
async def test_serverlist_fetch_paths(case_id, serverlist_version, endpoint,
                             expect_v2, expected_modified_since):
    fetcher = ServerListFetcher(
        session=Mock(),
        server_list=build_mock_server_list(serverlist_version,"Wed Aug 12 05:01:26 PM EEST 2026"),
        cache_file=Mock(),
        binary_status_cache_file=Mock(),
        loads_cache_file=Mock())
    location = Mock()
    fetcher._v2_validate_location = lambda: location
    v1 = AsyncMock(return_value=({}, "last-modified-time"))
    v2 = AsyncMock(return_value=({}, "last-modified-time"))
    fetcher._v1_fetch_logicals = v1
    fetcher._v2_fetch_logicals = v2

    fetcher._cache_and_load_server_list = Mock(return_value=None)

    await fetcher.fetch(endpoint)

    if expect_v2:
        v1.assert_not_awaited()
        v2.assert_awaited_once_with(fetcher._v2_validate_location(), expected_modified_since)
    else:
        v2.assert_not_awaited()
        v1.assert_awaited_once_with(expected_modified_since)

def build_mock_server_list_with_loads(count: int):
    """A server list holding `count` mock logical servers, ready for loads splicing."""
    logicals = []
    for index in range(count):
        logical = Mock()
        logical.id = str(1 + index)
        logical.load = 0
        logical.score = 0.0
        logical.to_dict.return_value = {"ID": logical.id}
        logicals.append(logical)

    server_list = Mock()
    server_list.logicals = logicals
    server_list.to_dict.return_value = {
        "MaxTier": 2,
        "StatusID": "token-123",
        "LogicalServers": [{} for _ in range(count)],
    }
    return server_list, logicals


def _computed_load(load: int, score: float, autoconnectable: bool = True) -> dict:
    return {
        "Load": load, "Score": score,
        "IsEnabled": True, "IsVisible": True,
        "IsAutoconnectable": autoconnectable,
    }


@pytest.mark.asyncio
async def test_v2_update_loads_updates_each_server():
    LOCATION = Mock(Lat=47.3, Long=8.5, Country="CH", IP="1.2.3.4")
    server_list, logicals = build_mock_server_list_with_loads(2)
    fetcher = ServerListFetcher(
        session=Mock(), server_list=server_list, cache_file=Mock(),
        binary_status_cache_file=Mock(), loads_cache_file=Mock()
    )
    fetcher._v2_validate_location = Mock(return_value=LOCATION)
    fetcher._request_status = AsyncMock(return_value=b"binary-status")
    fetcher._compute_loads = Mock(return_value=[
        _computed_load(10, 11.0), _computed_load(20, 22.0)
    ])

    await fetcher.update_loads(EndpointVersion.V2)

    applied = [call.args[0] for call in logicals[0].update.call_args_list + logicals[1].update.call_args_list]
    assert [(load.id, load.score, load.load) for load in applied] == [
        ("1", 11.0, 10), ("2", 22.0, 20),
    ]
    server_list.reset_loads_expiration.assert_called_once()

def test_refresh_loads_recomputes_from_cached_binary_file():
    server_list, logicals = build_mock_server_list_with_loads(2)
    server_list.version = 2

    binary_cache = Mock(load=Mock(return_value=b"cached-blob"))
    fetcher = ServerListFetcher(
        session=Mock(),
        server_list=server_list,
        cache_file=Mock(),
        binary_status_cache_file=binary_cache,
        loads_cache_file=Mock()
    )
    fetcher._compute_loads = Mock(return_value=[
        _computed_load(30, 31.0), _computed_load(40, 41.0),
    ])
    fetcher._request_status = AsyncMock()

    result = fetcher.refresh_loads_from_existing_file()

    applied = [call.args[0] for call in logicals[0].update.call_args_list + logicals[1].update.call_args_list]
    assert result is server_list
    assert [(load.id, load.score, load.load) for load in applied] == [
        ("1", 31.0, 30), ("2", 41.0, 40)]
    fetcher._request_status.assert_not_awaited() # no api call
    fetcher._loads_cache_file.save.assert_called_once() # updated loads saved
    fetcher._cache_file.save.assert_not_called() # full server list not rewritten
    server_list.reset_loads_expiration.assert_not_called()

@pytest.mark.asyncio
async def test_v2_fetch_logicals_adds_loads_into_logical_servers():
    LOCATION = Mock(Lat=47.3, Long=8.5, Country="CH", IP="1.2.3.4")

    fetcher = ServerListFetcher(
        session=Mock(),
        server_list=None,
        cache_file=Mock(),
        binary_status_cache_file=Mock(),
        loads_cache_file=Mock(),
    )
    assert fetcher._server_list is None

    logicals_payload = {
        "StatusID": "status-token-123",
        "LogicalServers": [
            {"ID": 1, "Name": "CH#1", "EntryCountry": "CH"},
            {"ID": 2, "Name": "CH#2", "EntryCountry": "SE"},
        ],
    }
    fetcher._v2_validate_location = Mock(return_value=LOCATION)
    fetcher._request_logicals = AsyncMock(
        return_value=(logicals_payload, "test last modified time")
    )
    fetcher._request_status = AsyncMock(return_value=b"binary-status")
    fetcher._compute_loads = Mock(return_value=[
        _computed_load(10, 11.0),
        _computed_load(20, 22.0),
    ])
    captured = {}

    def fake_cache_and_load(response, last_modified_time):
        captured["response"] = response
        captured["last_modified_time"] = last_modified_time
        return "server-list"

    fetcher._cache_and_load_server_list = Mock(side_effect=fake_cache_and_load)

    result = await fetcher.fetch(EndpointVersion.V2)

    assert result == "server-list"
    fetcher._request_logicals.assert_awaited_once_with(
        "/vpn/v2/logicals?SecureCoreFilter=all&WithState=true", modified_since=None
    )
    fetcher._request_status.assert_awaited_once_with("/vpn/v2/status/status-token-123/binary")
    servers = captured["response"]["LogicalServers"]
    assert [(s["ID"], s["Load"], s["Score"]) for s in servers] == [
        (1, 10, 11.0),
        (2, 20, 22.0),
    ]


class TestLoadsPersistence:
    """The loads need to survive a restart without rewriting the whole server list."""

    @pytest.fixture
    def make_fetcher(self, tmp_path):
        """Builds fetchers sharing the same cache files, as separate processes would."""
        def _make_fetcher():
            location = Mock(Lat=47.3, Long=8.5, Country="CH", IP="1.2.3.4")
            fetcher = ServerListFetcher(
                session=Mock(vpn_account=Mock(location=location, max_tier=2)),
                cache_file=CacheHandler(tmp_path / "serverlist.json"),
                binary_status_cache_file=BinaryCacheHandler(tmp_path / "binary_status"),
                loads_cache_file=CacheHandler(tmp_path / "serverloads.json")
            )
            fetcher._request_status = AsyncMock(return_value=b"binary-status")
            fetcher._compute_loads = Mock(return_value=[_computed_load(50, 5.5)])
            return fetcher

        return _make_fetcher

    @pytest.fixture(autouse=True)
    def server_list_file(self, tmp_path):
        """Expired server loads, with a load of 1."""
        path = tmp_path / "serverlist.json"
        CacheHandler(path).save({
            "MaxTier": 2, "StatusID": "token",
            "ExpirationTime": 0, "LoadsExpirationTime": 0,
            "LogicalServers": [
                {"ID": "1", "Name": "CH#1", "Load": 1, "Score": 1.0, "Status": 0}
            ]
        })
        return path

    async def _update_v1_loads(self, fetcher):
        loads = {"LogicalServers": [{"ID": "1", "Load": 70, "Score": 7.0, "Status": 1}]}
        with patch(
            "proton.vpn.session.servers.server_list_fetcher.rest_api_request",
            AsyncMock(return_value=loads)
        ):
            return await fetcher.update_loads(EndpointVersion.V1)

    @pytest.mark.parametrize("version", EndpointVersion)
    @pytest.mark.asyncio
    async def test_updated_loads_are_restored_without_rewriting_the_server_list(
            self, make_fetcher, server_list_file, version
    ):
        content = server_list_file.read_bytes()
        fetcher = make_fetcher()
        assert fetcher.load_from_cache().loads_expired

        if version == EndpointVersion.V1:
            updated = await self._update_v1_loads(fetcher)
        else:
            updated = await fetcher.update_loads(version)

        assert server_list_file.read_bytes() == content
        restored = make_fetcher().load_from_cache()
        assert not restored.loads_expired
        assert restored.logicals[0].load != 1
        assert restored.to_dict() == updated.to_dict()

    @pytest.mark.parametrize("changes", [
        {"ServersHash": hash_server_ids([{"ID": "2"}])},
        {"LoadsExpirationTime": "soon"},
        {"Loads": []},
        {"Loads": [[50, 5.5]]},
        {"Loads": [[50, None, 1]]},
        None,
    ], ids=str)
    def test_invalid_loads_are_ignored(self, make_fetcher, tmp_path, changes):
        loads = {
            "ServersHash": hash_server_ids([{"ID": "1"}]),
            "LoadsExpirationTime": 2**40, "Loads": [[50, 5.5, 1]]
        }
        loads_file = CacheHandler(tmp_path / "serverloads.json")
        loads_file.save(loads)
        assert make_fetcher().load_from_cache().logicals[0].load == 50
        loads_file.save([1] if changes is None else {**loads, **changes})

        restored = make_fetcher().load_from_cache()

        assert restored.logicals[0].load == 1
        assert restored.loads_expired

    @pytest.mark.asyncio
    async def test_fetched_server_list_is_not_overridden_by_older_loads(self, make_fetcher):
        fetcher = make_fetcher()
        server_list = fetcher.load_from_cache().to_dict()
        await fetcher.update_loads(EndpointVersion.V2)
        fetcher._request_logicals = AsyncMock(return_value=(server_list, "last-modified-time"))
        fetcher._compute_loads = Mock(return_value=[_computed_load(90, 9.0)])

        await fetcher.fetch(EndpointVersion.V2)

        assert make_fetcher().load_from_cache().logicals[0].load == 90

    @pytest.mark.asyncio
    async def test_v1_loads_are_not_overridden_by_an_older_binary_status(self, make_fetcher):
        fetcher = make_fetcher()
        fetcher.load_from_cache()
        await fetcher.update_loads(EndpointVersion.V2)
        updated = await self._update_v1_loads(fetcher)

        fetcher.refresh_loads_from_existing_file()

        assert updated.logicals[0].load == 70

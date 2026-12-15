"""CIDR ranges in program scope and exclusions."""

from __future__ import annotations

import pytest

from sentinel_dast.core import programs
from sentinel_dast.core.programs import ProgramError, program_from_dict


def _program(**raw):
    base = {"id": "acme", "name": "Acme", "scope": {"wildcards": ["*.example.com"]}}
    base.update(raw)
    return program_from_dict(base)


@pytest.fixture
def fake_dns(monkeypatch):
    table = {"api.example.com": ("203.0.113.10",), "vpn.example.com": ("10.20.30.40",)}
    monkeypatch.setattr(programs, "_resolve", lambda host: table.get(host, ()))
    return table


def test_in_scope_ranges_match_addresses():
    program = _program(scope={"ips": ["192.0.2.0/24", "2001:db8::/32"]})
    assert program.allows("http://192.0.2.77/")[0]
    assert program.allows("https://[2001:db8::5]:8443/x")[0]
    assert not program.allows("http://198.51.100.1/")[0]


def test_excluded_range_blocks_an_address_and_a_hostname(fake_dns):
    program = _program(exclusions=["10.0.0.0/8"])
    assert not program.allows("http://10.1.2.3/")[0]
    allowed, reason = program.allows("https://vpn.example.com/")
    assert not allowed and "excludes" in reason and "10.20.30.40" not in reason
    assert program.allows("https://api.example.com/")[0]


def test_unresolvable_host_is_refused_when_ranges_are_excluded(fake_dns):
    allowed, reason = _program(exclusions=["10.0.0.0/8"]).allows("https://ghost.example.com/")
    assert not allowed and "does not resolve" in reason


def test_no_dns_lookup_without_excluded_ranges(monkeypatch):
    def boom(host):
        raise AssertionError("resolved without a reason")

    monkeypatch.setattr(programs, "_resolve", boom)
    assert _program(exclusions=["admin.example.com"]).allows("https://api.example.com/")[0]


def test_ranges_survive_loading_and_bad_ones_are_rejected():
    program = _program(exclusions=["10.0.0.0/8", "admin.example.com"], scope={"ips": ["192.0.2.9/24"]})
    assert program.exclusions == ["10.0.0.0/8", "admin.example.com"]
    assert program.scope.ips == ["192.0.2.0/24"]
    with pytest.raises(ProgramError):
        _program(scope={"ips": ["300.1.1.0/24"]})


@pytest.mark.parametrize("literal", ["::ffff:10.1.2.3", "2002:0a01:0203::1"])
def test_ipv6_forms_of_an_excluded_ipv4_are_blocked(literal):
    program = _program(scope={"ips": ["::/0", "0.0.0.0/0"]}, exclusions=["10.0.0.0/8"])
    assert not program.allows(f"http://[{literal}]/")[0]
    assert not program.address_allowed(literal)
    assert program.address_allowed("203.0.113.9")


def test_out_of_scope_names_are_never_resolved(monkeypatch):
    looked_up = []
    monkeypatch.setattr(programs, "_resolve", lambda host: looked_up.append(host) or ())
    allowed, _ = _program(exclusions=["10.0.0.0/8"]).allows("https://intranet.other-company.test/")
    assert not allowed and looked_up == []


@pytest.mark.parametrize("bad", ["10.0.0.0/33", "10.0.0/8", "[2001:db8::]/200"])
def test_malformed_ranges_are_rejected_not_shrunk(bad):
    with pytest.raises(ProgramError):
        _program(exclusions=[bad])


def test_malformed_range_in_an_import_is_unrepresentable():
    from sentinel_dast.core.scope_import import ScopeAsset, classify

    scope = classify([ScopeAsset("*.example.com", "WILDCARD"), ScopeAsset("10.0.0.0/33", "CIDR", in_scope=False)])
    assert scope.exclusions == [] and scope.unrepresented_exclusions


async def test_connector_resolver_drops_excluded_addresses():
    from sentinel_dast.core.config import NetworkConfig
    from sentinel_dast.core.http_client import HTTPClient, _AddressFilteringResolver

    class Inner:
        async def resolve(self, host, port=0, family=0):
            return [{"host": "10.9.9.9", "port": port}, {"host": "203.0.113.4", "port": port}]

        async def close(self):
            return None

    client = HTTPClient(NetworkConfig())
    resolver = _AddressFilteringResolver(client)
    resolver._inner = Inner()
    assert len(await resolver.resolve("api.example.com", 443)) == 2
    program = _program(exclusions=["10.0.0.0/8"])
    client.restrict_addresses(program.address_allowed)
    assert [r["host"] for r in await resolver.resolve("api.example.com", 443)] == ["203.0.113.4"]
    client.restrict_addresses(lambda ip: False)
    with pytest.raises(OSError):
        await resolver.resolve("api.example.com", 443)


def test_ipv6_written_exclusion_still_blocks_ipv4_addresses():
    program = _program(scope={"ips": ["0.0.0.0/0", "::/0"]}, exclusions=["::ffff:10.0.0.0/104"])
    assert not program.address_allowed("10.4.4.4")
    assert not program.address_allowed("::ffff:10.4.4.4")
    assert program.address_allowed("192.0.2.1")


def test_dash_ranges_are_expanded_not_taken_for_host_names():
    program = _program(exclusions=["10.0.0.1-10.0.0.50"])
    assert not program.address_allowed("10.0.0.33") and program.address_allowed("10.0.0.51")
    assert all("/" in entry for entry in program.exclusions)
    with pytest.raises(ProgramError):
        _program(exclusions=["10.0.0.50-10.0.0.1"])


@pytest.mark.parametrize("host", ["a1-b2.de", "cafe.be", "dead-beef.cafe"])
def test_hex_looking_host_names_stay_host_names(host):
    assert _program(exclusions=[host]).exclusions == [host]


async def test_own_connection_modules_are_skipped_when_ranges_are_excluded():
    from sentinel_dast.core.config import Config
    from sentinel_dast.core.scanner_engine import OWN_CONNECTION_MODULES, ScannerEngine

    engine = ScannerEngine(Config())
    engine.address_filter = _program(exclusions=["10.0.0.0/8"]).address_allowed
    for module_id in sorted(OWN_CONNECTION_MODULES):
        result = await engine._run_module(module_id, "https://api.example.com/", None)
        assert result.status == "Skipped" and "program scan" in result.details


async def test_own_connection_modules_are_skipped_in_any_program_scan():
    from sentinel_dast.core.config import Config
    from sentinel_dast.core.scanner_engine import ScannerEngine

    engine = ScannerEngine(Config())
    engine.scope_filter = lambda host: True
    result = await engine._run_module("nuclei_scanner", "https://api.example.com/", None)
    assert result.status == "Skipped"

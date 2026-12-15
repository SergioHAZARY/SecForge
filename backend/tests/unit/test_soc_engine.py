"""Parseurs de journaux et moteur de règles (sans base de données)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from app.soc.builtin_rules import BUILTIN_RULES
from app.soc.mitre import TECHNIQUES, coverage
from app.soc.parsers import ParsedEvent, parse_line, parse_text
from app.soc.playbooks import PLAYBOOKS
from app.soc.rules import CompiledRule, RuleError, validate_definition

LOGS = Path(__file__).parent.parent / "fixtures" / "logs"
RULES = {r["slug"]: CompiledRule(r["kind"], r["definition"]) for r in BUILTIN_RULES}


def load(name: str) -> list[ParsedEvent]:
    events, _ = parse_text((LOGS / name).read_text())
    return events


def test_parse_auth_log():
    events, rejected = parse_text((LOGS / "auth.log").read_text())
    assert rejected == 1 and len(events) == 11
    fail = events[3]
    assert (fail.category, fail.outcome, fail.user, fail.src_ip) == (
        "authentication",
        "failure",
        "admin",
        "192.168.56.102",
    )
    ok = events[7]
    assert ok.outcome == "success" and ok.user == "msfadmin"
    sudo = events[9]
    assert sudo.category == "process" and "/etc/shadow" in sudo.fields["CommandLine"]


def test_parse_access_firewall_sysmon_json():
    web = parse_line('1.2.3.4 - - [10/Jun/2025:14:32:01 +0000] "POST /login HTTP/1.1" 401 5 "-" "curl/8"')
    assert web and web.category == "web" and web.fields["status"] == 401 and web.outcome == "failure"
    fw = load("firewall.log")[0]
    assert fw.category == "network" and fw.src_ip == "45.33.32.156" and fw.fields["dst_port"] == 21
    assert fw.action == "drop" and "SYN" in fw.fields["flags"]
    sm = load("sysmon.jsonl")
    assert sm[0].source == "sysmon" and sm[0].category == "process" and sm[1].category == "registry"
    assert sm[0].timestamp.year == 2025
    ecs = parse_line(
        '{"@timestamp": "2025-06-10T10:00:00Z", "event": {"category": "authentication", '
        '"outcome": "failure"}, "source": {"ip": "9.9.9.9"}, "user": {"name": "eve"}}'
    )
    assert ecs and ecs.src_ip == "9.9.9.9" and ecs.user == "eve" and ecs.outcome == "failure"
    assert parse_line("") is None and parse_line("# comment") is None


def test_ssh_bruteforce_detected():
    hits = RULES["ssh-bruteforce"].evaluate(load("auth.log"))
    assert len(hits) == 1
    h = hits[0]
    assert h.src_ip == "192.168.56.102" and h.evidence["count"] == 7
    assert {"msfadmin", "admin", "root"} <= set(h.evidence["users"])


def test_password_spraying_and_root_login_and_shadow():
    ev = load("auth.log")
    assert RULES["password-spraying"].evaluate(ev)[0].evidence["distinct_count"] == 5
    assert [h.user for h in RULES["ssh-root-login"].evaluate(ev)] == ["root"]
    assert len(RULES["shadow-file-access"].evaluate(ev)) == 1


def test_web_bruteforce_and_attacks():
    ev = load("access.log")
    assert RULES["web-login-bruteforce"].evaluate(ev)[0].evidence["count"] == 25
    assert RULES["web-sqli-attempt"].evaluate(ev)[0].src_ip == "198.51.100.9"
    tools = RULES["offensive-tool-user-agent"].evaluate(ev)
    assert {h.src_ip for h in tools} == {"192.168.56.102", "198.51.100.9"}


def test_port_scan_and_xmas():
    ev = load("firewall.log")
    scan = RULES["port-scan"].evaluate(ev)
    assert len(scan) == 1 and scan[0].evidence["distinct_count"] == 20 and scan[0].src_ip == "45.33.32.156"
    xmas = RULES["stealth-scan-flags"].evaluate(ev)
    assert [h.src_ip for h in xmas] == ["45.33.32.157"]


def test_endpoint_chain_dropper_loader_persistence_c2():
    ev = load("sysmon.jsonl")
    assert len(RULES["office-spawns-shell"].evaluate(ev)) == 1
    assert len(RULES["encoded-powershell"].evaluate(ev)) == 1
    assert len(RULES["registry-run-persistence"].evaluate(ev)) == 1
    assert len(RULES["scheduled-task-creation"].evaluate(ev)) == 1
    assert len(RULES["remote-thread-injection"].evaluate(ev)) == 1
    beacon = RULES["c2-beaconing"].evaluate(ev)
    assert len(beacon) == 1 and 59 <= beacon[0].evidence["mean_interval_seconds"] <= 61
    assert beacon[0].evidence["jitter_ratio"] < 0.1


def test_no_false_positive_on_benign_traffic():
    t0 = datetime(2025, 1, 1, tzinfo=UTC)
    benign = [
        ParsedEvent(
            source="firewall",
            category="network",
            timestamp=t0 + timedelta(seconds=s),
            src_ip="10.0.0.9",
            fields={"dst_ip": "1.1.1.1", "dst_port": 443},
        )
        for s in (0, 3, 50, 52, 400, 1300, 1310)
    ]
    assert RULES["c2-beaconing"].evaluate(benign) == []
    assert RULES["port-scan"].evaluate(benign) == []


def test_condition_and_modifiers():
    r = CompiledRule(
        "match",
        {
            "a": {"user": "bob"},
            "b": {"src_ip|cidr": "10.0.0.0/8"},
            "c": {"fields.n|gte": 5},
            "condition": "a and (b or c) and not c",
        },
    )
    ev = ParsedEvent(
        source="x", category="y", timestamp=datetime.now(UTC), user="BOB", src_ip="10.1.2.3", fields={"n": 1}
    )
    assert r.matches(ev)
    ev.fields["n"] = 9
    assert not r.matches(ev)


@pytest.mark.parametrize(
    ("kind", "definition", "error"),
    [
        ("match", {}, "no_selection"),
        ("match", {"sel": {"user|bogus": "x"}}, "unknown_modifier"),
        ("match", {"sel": {"fields.x|re": "(a+)+$"}}, "regex_nested_quantifier"),
        ("match", {"sel": {"fields.x|re": "["}}, "regex_invalid"),
        ("match", {"sel": {"user": "x"}, "condition": "sel and other"}, "unknown_selection"),
        ("match", {"sel": {"user": "x"}, "condition": "(sel"}, "unbalanced"),
        ("match", {"sel": {"user": {"nested": 1}}}, "invalid_value_type"),
        ("threshold", {"sel": {"user": "x"}, "threshold": 1, "window_seconds": 10}, "threshold_out_of_range"),
        ("threshold", {"sel": {"user": "x"}, "threshold": 5}, "window_out_of_range"),
        ("match", {"sel": {"src_ip|cidr": "not-a-net"}}, "invalid_cidr"),
    ],
)
def test_rule_validation_errors(kind, definition, error):
    with pytest.raises(RuleError) as exc:
        validate_definition(kind, definition)
    assert error in str(exc.value)


def test_builtin_catalogue_is_consistent():
    slugs = [r["slug"] for r in BUILTIN_RULES]
    assert len(slugs) == len(set(slugs)) >= 18
    for r in BUILTIN_RULES:
        assert r["playbook"] in PLAYBOOKS, r["slug"]
        for t in r["mitre_techniques"]:
            assert t in TECHNIQUES, (r["slug"], t)
    matrix = coverage([r["mitre_techniques"] for r in BUILTIN_RULES], {"T1110.001": 3})
    cred = next(t for t in matrix if t["id"] == "TA0006")
    assert cred["covered"] >= 4
    assert next(t for t in cred["techniques"] if t["id"] == "T1110.001")["alerts"] == 3

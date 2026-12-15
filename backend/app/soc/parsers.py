"""Parseurs de journaux -> événements normalisés (inspirés d'ECS, le schéma d'Elastic).

Formats : auth.log/syslog (sshd, sudo), Apache/Nginx « combined », pare-feu iptables/netfilter,
Sysmon/Windows (JSON), et JSON générique (ECS ou plat). Détection automatique ligne par ligne.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

MAX_LINE = 8192

_SYSLOG_RE = re.compile(
    r"^(?P<ts>(?:\d{4}-\d{2}-\d{2}T\S+)|(?:[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}))\s+(?P<host>\S+)\s+"
    r"(?P<prog>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s(?P<msg>.*)$"
)
_SSH_FAIL_RE = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)")
_SSH_OK_RE = re.compile(r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>\S+)")
_SSH_INVALID_RE = re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>\S+)")
_SUDO_RE = re.compile(r"^\s*(?P<user>\S+) : .*COMMAND=(?P<cmd>.*)$")
_PAM_FAIL_RE = re.compile(r"authentication failure;.*rhost=(?P<ip>\S*)(?:\s+user=(?P<user>\S+))?")
_ACCESS_RE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]{3,10}) (?P<url>\S+) (?P<proto>[^"]*)" '
    r'(?P<status>\d{3}) (?P<size>\S+)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?'
)
_KV_RE = re.compile(r"\b(SRC|DST|SPT|DPT|PROTO|IN|OUT)=(\S*)")
_FLAGS = ("SYN", "ACK", "FIN", "RST", "PSH", "URG")


@dataclass
class ParsedEvent:
    source: str
    category: str
    timestamp: datetime
    host: str = ""
    src_ip: str | None = None
    user: str | None = None
    action: str = ""
    outcome: str = "unknown"
    message: str = ""
    fields: dict[str, Any] = field(default_factory=dict)

    def get(self, path: str) -> Any:
        """Accès générique pour le moteur de règles : `src_ip`, `fields.dst_port`, `fields.Image`..."""
        if path.startswith("fields."):
            return self.fields.get(path[7:])
        return getattr(self, path, None) if path in _TOP_FIELDS else self.fields.get(path)


_TOP_FIELDS = {"source", "category", "host", "src_ip", "user", "action", "outcome", "message", "timestamp"}


def _syslog_ts(raw: str, now: datetime) -> datetime:
    try:
        if raw[0].isdigit():
            ts = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            return ts if ts.tzinfo else ts.replace(tzinfo=UTC)
        ts = datetime.strptime(f"{now.year} {' '.join(raw.split())}", "%Y %b %d %H:%M:%S").replace(tzinfo=UTC)
        return ts.replace(year=now.year - 1) if ts > now else ts
    except ValueError:
        return now


def parse_syslog(line: str, now: datetime) -> ParsedEvent | None:
    m = _SYSLOG_RE.match(line)
    if not m:
        return None
    ts, host, prog, msg = _syslog_ts(m["ts"], now), m["host"], m["prog"], m["msg"]
    ev = ParsedEvent(
        source="auth.log", category="system", timestamp=ts, host=host, message=msg[:2000], fields={"program": prog}
    )
    if prog.startswith("sshd"):
        ev.category = "authentication"
        ev.fields["service"] = "ssh"
        if fm := _SSH_FAIL_RE.search(msg):
            ev.action, ev.outcome, ev.user, ev.src_ip = "login", "failure", fm["user"], fm["ip"]
        elif om := _SSH_OK_RE.search(msg):
            ev.action, ev.outcome, ev.user, ev.src_ip = "login", "success", om["user"], om["ip"]
        elif im := _SSH_INVALID_RE.search(msg):
            ev.action, ev.outcome, ev.user, ev.src_ip = "login", "failure", im["user"] or None, im["ip"]
    elif prog == "sudo" and (sm := _SUDO_RE.match(msg)):
        ev.category, ev.action, ev.user, ev.outcome = "process", "sudo", sm["user"], "success"
        ev.fields["CommandLine"] = sm["cmd"]
    elif pm := _PAM_FAIL_RE.search(msg):
        ev.category, ev.action, ev.outcome = "authentication", "login", "failure"
        ev.src_ip, ev.user = pm["ip"] or None, pm["user"]
    elif prog == "kernel" and "SRC=" in msg:
        return parse_firewall(msg, ts, host)
    return ev


def parse_firewall(msg: str, ts: datetime, host: str = "") -> ParsedEvent:
    kv = dict(_KV_RE.findall(msg))
    flags = [f for f in _FLAGS if re.search(rf"\b{f}\b", msg)]
    action = "drop" if re.search(r"DROP|REJECT|BLOCK", msg, re.IGNORECASE) else "allow"
    fields: dict[str, Any] = {
        "dst_ip": kv.get("DST"),
        "protocol": kv.get("PROTO"),
        "flags": " ".join(flags),
        "in": kv.get("IN"),
        "program": "kernel",
    }
    if kv.get("DPT", "").isdigit():
        fields["dst_port"] = int(kv["DPT"])
    if kv.get("SPT", "").isdigit():
        fields["src_port"] = int(kv["SPT"])
    return ParsedEvent(
        source="firewall",
        category="network",
        timestamp=ts,
        host=host,
        src_ip=kv.get("SRC"),
        action=action,
        outcome="failure" if action == "drop" else "success",
        message=msg[:2000],
        fields=fields,
    )


def parse_access_log(line: str, now: datetime) -> ParsedEvent | None:
    m = _ACCESS_RE.match(line)
    if not m:
        return None
    try:
        ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        try:
            ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S").replace(tzinfo=UTC)
        except ValueError:
            ts = now
    status = int(m["status"])
    return ParsedEvent(
        source="web",
        category="web",
        timestamp=ts,
        src_ip=m["ip"],
        user=None if m["user"] == "-" else m["user"],
        action=m["method"].lower(),
        outcome="failure" if status >= 400 else "success",
        message=line[:2000],
        fields={
            "method": m["method"],
            "url": m["url"],
            "status": status,
            "user_agent": m["ua"] or "",
            "referer": m["ref"] or "",
            "bytes": int(m["size"]) if m["size"].isdigit() else 0,
        },
    )


_SYSMON_CATEGORY = {
    1: "process",
    3: "network",
    8: "process",
    10: "process",
    11: "file",
    12: "registry",
    13: "registry",
    14: "registry",
    19: "wmi",
    20: "wmi",
    21: "wmi",
    22: "dns",
}


def _dig(obj: dict[str, Any], dotted: str) -> Any:
    cur: Any = obj
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return obj.get(dotted)
    return cur


def parse_json(line: str, now: datetime) -> ParsedEvent | None:
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None
    raw_ts = obj.get("@timestamp") or obj.get("timestamp") or obj.get("UtcTime") or obj.get("TimeCreated")
    ts = now
    if isinstance(raw_ts, str):
        try:
            ts = datetime.fromisoformat(raw_ts.replace("Z", "+00:00").replace(" ", "T"))
            ts = ts if ts.tzinfo else ts.replace(tzinfo=UTC)
        except ValueError:
            ts = now
    flat = {k: v for k, v in obj.items() if isinstance(v, (str, int, float, bool)) or v is None}
    event_id = obj.get("EventID") or obj.get("event_id") or _dig(obj, "winlog.event_id")
    if event_id is not None and str(event_id).isdigit():
        eid = int(event_id)
        category = _SYSMON_CATEGORY.get(eid, "system")
        return ParsedEvent(
            source="sysmon",
            category=category,
            timestamp=ts,
            host=str(obj.get("Computer") or obj.get("host") or ""),
            user=obj.get("User"),
            src_ip=obj.get("SourceIp"),
            action=f"sysmon_{eid}",
            outcome="success",
            message=str(obj.get("CommandLine") or obj.get("TargetObject") or obj.get("Image") or "")[:2000],
            fields={**flat, "EventID": eid, "dst_ip": obj.get("DestinationIp"), "dst_port": obj.get("DestinationPort")},
        )
    category = _dig(obj, "event.category") or obj.get("category") or "system"
    if isinstance(category, list):
        category = category[0] if category else "system"
    return ParsedEvent(
        source=str(obj.get("source_type") or _dig(obj, "event.module") or "json"),
        category=str(category),
        timestamp=ts,
        host=str(_dig(obj, "host.name") or obj.get("host") or ""),
        src_ip=_dig(obj, "source.ip") or obj.get("src_ip"),
        user=_dig(obj, "user.name") or obj.get("user"),
        action=str(_dig(obj, "event.action") or obj.get("action") or ""),
        outcome=str(_dig(obj, "event.outcome") or obj.get("outcome") or "unknown"),
        message=str(obj.get("message") or "")[:2000],
        fields={
            **flat,
            "dst_ip": _dig(obj, "destination.ip") or obj.get("dst_ip"),
            "dst_port": _dig(obj, "destination.port") or obj.get("dst_port"),
        },
    )


PARSERS = {
    "auth": parse_syslog,
    "syslog": parse_syslog,
    "apache": parse_access_log,
    "nginx": parse_access_log,
    "json": parse_json,
    "sysmon": parse_json,
}


def parse_line(line: str, fmt: str = "auto", now: datetime | None = None) -> ParsedEvent | None:
    now = now or datetime.now(UTC)
    line = line.strip()[:MAX_LINE]
    if not line or line.startswith("#"):
        return None
    if fmt == "firewall":
        return parse_firewall(line, now)
    if fmt != "auto":
        return PARSERS[fmt](line, now)
    if line.startswith("{"):
        return parse_json(line, now)
    return (
        parse_access_log(line, now)
        or parse_syslog(line, now)
        or (parse_firewall(line, now) if "SRC=" in line and "DST=" in line else None)
    )


def parse_text(text: str, fmt: str = "auto", host: str = "", max_lines: int = 50_000) -> tuple[list[ParsedEvent], int]:
    events: list[ParsedEvent] = []
    rejected = 0
    now = datetime.now(UTC)
    for i, line in enumerate(text.splitlines()):
        if i >= max_lines:
            break
        ev = parse_line(line, fmt, now)
        if ev is None:
            rejected += 1 if line.strip() else 0
            continue
        if host and not ev.host:
            ev.host = host
        events.append(ev)
    return events, rejected

"""Moteur de règles de détection « Sigma-lite ».

Trois types de règles :
- match     : correspondance de champs (sélections nommées + condition booléenne, modificateurs Sigma) ;
- threshold : N occurrences (ou N valeurs distinctes) par clé dans une fenêtre glissante
              -> force brute (Hydra/Medusa/Patator), scan de ports (Nmap) ;
- beaconing : intervalles réguliers entre connexions (écart-type faible) -> canal C2.

Exemple (persistance par clé Run, d'après la règle Sigma du support « Dropper/Loader ») :
    {"selection": {"category": "registry", "fields.TargetObject|contains": "\\\\Run\\\\",
                   "fields.Image|endswith": ["\\\\powershell.exe", "\\\\cmd.exe", "\\\\wscript.exe"]},
     "condition": "selection"}
"""

from __future__ import annotations

import ipaddress
import itertools
import re
import statistics
from collections import defaultdict
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any, Protocol

MODIFIERS = {"contains", "startswith", "endswith", "re", "gte", "lte", "cidr", "exists", "all"}
RESERVED = {
    "condition",
    "group_by",
    "threshold",
    "window_seconds",
    "distinct",
    "min_events",
    "max_jitter_ratio",
    "min_interval_seconds",
}
_NESTED_QUANT = re.compile(r"\([^)]*[*+][^)]*\)[*+{]")
_TOKEN_RE = re.compile(r"\s*(\(|\)|[A-Za-z_][A-Za-z0-9_]*)")


class RuleError(ValueError):
    pass


class EventLike(Protocol):
    @property
    def timestamp(self) -> datetime: ...
    @property
    def src_ip(self) -> str | None: ...
    @property
    def host(self) -> str: ...
    @property
    def user(self) -> str | None: ...

    def get(self, path: str) -> Any: ...


@dataclass
class RuleHit:
    key: str
    events: list[int]  # indices dans la liste d'événements évaluée
    evidence: dict[str, Any] = field(default_factory=dict)
    src_ip: str | None = None
    host: str | None = None
    user: str | None = None


def _ts(event: Any) -> datetime:
    t = event.timestamp
    return t if t.tzinfo else t.replace(tzinfo=UTC)


# --- Validation ---------------------------------------------------------------------------------------------


@lru_cache(maxsize=512)
def _compile(pattern: str) -> re.Pattern[str]:
    if len(pattern) > 256:
        raise RuleError("regex_too_long")
    simplified = re.sub(r"\[[^\]]*\]", "x", re.sub(r"\\.", "", pattern))  # ignore échappements et classes
    if _NESTED_QUANT.search(simplified):
        raise RuleError("regex_nested_quantifier")  # protection ReDoS
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        raise RuleError(f"regex_invalid: {exc}") from exc


def _split_key(key: str) -> tuple[str, list[str]]:
    parts = key.split("|")
    mods = parts[1:]
    for m in mods:
        if m not in MODIFIERS:
            raise RuleError(f"unknown_modifier:{m}")
    if not re.fullmatch(r"[A-Za-z_][\w.]{0,80}", parts[0]):
        raise RuleError(f"invalid_field:{parts[0]}")
    return parts[0], mods


def _validate_selection(name: str, sel: Any) -> None:
    if not isinstance(sel, dict) or not sel or len(sel) > 20:
        raise RuleError(f"selection_must_be_mapping:{name}")
    for key, value in sel.items():
        _field, mods = _split_key(key)
        values = value if isinstance(value, list) else [value]
        if len(values) > 50:
            raise RuleError("too_many_values")
        for v in values:
            if not isinstance(v, (str, int, float, bool)) and v is not None:
                raise RuleError("invalid_value_type")
            if "re" in mods:
                _compile(str(v))
            if "cidr" in mods:
                try:
                    ipaddress.ip_network(str(v), strict=False)
                except ValueError as exc:
                    raise RuleError("invalid_cidr") from exc


def validate_definition(kind: str, definition: dict[str, Any]) -> None:
    if not isinstance(definition, dict):
        raise RuleError("definition_must_be_mapping")
    selections = {k: v for k, v in definition.items() if k not in RESERVED}
    if not selections:
        raise RuleError("no_selection")
    for name, sel in selections.items():
        if not re.fullmatch(r"[A-Za-z_]\w{0,40}", name):
            raise RuleError(f"invalid_selection_name:{name}")
        _validate_selection(name, sel)
    condition = definition.get("condition") or " or ".join(selections)
    _parse_condition(condition, set(selections))
    if kind == "threshold":
        if not isinstance(definition.get("threshold"), int) or not 2 <= definition["threshold"] <= 100_000:
            raise RuleError("threshold_out_of_range")
        if not isinstance(definition.get("window_seconds"), int) or not 1 <= definition["window_seconds"] <= 86_400:
            raise RuleError("window_out_of_range")
    if kind == "beaconing" and not 3 <= int(definition.get("min_events", 6)) <= 10_000:
        raise RuleError("min_events_out_of_range")
    if kind in ("threshold", "beaconing"):
        gb = definition.get("group_by", ["src_ip"])
        if not isinstance(gb, list) or not 1 <= len(gb) <= 4:
            raise RuleError("invalid_group_by")
        for g in gb:
            _split_key(g)


# --- Condition booléenne (and / or / not / parenthèses) -----------------------------------------------------


def _tokenize(expr: str) -> list[str]:
    tokens, pos = [], 0
    expr = expr.strip()
    while pos < len(expr):
        m = _TOKEN_RE.match(expr, pos)
        if not m:
            raise RuleError("invalid_condition")
        tokens.append(m.group(1))
        pos = m.end()
        while pos < len(expr) and expr[pos].isspace():
            pos += 1
    return tokens


Evaluator = Callable[[dict[str, bool]], bool]


def _parse_condition(expr: str, names: set[str]) -> Evaluator:
    tokens = _tokenize(expr)
    pos = 0

    def peek() -> str | None:
        return tokens[pos].lower() if pos < len(tokens) else None

    def take() -> str:
        nonlocal pos
        tok = tokens[pos]
        pos += 1
        return tok

    def parse_or() -> Evaluator:
        left = parse_and()
        while peek() == "or":
            take()
            right = parse_and()
            left = (lambda a, b: lambda env: a(env) or b(env))(left, right)
        return left

    def parse_and() -> Evaluator:
        left = parse_not()
        while peek() == "and":
            take()
            right = parse_not()
            left = (lambda a, b: lambda env: a(env) and b(env))(left, right)
        return left

    def parse_not() -> Evaluator:
        if peek() == "not":
            take()
            inner = parse_not()
            return lambda env: not inner(env)
        return parse_atom()

    def parse_atom() -> Evaluator:
        if pos >= len(tokens):
            raise RuleError("invalid_condition")
        tok = take()
        if tok == "(":
            inner = parse_or()
            if pos >= len(tokens) or take() != ")":
                raise RuleError("unbalanced_parentheses")
            return inner
        if tok not in names:
            raise RuleError(f"unknown_selection:{tok}")
        return lambda env: env[tok]

    result = parse_or()
    if pos != len(tokens):
        raise RuleError("invalid_condition")
    return result


# --- Évaluation ---------------------------------------------------------------------------------------------


def _as_str(v: Any) -> str:
    return "" if v is None else str(v)


def _match_value(actual: Any, expected: Any, mods: list[str]) -> bool:
    if "exists" in mods:
        return (actual not in (None, "")) == bool(expected)
    if actual is None:
        return expected is None
    if "gte" in mods or "lte" in mods:
        try:
            a, e = float(actual), float(expected)
        except (TypeError, ValueError):
            return False
        return a >= e if "gte" in mods else a <= e
    if "cidr" in mods:
        try:
            return ipaddress.ip_address(_as_str(actual)) in ipaddress.ip_network(str(expected), strict=False)
        except ValueError:
            return False
    if "re" in mods:
        return bool(_compile(str(expected)).search(_as_str(actual)))
    sa, se = _as_str(actual).lower(), _as_str(expected).lower()
    if "contains" in mods:
        return se in sa
    if "startswith" in mods:
        return sa.startswith(se)
    if "endswith" in mods:
        return sa.endswith(se)
    return sa == se


def _match_selection(event: Any, sel: dict[str, Any]) -> bool:
    for key, expected in sel.items():
        fname, mods = _split_key(key)
        actual = event.get(fname)
        values = expected if isinstance(expected, list) else [expected]
        hits = (_match_value(actual, v, mods) for v in values)
        if not (all(hits) if "all" in mods else any(hits)):
            return False
    return True


class CompiledRule:
    def __init__(self, kind: str, definition: dict[str, Any]):
        validate_definition(kind, definition)
        self.kind = kind
        self.definition = definition
        self.selections = {k: v for k, v in definition.items() if k not in RESERVED}
        self.condition = _parse_condition(
            definition.get("condition") or " or ".join(self.selections), set(self.selections)
        )
        self.group_by: list[str] = definition.get("group_by", ["src_ip"])

    def matches(self, event: Any) -> bool:
        env = {name: _match_selection(event, sel) for name, sel in self.selections.items()}
        return self.condition(env)

    def _key(self, event: Any) -> str | None:
        parts = [_as_str(event.get(_split_key(g)[0])) for g in self.group_by]
        return None if any(p == "" for p in parts) else "|".join(parts)

    def evaluate(self, events: Sequence[Any]) -> list[RuleHit]:
        if self.kind == "match":
            return [
                RuleHit(
                    key=f"{e.src_ip or e.host}:{i}",
                    events=[i],
                    src_ip=e.src_ip,
                    host=e.host,
                    user=e.user,
                    evidence={"message": _as_str(e.get("message"))[:500]},
                )
                for i, e in enumerate(events)
                if self.matches(e)
            ]
        groups: dict[str, list[int]] = defaultdict(list)
        for i, e in enumerate(events):
            if self.matches(e):
                key = self._key(e)
                if key is not None:
                    groups[key].append(i)
        hits: list[RuleHit] = []
        for key, idxs in groups.items():
            idxs.sort(key=lambda i: _ts(events[i]))
            hit = self._threshold(events, key, idxs) if self.kind == "threshold" else self._beacon(events, key, idxs)
            if hit:
                first = events[hit.events[0]]
                hit.src_ip, hit.host, hit.user = first.src_ip, first.host, first.user
                hits.append(hit)
        return hits

    def _threshold(self, events: Sequence[Any], key: str, idxs: list[int]) -> RuleHit | None:
        d = self.definition
        threshold, window = d["threshold"], d["window_seconds"]
        distinct = d.get("distinct")
        start = 0
        best: tuple[int, int, int] | None = None  # (score, start, end)
        for end in range(len(idxs)):
            while (_ts(events[idxs[end]]) - _ts(events[idxs[start]])).total_seconds() > window:
                start += 1
            span = idxs[start : end + 1]
            score = len({_as_str(events[i].get(distinct)) for i in span}) if distinct else len(span)
            if score >= threshold and (best is None or score > best[0]):
                best = (score, start, end)
        if best is None:
            return None
        score, s, e = best
        span = idxs[s : e + 1]
        evidence: dict[str, Any] = {
            "count": len(span),
            "window_seconds": window,
            "threshold": threshold,
            "first_seen": _ts(events[span[0]]).isoformat(),
            "last_seen": _ts(events[span[-1]]).isoformat(),
            "users": sorted({_as_str(events[i].user) for i in span if events[i].user})[:20],
        }
        if distinct:
            evidence["distinct_field"] = distinct
            evidence["distinct_count"] = score
            evidence["distinct_values"] = sorted({_as_str(events[i].get(distinct)) for i in span})[:50]
        return RuleHit(key=key, events=span[:200], evidence=evidence)

    def _beacon(self, events: Sequence[Any], key: str, idxs: list[int]) -> RuleHit | None:
        d = self.definition
        if len(idxs) < int(d.get("min_events", 6)):
            return None
        times = [_ts(events[i]).timestamp() for i in idxs]
        intervals = [b - a for a, b in itertools.pairwise(times)]
        mean = statistics.fmean(intervals)
        if mean < float(d.get("min_interval_seconds", 5)):
            return None
        stdev = statistics.pstdev(intervals)
        jitter = stdev / mean if mean else 1.0
        if jitter > float(d.get("max_jitter_ratio", 0.15)):
            return None
        return RuleHit(
            key=key,
            events=idxs[:200],
            evidence={
                "connections": len(idxs),
                "mean_interval_seconds": round(mean, 2),
                "stdev_seconds": round(stdev, 2),
                "jitter_ratio": round(jitter, 4),
                "first_seen": _ts(events[idxs[0]]).isoformat(),
                "last_seen": _ts(events[idxs[-1]]).isoformat(),
            },
        )

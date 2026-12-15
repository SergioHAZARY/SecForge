"""Correspondance CWE -> OWASP Top 10 (2021), d'après les listes de mapping officielles OWASP."""

from __future__ import annotations

import re

OWASP_2021 = {
    "A01": "A01:2021-Broken Access Control",
    "A02": "A02:2021-Cryptographic Failures",
    "A03": "A03:2021-Injection",
    "A04": "A04:2021-Insecure Design",
    "A05": "A05:2021-Security Misconfiguration",
    "A06": "A06:2021-Vulnerable and Outdated Components",
    "A07": "A07:2021-Identification and Authentication Failures",
    "A08": "A08:2021-Software and Data Integrity Failures",
    "A09": "A09:2021-Security Logging and Monitoring Failures",
    "A10": "A10:2021-Server-Side Request Forgery",
}

_CWE_TO_OWASP: dict[int, str] = {}
_RAW = {
    "A01": [
        22,
        23,
        35,
        59,
        200,
        201,
        219,
        264,
        275,
        276,
        284,
        285,
        352,
        359,
        377,
        402,
        425,
        441,
        497,
        538,
        540,
        548,
        552,
        566,
        601,
        639,
        651,
        668,
        706,
        862,
        863,
        913,
        922,
        1275,
    ],
    "A02": [
        261,
        296,
        310,
        319,
        321,
        322,
        323,
        324,
        325,
        326,
        327,
        328,
        329,
        330,
        331,
        335,
        336,
        337,
        338,
        340,
        347,
        523,
        720,
        757,
        759,
        760,
        780,
        818,
        916,
    ],
    "A03": [
        20,
        74,
        75,
        77,
        78,
        79,
        80,
        83,
        87,
        88,
        89,
        90,
        91,
        93,
        94,
        95,
        96,
        97,
        98,
        99,
        100,
        113,
        116,
        138,
        184,
        470,
        471,
        564,
        610,
        643,
        644,
        652,
        917,
        1236,
        1321,
    ],
    "A04": [
        73,
        183,
        209,
        213,
        235,
        256,
        257,
        266,
        269,
        280,
        311,
        312,
        313,
        316,
        419,
        430,
        434,
        444,
        451,
        472,
        501,
        522,
        525,
        539,
        579,
        598,
        602,
        642,
        646,
        650,
        653,
        656,
        657,
        799,
        807,
        840,
        841,
        927,
        1021,
        1173,
    ],
    "A05": [2, 11, 13, 15, 16, 260, 315, 489, 520, 526, 537, 541, 547, 611, 614, 756, 776, 942, 1004, 1032, 1174],
    "A06": [937, 1035, 1104],
    "A07": [
        255,
        259,
        287,
        288,
        290,
        294,
        295,
        297,
        300,
        302,
        304,
        306,
        307,
        346,
        384,
        521,
        613,
        620,
        640,
        798,
        940,
        1216,
    ],
    "A08": [345, 353, 426, 494, 502, 565, 784, 829, 830, 915],
    "A09": [117, 223, 532, 778],
    "A10": [918],
}
for _cat, _cwes in _RAW.items():
    for _cwe in _cwes:
        _CWE_TO_OWASP.setdefault(_cwe, OWASP_2021[_cat])

_CWE_RE = re.compile(r"CWE[-_ ]?(\d+)", re.IGNORECASE)
_OWASP_RE = re.compile(r"\bA(0[1-9]|10):2021\b")


def normalize_cwe(value: str | int | None) -> str | None:
    if value is None:
        return None
    if isinstance(value, int):
        return f"CWE-{value}"
    m = _CWE_RE.search(value)
    return f"CWE-{int(m.group(1))}" if m else None


def owasp_from_cwe(cwe: str | None) -> str | None:
    if not cwe:
        return None
    m = _CWE_RE.search(cwe)
    return _CWE_TO_OWASP.get(int(m.group(1))) if m else None


def owasp_from_labels(labels: list[str] | None) -> str | None:
    """Extrait la catégorie 2021 de libellés Semgrep (« A03:2021 - Injection »)."""
    for label in labels or []:
        m = _OWASP_RE.search(label)
        if m:
            return OWASP_2021[f"A{m.group(1)}"]
    return None


def owasp_for(category: str, cwe: str | None, labels: list[str] | None = None) -> str | None:
    """Règle de décision : libellé explicite > CWE > catégorie de l'outil."""
    explicit = owasp_from_labels(labels)
    if explicit:
        return explicit
    from_cwe = owasp_from_cwe(cwe)
    if category in ("dependency", "image"):
        return OWASP_2021["A06"]  # composant vulnérable, quel que soit le CWE sous-jacent
    if from_cwe:
        return from_cwe
    if category == "secret":
        return OWASP_2021["A07"]  # CWE-798 identifiants codés en dur
    if category == "iac":
        return OWASP_2021["A05"]
    return None

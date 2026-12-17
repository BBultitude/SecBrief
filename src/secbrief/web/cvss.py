"""A CVSS vector read out in plain words, for the scores table (v2, v3.x and v4.0).

Only the base metrics are read. Temporal, threat and environmental metrics are ignored. Anything
that cannot be read in full (unknown version, value, missing or repeated metric) gives None, so
the page shows the raw vector alone rather than a wrong sentence."""

_CIA3 = {"H": "high", "L": "low", "N": "none"}
_CIA2 = {"C": "complete", "P": "partial", "N": "none"}
_AV3 = {"N": "over the network", "A": "from the same network", "L": "on the local machine",
        "P": "with physical access"}  # fmt: skip
_PR3 = {"N": "no login needed", "L": "a basic account", "H": "a privileged account"}
_AC3 = {"L": "low", "H": "high"}

_V3 = {
    "AV": _AV3,
    "AC": _AC3,
    "PR": _PR3,
    "UI": {"N": "no user action", "R": "user action needed"},
    "S": {"U": "", "C": ""},
    "C": _CIA3,
    "I": _CIA3,
    "A": _CIA3,
}
_V4 = {
    "AV": _AV3,
    "AC": _AC3,
    "AT": {"N": "no special conditions", "P": "special conditions needed"},
    "PR": _PR3,
    "UI": {"N": "no user action", "P": "the user must act", "A": "the user must act"},
    "VC": _CIA3,
    "VI": _CIA3,
    "VA": _CIA3,
    "SC": _CIA3,
    "SI": _CIA3,
    "SA": _CIA3,
}
_V2 = {
    "AV": {"L": "on the local machine", "A": "from the same network", "N": "over the network"},
    "AC": {"H": "high", "M": "medium", "L": "low"},
    "Au": {"M": "multiple logins", "S": "a single login", "N": "no login needed"},
    "C": _CIA2,
    "I": _CIA2,
    "A": _CIA2,
}


def _parse(parts: list[str], table: dict[str, dict[str, str]]) -> dict[str, str] | None:
    got: dict[str, str] = {}
    for part in parts:
        key, _, val = part.partition(":")
        if key in table:
            if key in got or val not in table[key]:
                return None
            got[key] = val
    return got if set(got) == set(table) else None


def _impact(m: dict[str, str], keys: tuple[str, str, str], words: dict[str, str]) -> str:
    c, i, a = (words[m[k]] for k in keys)
    return f"confidentiality {c}, integrity {i}, availability {a}"


def cvss_plain(vector: str | None) -> str | None:
    if not vector or len(vector) > 200:
        return None
    parts = vector.strip().strip("()").split("/")
    head = parts[0]
    if head.startswith("CVSS:"):
        version, parts = head[5:], parts[1:]
    else:
        version = "2"
    if version.startswith("3.") and version[2:] in ("0", "1"):
        m = _parse(parts, _V3)
        if m is None:
            return None
        text = (
            f"Attack: {_AV3[m['AV']]}, {_AC3[m['AC']]} complexity, {_PR3[m['PR']]}, "
            f"{_V3['UI'][m['UI']]}. Impact: {_impact(m, ('C', 'I', 'A'), _CIA3)}."
        )
        return text + (
            " The impact can reach beyond the vulnerable component." if m["S"] == "C" else ""
        )
    if version == "4.0":
        m = _parse(parts, _V4)
        if m is None:
            return None
        text = (
            f"Attack: {_AV3[m['AV']]}, {_AC3[m['AC']]} complexity, {_V4['AT'][m['AT']]}, "
            f"{_PR3[m['PR']]}, {_V4['UI'][m['UI']]}. "
            f"Impact: {_impact(m, ('VC', 'VI', 'VA'), _CIA3)}."
        )
        if any(m[k] != "N" for k in ("SC", "SI", "SA")):
            text += f" Other systems: {_impact(m, ('SC', 'SI', 'SA'), _CIA3)}."
        return text
    if version == "2":
        m = _parse(parts, _V2)
        if m is None:
            return None
        return (
            f"Attack: {_V2['AV'][m['AV']]}, {_V2['AC'][m['AC']]} complexity, "
            f"{_V2['Au'][m['Au']]}. Impact: {_impact(m, ('C', 'I', 'A'), _CIA2)}."
        )
    return None

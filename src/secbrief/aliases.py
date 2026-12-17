"""Product aliases for search (Design-v3 §7.13, N3-05).

`config/aliases.yaml` ships with the repository; an optional `/data/aliases.yaml` is MERGED into it
by group id (the one config file that is not replaced wholesale). A query that contains an alias
term also searches the group's other terms. Files are validated at start-up and an invalid one stops
the app, like `feeds.yaml`."""

import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from secbrief.keyword import check_keyword
from secbrief.news.text import MAX_QUERY_WORDS, query_words

ALIASES_FILE = "aliases.yaml"
DEFAULT_ALIASES = Path(__file__).resolve().parents[2] / "config" / ALIASES_FILE
MAX_BYTES = 256 * 1024  # DC4-09: Design-v3 §7.13 said 64 KB; the full shipped set needs more
MAX_GROUPS = 2000
MAX_ALTERNATIVES = 8  # the query as typed plus at most seven alias alternatives
MIN_TERMS, MAX_TERMS = 2, 8
_ID = re.compile(r"^[a-z0-9-]{1,64}$")
_KEYS = {"id", "terms", "source", "note"}
# shortcut: a short list of generic single words, not a dictionary. A one-word term in this list is
# refused (it would match half the catalogue). The TASK-045 verification rule (an expansion may not
# double any term's NVD count) is the real backstop; extend the list when a bad term gets through.
GENERIC_WORDS = frozenset(
    "access admin agent center centre client cloud connect console control data desktop enterprise "
    "exchange gateway identity mail management manager mobile monitor network office platform "
    "portal remote secure security server service services studio suite system systems web".split()
)


class AliasError(ValueError):
    """An aliases file is invalid. Raised at load time so a bad file is never half-applied."""


@dataclass(frozen=True)
class AliasGroup:
    id: str
    terms: tuple[str, ...]
    source: str
    note: str = ""

    @property
    def sequences(self) -> tuple[tuple[str, ...], ...]:
        """Each term as the word sequence the search tokeniser produces."""
        return tuple(tuple(query_words(t)) for t in self.terms)


@dataclass(frozen=True)
class Expansion:
    """Word sequences to search (the query as typed first) and the extras to tell the visitor."""

    alternatives: tuple[tuple[str, ...], ...]
    also_searched: tuple[str, ...]


def _read(path: Path) -> Any:
    try:
        if path.stat().st_size > MAX_BYTES:
            raise AliasError(f"{path.name}: larger than {MAX_BYTES // 1024} KB")
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError, OSError) as exc:
        raise AliasError(f"{path.name}: cannot read as YAML ({type(exc).__name__})") from None


def _term(raw: Any) -> tuple[str | None, str | None]:
    """(normalised term, None) or (None, problem). Lower-cased with single spaces, then the
    keyword rules; one common English word on its own is refused."""
    if not isinstance(raw, str):
        return None, "a term must be text"
    term, reason = check_keyword(raw)
    if term is None:
        return None, f"term {raw!r}: {reason}"
    words = query_words(term)
    if not words:
        return None, f"term {raw!r}: has no searchable word"
    if len(words) == 1 and words[0] in GENERIC_WORDS:
        return None, f"term {raw!r}: a single common word is too broad; qualify it"
    return term, None


def _groups(path: Path, *, local: bool) -> tuple[list[AliasGroup], set[str]]:
    """Validate one file: (groups to add or replace, ids to disable). Every problem is reported."""
    doc = _read(path)
    if doc is None:
        return [], set()
    entries = doc.get("groups") or [] if isinstance(doc, dict) else None
    if not isinstance(entries, list):
        raise AliasError(f"{path.name}: expected a top-level 'groups' list")
    if doc.get("version") != 1:
        raise AliasError(f"{path.name}: 'version' must be 1")
    problems: list[str] = []
    groups: list[AliasGroup] = []
    disabled: set[str] = set()
    seen: set[str] = set()
    for i, e in enumerate(entries, 1):
        where, before = f"{path.name} group #{i}", len(problems)
        if not isinstance(e, dict):
            problems.append(f"{where}: must be a mapping")
            continue
        gid = e.get("id")
        if not (isinstance(gid, str) and _ID.match(gid)):
            problems.append(
                f"{where}: 'id' must be lower-case letters, digits and hyphens (max 64)"
            )
            continue
        where = f"{path.name} group {gid!r}"
        if gid in seen:
            problems.append(f"{where}: duplicate id")
        seen.add(gid)
        if "disable" in e:
            if not local:
                problems.append(f"{where}: 'disable' is only allowed in /data/{ALIASES_FILE}")
            elif e["disable"] is not True or set(e) != {"id", "disable"}:
                problems.append(f"{where}: a disable entry is just 'id' and 'disable: true'")
            else:
                disabled.add(gid)
            continue
        if extra := set(e) - _KEYS:
            problems.append(f"{where}: unknown key(s) {sorted(extra)}")
        raw_terms = e.get("terms")
        terms: list[str] = []
        if not isinstance(raw_terms, list) or not MIN_TERMS <= len(raw_terms) <= MAX_TERMS:
            problems.append(f"{where}: 'terms' must be a list of {MIN_TERMS} to {MAX_TERMS} terms")
        else:
            for raw in raw_terms:
                term, problem = _term(raw)
                if problem:
                    problems.append(f"{where}: {problem}")
                elif term:
                    terms.append(term)
        source, note = e.get("source"), e.get("note", "")
        parts = urlsplit(source) if isinstance(source, str) else None
        if not (parts and parts.scheme == "https" and parts.hostname and not parts.username):
            problems.append(f"{where}: 'source' must be an absolute https URL")
        if not isinstance(note, str) or len(note) > 200:
            problems.append(f"{where}: 'note' must be text of at most 200 characters")
        if len(problems) == before:
            groups.append(AliasGroup(gid, tuple(terms), str(source), note))
    if problems:
        raise AliasError("; ".join(problems))
    return groups, disabled


def load_aliases(data_dir: Path, shipped: Path | None = DEFAULT_ALIASES) -> "Aliases":
    """Shipped groups merged with `/data/aliases.yaml`: a local group with a shipped group's id
    replaces it, `disable: true` removes it, others are added after. A term is in one group only."""
    merged: dict[str, AliasGroup] = {}
    if shipped is not None and shipped.exists():
        merged = {g.id: g for g in _groups(shipped, local=False)[0]}
    custom = data_dir / ALIASES_FILE
    if custom.exists():
        added, disabled = _groups(custom, local=True)
        for gid in disabled:
            merged.pop(
                gid, None
            )  # shortcut: an unknown id is ignored (an upgrade may rename a group)
        merged.update((g.id, g) for g in added)
    if len(merged) > MAX_GROUPS:
        raise AliasError(f"{len(merged)} groups after merging; the limit is {MAX_GROUPS}")
    owner: dict[tuple[str, ...], str] = {}
    problems = []
    for g in merged.values():
        for term, seq in zip(g.terms, g.sequences, strict=True):
            if seq in owner and owner[seq] != g.id:
                problems.append(f"term {term!r} is in both {owner[seq]!r} and {g.id!r}")
            owner.setdefault(seq, g.id)
    if problems:
        raise AliasError("aliases: " + "; ".join(problems))
    return Aliases(tuple(merged.values()))


def _find(words: Sequence[str], seq: tuple[str, ...]) -> int:
    """Index where `seq` occurs in `words` as whole words, or -1."""
    n = len(seq)
    for i in range(len(words) - n + 1):
        if tuple(words[i : i + n]) == seq:
            return i
    return -1


class Aliases:
    def __init__(self, groups: Sequence[AliasGroup] = ()) -> None:
        self.groups = tuple(groups)

    def expand(self, words: Sequence[str]) -> Expansion:
        """The query as typed, then one alternative per other term of each group whose term appears
        in it as whole words. At most 8 alternatives.

        shortcut: one substitution per alternative, never a combination of several groups; add a
        cross-product only if a real query needs it."""
        alts: list[tuple[str, ...]] = [tuple(words)] if words else []
        for g in self.groups if words else ():
            seqs = g.sequences
            found = [(len(seq), i, _find(words, seq)) for i, seq in enumerate(seqs)]
            found = [h for h in found if h[2] >= 0]
            if not found:
                continue
            _, i, at = max(found, key=lambda h: h[0])  # longest term: "nutanix ahv" beats "ahv"
            for j, other in enumerate(seqs):
                if j == i:
                    continue
                alt = (*words[:at], *other, *words[at + len(seqs[i]) :])[:MAX_QUERY_WORDS]
                if alt not in alts:
                    alts.append(alt)
                if len(alts) >= MAX_ALTERNATIVES:
                    return Expansion(tuple(alts), tuple(" ".join(a) for a in alts[1:]))
        return Expansion(tuple(alts), tuple(" ".join(a) for a in alts[1:]))


def expand_query(q: str, aliases: Aliases | None) -> Expansion:
    """The word sequences to search for `q`: just the query when there are no aliases."""
    words = query_words(q)
    if aliases is None:
        return Expansion((tuple(words),) if words else (), ())
    return aliases.expand(words)

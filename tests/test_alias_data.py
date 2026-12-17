"""TASK-045: the shipped alias list, and the Appendix B verification rule used to compile it.

`verify_group` is the rule itself. The compile run (a script outside the repo) imports it and applies it to
the full local NVD copy and KEV catalogue; these tests prove the rule and check the shipped file's shape."""

from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest
from sqlalchemy import Engine

from secbrief.aliases import (
    DEFAULT_ALIASES,
    MAX_BYTES,
    Aliases,
    AliasGroup,
    load_aliases,
)
from secbrief.connectors.nvd_list import NvdRecord
from secbrief.services.nvd_search import search_nvd
from secbrief.storage.datasets import Datasets
from secbrief.storage.db import open_db
from secbrief.storage.nvd_mirror import NvdMirrorStore

TS = "2026-02-01T10:00:00Z"


# --- the Appendix B rule -----------------------------------------------------------------------
@dataclass(frozen=True)
class TermCount:
    term: str
    alone: int  # NVD index results for the term by itself
    expanded: int  # results once the group is applied (the term OR its group's other terms)

    @property
    def more_than_doubles(self) -> bool:
        return self.expanded > 2 * self.alone


@dataclass(frozen=True)
class GroupCheck:
    group_id: str
    terms: tuple[TermCount, ...]
    kev_hits: int  # KEV entries matching any term

    @property
    def matches_a_cve(self) -> bool:
        """At least one term matches at least one CVE (the NVD index or the KEV catalogue)."""
        return self.kev_hits > 0 or any(t.alone > 0 for t in self.terms)

    @property
    def flagged(self) -> tuple[str, ...]:
        """Terms whose expansion more than doubles their result count: needs the owner's agreement."""
        return tuple(t.term for t in self.terms if t.more_than_doubles)


def verify_group(engine: Engine, group: AliasGroup) -> GroupCheck:
    """Design-v3 Appendix B, Verification: checked against the local NVD copy and KEV catalogue."""
    aliases = Aliases([group])
    counts = tuple(
        TermCount(
            term,
            search_nvd(engine, term, limit=1)[0],
            search_nvd(engine, term, limit=1, aliases=aliases)[0],
        )
        for term in group.terms
    )
    kev = Datasets(engine)
    hits = sum(kev.search_kev([tuple(t.split())], limit=1)[0] for t in group.terms)
    return GroupCheck(group.id, counts, hits)


def make_group(*terms: str, gid: str = "g") -> AliasGroup:
    return AliasGroup(gid, tuple(terms), "https://example.com/rename")


@pytest.fixture
def engine(tmp_path: Path) -> Iterator[Engine]:
    e = open_db(tmp_path)
    descriptions = [
        *[f"Contoso Widget Pro flaw {i}" for i in range(2)],  # 2 records name the old product
        *[f"Fabrikam Gadget flaw {i}" for i in range(7)],  # 7 name the new one
        "Unrelated record",
    ]
    NvdMirrorStore(e).write_page(
        [
            NvdRecord(
                cve_id=f"CVE-2026-{2000 + i}", description=d, published_at=TS,
                last_modified_at=TS, vuln_status="Analyzed", is_rejected=False,
                cvss_version=None, cvss_score=None, cvss_severity=None,
            )  # fmt: skip
            for i, d in enumerate(descriptions)
        ],
        TS, mode="incremental", total_results=len(descriptions),
        last_success_at=TS, last_attempt_at=TS, last_error=None,
    )  # fmt: skip
    Datasets(e).upsert_kev(
        [{
            "cve_id": "CVE-2026-0001", "vendor": "Fabrikam", "product": "Gadget Cloud", "name": "Flaw",
            "date_added": "2026-12-01", "due_date": "2027-01-01", "known_ransomware_use": "Unknown",
            "required_action": "act", "notes": "n",
        }],
        min_rows=1,
    )  # fmt: skip
    yield e
    e.dispose()


def test_a_group_whose_terms_match_cves_passes(engine: Engine) -> None:
    check = verify_group(engine, make_group("contoso widget pro", "fabrikam gadget"))
    assert check.matches_a_cve
    assert {t.term: t.alone for t in check.terms} == {"contoso widget pro": 2, "fabrikam gadget": 7}


def test_a_group_with_no_cve_for_any_term_fails(engine: Engine) -> None:
    check = verify_group(engine, make_group("nosuchproduct", "alsomissing"))
    assert not check.matches_a_cve and check.kev_hits == 0 and check.flagged == ()


def test_a_kev_match_alone_satisfies_the_rule(engine: Engine) -> None:
    check = verify_group(engine, make_group("gadget cloud", "gadget platform"))
    assert check.kev_hits == 1 and check.matches_a_cve
    assert all(t.alone == 0 for t in check.terms)  # not in the NVD index at all


def test_expansion_that_more_than_doubles_a_terms_count_is_flagged(engine: Engine) -> None:
    check = verify_group(engine, make_group("contoso widget pro", "fabrikam gadget"))
    counts = {t.term: (t.alone, t.expanded) for t in check.terms}
    assert counts == {"contoso widget pro": (2, 9), "fabrikam gadget": (7, 9)}
    assert check.flagged == ("contoso widget pro",)  # 2 -> 9 more than doubles; 7 -> 9 does not


def test_equal_or_up_to_double_is_not_flagged(engine: Engine) -> None:
    same = verify_group(engine, make_group("fabrikam gadget", "gadget"))  # same records either way
    assert same.flagged == ()
    exactly_double = TermCount("t", alone=3, expanded=6)
    assert not exactly_double.more_than_doubles and TermCount("t", 3, 7).more_than_doubles


# --- the shipped file ----------------------------------------------------------------------------
def test_the_shipped_file_loads_with_the_real_loader_and_every_group_is_sourced() -> None:
    aliases = load_aliases(Path("/nonexistent"), DEFAULT_ALIASES)
    ids = [g.id for g in aliases.groups]
    assert len(ids) == len(set(ids)) >= 4
    terms = [t for g in aliases.groups for t in g.terms]
    assert len(terms) == len(set(terms))  # a term belongs to one group only
    for g in aliases.groups:
        assert g.source.startswith("https://") and "." in g.source.split("/")[2], g.id
        assert 2 <= len(g.terms) <= 8 and (g.note is None or len(g.note) <= 200), g.id


def test_the_shipped_file_leaves_headroom_under_the_size_limit() -> None:
    assert DEFAULT_ALIASES.stat().st_size <= MAX_BYTES * 0.9

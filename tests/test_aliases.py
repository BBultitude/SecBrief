"""TASK-044: product aliases (Design-v3 §7.13): validation, merge rules and query expansion."""

from pathlib import Path

import pytest
from helpers import Upstream, make_client

from secbrief.aliases import (
    DEFAULT_ALIASES,
    AliasError,
    Aliases,
    AliasGroup,
    expand_query,
    load_aliases,
)
from secbrief.news.text import fts_match

SRC = "https://example.com/rename"


def group(gid: str, *terms: str) -> str:
    quoted = ", ".join(f'"{t}"' for t in terms)
    return f'  - id: {gid}\n    terms: [{quoted}]\n    source: "{SRC}"\n'


def write(path: Path, *groups: str) -> Path:
    path.write_text("version: 1\ngroups:\n" + "".join(groups), encoding="utf-8")
    return path


def load(tmp_path: Path, shipped: str = "", local: str | None = None) -> Aliases:
    ship = write(tmp_path / "shipped.yaml", *([shipped] if shipped else []))
    data = tmp_path / "data"
    data.mkdir()
    if local is not None:
        write(data / "aliases.yaml", local)
    return load_aliases(data, ship)


def test_the_shipped_file_is_valid_and_keeps_the_four_appendix_b_examples() -> None:
    aliases = load_aliases(Path("/nonexistent"), DEFAULT_ALIASES)  # the full list: TASK-045
    ids = {g.id for g in aliases.groups}
    assert {"connectwise-screenconnect", "entra-id", "ivanti-connect-secure", "nutanix-ahv"} <= ids
    assert all(g.source.startswith("https://") for g in aliases.groups)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        (group("Bad_Id", "aa", "bb"), "'id'"),
        (group("ok", "only one"), "'terms'"),
        (group("ok", *[f"term{i}" for i in range(9)]), "'terms'"),
        (group("ok", "exchange", "ms exchange"), "too broad"),
        (group("ok", "bad!term", "other"), "letters, digits"),
        (group("ok", "x", "other"), "2 to 64"),
        (group("ok", "CVE-2021-44228", "other"), "CVE id"),
        (group("ok", "one two three four five", "other"), "at most 4 words"),
        ('  - id: ok\n    terms: ["aa", "bb"]\n    source: "http://example.com"\n', "https URL"),
        (
            '  - id: ok\n    terms: ["aa", "bb"]\n    source: "https://x"\n    colour: red\n',
            "unknown",
        ),
        (group("ok", "aa", "bb") + group("ok", "cc", "dd"), "duplicate id"),
        (group("ok", "aa", "bb") + "    disable: true\n", "only allowed in /data"),
    ],
)
def test_invalid_shipped_files_are_refused_with_the_problem_named(
    tmp_path: Path, text: str, message: str
) -> None:
    with pytest.raises(AliasError, match=message):
        load(tmp_path, text)


def test_all_problems_are_reported_together(tmp_path: Path) -> None:
    with pytest.raises(AliasError) as exc:
        load(tmp_path, group("a", "exchange", "x") + group("B", "aa", "bb"))
    assert str(exc.value).count(";") >= 2


def test_bad_yaml_wrong_shape_wrong_version_and_big_files_are_refused(tmp_path: Path) -> None:
    for body, message in [
        (": : :\n  - [", "cannot read"),
        ("version: 1\ngroups: nope\n", "'groups' list"),
        ("version: 2\ngroups: []\n", "'version'"),
        ("version: 1\n# " + "x" * 300_000 + "\n", "larger than"),
    ]:
        f = tmp_path / "shipped.yaml"
        f.write_text(body, encoding="utf-8")
        with pytest.raises(AliasError, match=message):
            load_aliases(tmp_path, f)


def test_data_groups_are_merged_with_the_shipped_ones(tmp_path: Path) -> None:
    shipped = group("a", "aa one", "aa two") + group("b", "bb one", "bb two")
    local = group("b", "bb new", "bb newer") + group("c", "cc one", "cc two")
    merged = load(tmp_path, shipped, local)
    assert [g.id for g in merged.groups] == ["a", "b", "c"]  # b replaced in place, c added after
    assert {g.id: g.terms for g in merged.groups}["b"] == ("bb new", "bb newer")


def test_a_data_disable_entry_removes_a_shipped_group_and_unknown_ids_are_ignored(
    tmp_path: Path,
) -> None:
    shipped = group("a", "aa one", "aa two") + group("b", "bb one", "bb two")
    local = "  - id: a\n    disable: true\n  - id: nope\n    disable: true\n"
    assert [g.id for g in load(tmp_path, shipped, local).groups] == ["b"]


def test_a_term_may_belong_to_one_group_only(tmp_path: Path) -> None:
    with pytest.raises(AliasError, match="in both"):
        load(tmp_path, group("a", "shared term", "aa"), group("b", "Shared  Term", "bb"))


def test_a_data_group_that_replaces_the_owner_frees_its_terms(tmp_path: Path) -> None:
    shipped = group("a", "shared term", "aa")
    local = group("a", "other term", "bb") + group("b", "shared term", "cc")
    assert [g.id for g in load(tmp_path, shipped, local).groups] == ["a", "b"]


def test_an_invalid_data_file_stops_start_up_with_the_message(tmp_path: Path) -> None:
    (tmp_path / "aliases.yaml").write_text("version: 1\ngroups:\n  - id: Bad\n", encoding="utf-8")
    with pytest.raises(AliasError, match="'id'"):
        for _ in make_client(tmp_path, Upstream()):
            pass


def aliases_of(*groups: tuple[str, ...]) -> Aliases:
    return Aliases([AliasGroup(f"g{i}", g, SRC) for i, g in enumerate(groups)])


def test_expansion_is_whole_word_case_insensitive_and_lists_the_query_first() -> None:
    a = aliases_of(("screenconnect", "connectwise control"))
    e = expand_query("ScreenConnect RCE", a)
    assert e.alternatives == (("screenconnect", "rce"), ("connectwise", "control", "rce"))
    assert e.also_searched == ("connectwise control rce",)
    assert expand_query("screenconnects", a).also_searched == ()  # not a whole word
    assert expand_query("nothing here", a).alternatives == (("nothing", "here"),)
    assert expand_query("", a).alternatives == ()


def test_the_longest_matching_term_is_the_one_replaced() -> None:
    a = aliases_of(("ahv", "acropolis hypervisor", "nutanix ahv"))
    assert expand_query("nutanix ahv", a).also_searched == ("ahv", "acropolis hypervisor")


def test_expansion_is_capped_at_eight_alternatives_with_the_query_first() -> None:
    a = aliases_of(tuple(f"name{i}" for i in range(8)), ("name0", "other"))
    e = expand_query("name0", a)
    assert len(e.alternatives) == 8 and e.alternatives[0] == ("name0",)
    assert ("other",) not in e.alternatives  # the cap stops a later group


def test_several_groups_each_add_their_own_alternatives() -> None:
    a = aliases_of(("aa", "alpha"), ("bb", "beta"))
    assert expand_query("aa bb", a).alternatives == (
        ("aa", "bb"),
        ("alpha", "bb"),
        ("aa", "beta"),
    )


def test_fts_match_ors_alternatives_and_quotes_every_word() -> None:
    assert fts_match([("a", "b"), ("c",)]) == '("a" "b") OR ("c")'
    assert fts_match([("a", "b")]) == '"a" "b"'
    assert fts_match([]) is None and fts_match([()]) is None

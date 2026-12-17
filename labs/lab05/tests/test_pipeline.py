import json
from pathlib import Path

import pandas as pd
import pytest

from labs.lab05.analysis import analyze, clean_data, correlation
from labs.lab05.main import run
from labs.lab05.parsing import RAW_COLUMNS, parse_page


def card(record_id="A", group="group-1", x="1", y="10", observed="2026-10-19"):
    y_html = "" if y is None else f'<span class="y">{y}</span>'
    return (
        f'<article class="measurement featured" data-id="{record_id}">'
        f'<h2>Observation <span>1</span></h2><time datetime="{observed}">date</time>'
        f'<span class="group">{group}</span><span class="x">{x}</span>{y_html}'
        "</article>"
    )


def page(*cards):
    return '<main id="measurements">' + "".join(cards) + "</main>"


def raw_table(*cards):
    return pd.DataFrame(parse_page(page(*cards), "page_1.html"), columns=RAW_COLUMNS)


def write_pages(path: Path, first: str, second: str):
    path.mkdir()
    (path / "page_1.html").write_text(first, encoding="utf-8")
    (path / "page_2.html").write_text(second, encoding="utf-8")


def test_parse():
    html = card("outside") + page(card(" inside ", x=" 12,5 ", y=None))
    records = parse_page(html, "page_1.html")
    assert records == [
        {
            "source_file": "page_1.html",
            "card_index": 1,
            "record_id": "inside",
            "observed_at": "2026-10-19",
            "group": "group-1",
            "x": "12,5",
            "y": "",
        }
    ]


@pytest.mark.parametrize("html", ["", card(), page()])
def test_invalid_html_structure(html):
    with pytest.raises(ValueError, match="missing"):
        parse_page(html, "page_1.html")


def test_clean_and_missing():
    raw = raw_table(
        card("A", x="12,5", y="0"),
        card("B", y="—"),
        card("C", y=None),
        card("D", y="abc"),
    )
    clean, rejected, quality = clean_data(raw)
    assert clean["record_id"].tolist() == ["A", "B", "C"]
    assert clean["x"].iloc[0] == pytest.approx(12.5)
    assert clean["y"].iloc[0] == 0
    assert clean["y"].isna().sum() == 2
    assert rejected["record_id"].tolist() == ["D"]
    assert rejected["reason"].tolist() == ["invalid y"]
    assert quality == {
        "raw_count": 4,
        "rejected_count": 1,
        "duplicate_count": 0,
        "clean_count": 3,
        "missing_y_count": 2,
    }


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    [
        ({"record_id": ""}, "missing record_id"),
        ({"observed": "2026-02-30"}, "invalid observed_at"),
        ({"observed": "2026-1-01"}, "invalid observed_at"),
        ({"group": "group-5"}, "invalid group"),
        ({"x": "-1"}, "invalid x"),
        ({"x": ""}, "invalid x"),
        ({"x": "NaN"}, "invalid x"),
        ({"x": "inf"}, "invalid x"),
        ({"y": "-1"}, "invalid y"),
        ({"y": "NaN"}, "invalid y"),
        ({"y": "inf"}, "invalid y"),
    ],
)
def test_invalid_records(kwargs, reason):
    clean, rejected, quality = clean_data(raw_table(card(**kwargs)))
    assert clean.empty
    assert rejected["reason"].tolist() == [reason]
    assert quality["rejected_count"] == 1


def test_duplicate_first_valid():
    first = parse_page(page(card("A", x="-1"), card("A", x="2")), "page_1.html")
    second = parse_page(page(card("A", x="7")), "page_2.html")
    clean, rejected, quality = clean_data(pd.DataFrame(first + second))
    assert len(rejected) == 1
    assert clean["x"].tolist() == [2.0]
    assert clean["source_file"].tolist() == ["page_1.html"]
    assert clean["card_index"].tolist() == [2]
    assert quality["duplicate_count"] == 1


def test_control_example():
    raw = raw_table(
        card("A", x="1", y="10"),
        card("B", x="2", y=None),
        card("C", x="3", y="30"),
    )
    _, _, groups, summary = analyze(raw, 12, 30)
    row = groups.iloc[0]
    assert row["rows"] == 3
    assert row["known_y"] == 2
    assert row["missing_y"] == 1
    assert row["mean_y"] == pytest.approx(20)
    assert row["median_y"] == pytest.approx(20)
    assert row["above_count"] == 1
    assert summary["numpy_summary"] == {"mean_y": 20.0, "std_y": 10.0}
    expected = {"pairs": 2, "r": None, "status": "insufficient_data"}
    assert summary["correlation"]["overall"] == expected
    assert summary["correlation"]["by_group"]["group-1"] == expected


def test_negative_correlation():
    frame = pd.DataFrame({"x": [1, 2, 3, 4], "y": [3, 2, 1, None]})
    result = correlation(frame)
    assert result["status"] == "ok"
    assert result["pairs"] == 3
    assert result["r"] == pytest.approx(-1)


@pytest.mark.parametrize("x,y", [([2, 2, 2], [1, 2, 3]), ([1, 2, 3], [2, 2, 2])])
def test_constant_correlation(x, y):
    result = correlation(pd.DataFrame({"x": x, "y": y}))
    assert result == {"pairs": 3, "r": None, "status": "constant_input"}


def test_all_missing():
    raw = raw_table(card("A", y=None), card("B", y="—"))
    _, _, groups, summary = analyze(raw, 12, 35)
    assert groups["above_count"].tolist() == [0]
    assert groups["mean_y"].isna().all()
    assert groups["median_y"].isna().all()
    assert summary["numpy_summary"] == {"mean_y": None, "std_y": None}
    assert summary["correlation"]["overall"] == {
        "pairs": 0,
        "r": None,
        "status": "insufficient_data",
    }


def test_run(tmp_path):
    source = tmp_path / "data"
    target = tmp_path / "results"
    write_pages(
        source,
        page(card("A", x="1", y="35"), card("B", x="2", y="—")),
        page(card("C", x="3", y="40"), card("D", x="4", y="50")),
    )
    summary = run(source, target)
    assert summary["variant"] == 12
    assert summary["threshold"] == 35
    assert {p.name for p in target.iterdir()} == {
        "clean.csv",
        "rejected.csv",
        "group_summary.csv",
        "summary.json",
    }
    assert json.loads((target / "summary.json").read_text()) == summary
    assert pd.read_csv(target / "group_summary.csv")["above_count"].tolist() == [3]
    assert pd.read_csv(target / "rejected.csv").columns.tolist() == RAW_COLUMNS + [
        "reason"
    ]
    assert (
        pd.read_csv(target / "clean.csv")["observed_at"].tolist() == ["2026-10-19"] * 4
    )
    with pytest.raises(ValueError, match="new or empty"):
        run(source, target)


def test_missing_file(tmp_path):
    target = tmp_path / "results"
    with pytest.raises(ValueError, match="page_1.html"):
        run(tmp_path / "missing", target)
    assert not target.exists()


def test_invalid_utf8(tmp_path):
    source = tmp_path / "data"
    target = tmp_path / "results"
    write_pages(source, page(card("A")), page(card("B")))
    (source / "page_2.html").write_bytes(b"\xff")
    with pytest.raises(ValueError, match="page_2.html"):
        run(source, target)
    assert not target.exists()


def test_no_valid_records(tmp_path):
    source = tmp_path / "data"
    target = tmp_path / "results"
    write_pages(source, page(card("A", x="invalid")), page(card("B", y="invalid")))
    with pytest.raises(ValueError, match="no valid records"):
        run(source, target)
    assert not target.exists()


def test_nonfinite_numpy_result(tmp_path):
    source = tmp_path / "data"
    target = tmp_path / "results"
    write_pages(source, page(card("A", y="1e308")), page(card("B", y="1e308")))
    with pytest.raises(ValueError, match="non-finite NumPy result"):
        run(source, target)
    assert not target.exists()

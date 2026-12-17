"""Run Lab 05 for variant 12."""

import argparse
import json
import sys
from pathlib import Path

import pandas as pd

from labs.lab05.analysis import analyze
from labs.lab05.parsing import RAW_COLUMNS, parse_page
from shared.student import VARIANT_NUMBER

THRESHOLD = 35


def run(input_dir: Path, output_dir: Path) -> dict:
    if VARIANT_NUMBER != 12:
        raise ValueError("this lab implements only variant 12")

    if output_dir.exists() and (not output_dir.is_dir() or any(output_dir.iterdir())):
        raise ValueError(f"{output_dir}: output directory must be new or empty")

    records = []
    for filename in ("page_1.html", "page_2.html"):
        path = input_dir / filename
        try:
            html = path.read_text(encoding="utf-8")
            records.extend(parse_page(html, filename))
        except (OSError, UnicodeError, ValueError) as error:
            raise ValueError(f"{path}: {error}") from error

    raw = pd.DataFrame(records, columns=RAW_COLUMNS)
    try:
        clean, rejected, grouped, summary = analyze(raw, VARIANT_NUMBER, THRESHOLD)
        serialized = json.dumps(summary, ensure_ascii=False, indent=2, allow_nan=False)
    except (ValueError, ArithmeticError) as error:
        raise ValueError(f"{input_dir}: {error}") from error

    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        # Check again before writing in case the directory changed during analysis.
        if any(output_dir.iterdir()):
            raise ValueError(f"{output_dir}: output directory must be empty")
        for filename, table in (
            ("clean.csv", clean),
            ("rejected.csv", rejected),
            ("group_summary.csv", grouped),
        ):
            table.to_csv(
                output_dir / filename, index=False, encoding="utf-8", na_rep=""
            )
        (output_dir / "summary.json").write_text(serialized + "\n", encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise ValueError(
            f"{output_dir}: write failed; results may be incomplete: {error}"
        ) from error

    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Lab 05: air quality, variant 12")
    parser.add_argument("--input-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()

    try:
        summary = run(args.input_dir, args.output_dir)
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    print(f"Results saved: {args.output_dir}")
    print(json.dumps(summary, indent=2, ensure_ascii=False, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

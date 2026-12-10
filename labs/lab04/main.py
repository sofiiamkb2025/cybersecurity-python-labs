"""CLI для аналізу CVE за номером варіанта студента."""

import argparse
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_ID_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


def load_response(path: str | Path) -> object:
    """Читає UTF-8 JSON-файл із локальною відповіддю NVD."""
    with Path(path).open("r", encoding="utf-8") as source:
        return json.load(source)


def main(argv: Sequence[str] | None = None) -> int:
    """Парсить CLI, друкує один JSON-звіт і повертає код 0, 1 або 2."""
    parser = argparse.ArgumentParser(description="Аналіз вразливості за NVD CVE API")
    parser.add_argument("--cve", required=True, help="Ідентифікатор CVE")
    parser.add_argument("--input", help="Шлях до локальної відповіді NVD у JSON")
    args = parser.parse_args(argv)

    if CVE_ID_PATTERN.fullmatch(args.cve) is None:
        parser.error("--cve має формат CVE-YYYY-NNNN (не менше 4 цифр у кінці)")
    if type(VARIANT_NUMBER) is not int or not 1 <= VARIANT_NUMBER <= 15:
        print(
            "Помилка: номер варіанта має бути цілим числом від 1 до 15.",
            file=sys.stderr,
        )
        return 2

    try:
        payload = (
            load_response(args.input)
            if args.input is not None
            else api_client.fetch_response(args.cve)
        )
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, VARIANT_NUMBER)
    except api_client.ApiClientError as exc:
        print(f"Помилка запиту: {exc}", file=sys.stderr)
        return 1
    except (OSError, UnicodeError) as exc:
        print(f"Помилка читання файла: {type(exc).__name__}.", file=sys.stderr)
        return 1
    except json.JSONDecodeError:
        print("Помилка: локальний файл містить некоректний JSON.", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"Помилка перевірки даних: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(report, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

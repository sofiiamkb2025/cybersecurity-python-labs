"""Валідація NVD JSON і застосування навчального правила варіанта."""

import math
from typing import Any, NoReturn

# threshold, field, expected
VARIANT_RULES: dict[int, tuple[float, str, str]] = {
    1: (7.0, "attackVector", "NETWORK"),
    2: (8.0, "attackComplexity", "LOW"),
    3: (7.0, "privilegesRequired", "NONE"),
    4: (8.0, "userInteraction", "NONE"),
    5: (7.0, "confidentialityImpact", "HIGH"),
    6: (7.0, "integrityImpact", "HIGH"),
    7: (7.0, "availabilityImpact", "HIGH"),
    8: (9.0, "scope", "CHANGED"),
    9: (5.0, "attackVector", "LOCAL"),
    10: (6.0, "privilegesRequired", "LOW"),
    11: (6.0, "userInteraction", "REQUIRED"),
    12: (6.0, "confidentialityImpact", "LOW"),
    13: (6.0, "integrityImpact", "LOW"),
    14: (6.0, "availabilityImpact", "LOW"),
    15: (8.0, "attackComplexity", "HIGH"),
}

FIELD_VALUES: dict[str, set[str]] = {
    "attackVector": {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"},
    "attackComplexity": {"LOW", "HIGH"},
    "privilegesRequired": {"NONE", "LOW", "HIGH"},
    "userInteraction": {"NONE", "REQUIRED"},
    "scope": {"UNCHANGED", "CHANGED"},
    "confidentialityImpact": {"NONE", "LOW", "HIGH"},
    "integrityImpact": {"NONE", "LOW", "HIGH"},
    "availabilityImpact": {"NONE", "LOW", "HIGH"},
}


def _invalid_nvd_data(message: str) -> NoReturn:
    """Завжди піднімає ValueError для некоректних даних NVD."""
    raise ValueError(message)


def _optional_nonempty_string(data: dict, key: str) -> str | None:
    """Повертає відсутнє поле як None; відхиляє некоректне наявне."""
    if key not in data:
        return None
    value = data[key]
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Поле {key} має бути непорожнім рядком.")
    return value


def _english_description(cve: dict) -> str | None:
    """Повертає перший непорожній англомовний опис CVE."""
    if "descriptions" not in cve:
        return None
    descriptions = cve["descriptions"]
    if not isinstance(descriptions, list):
        _invalid_nvd_data("Поле descriptions має бути списком.")
    description = None
    for entry in descriptions:
        if not isinstance(entry, dict):
            _invalid_nvd_data("Елемент descriptions має бути об'єктом.")
        lang = entry.get("lang")
        value = entry.get("value")
        if not isinstance(lang, str) or not isinstance(value, str):
            _invalid_nvd_data("Поля lang і value опису мають бути рядками.")
        if description is None and lang == "en" and value.strip():
            description = value
    return description


def extract_record(payload: object, cve_id: str) -> dict[str, Any] | None:
    """Перетворює NVD payload у словник з даними CVE та вибраною v3.1.

    Внутрішній запис містить description, vuln_status, cvss_version,
    score, score_source, vector, cvss_data (копія вибраного cvssData
    або None). Порожній результат пошуку повертає None.
    """
    if not isinstance(payload, dict):
        _invalid_nvd_data("Відповідь NVD має бути JSON-об'єктом.")
    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(vulnerabilities, list) or len(vulnerabilities) > 1:
        raise ValueError("Поле vulnerabilities має містити 0 або 1 елемент.")
    if not vulnerabilities:
        return None

    item = vulnerabilities[0]
    if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
        _invalid_nvd_data("Запис повинен містити об'єкт cve.")
    cve = item["cve"]
    if cve.get("id") != cve_id:
        raise ValueError("Ідентифікатор CVE у відповіді не збігається із запитаним.")

    status = _optional_nonempty_string(cve, "vulnStatus")
    description = _english_description(cve)
    record: dict[str, Any] = {
        "description": description,
        "vuln_status": status,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "cvss_data": None,
    }
    # Відсутній статус і Rejected не потребують аналізу метрик.
    if status is None or status == "Rejected":
        return record

    if "metrics" not in cve:
        return record
    metrics = cve["metrics"]
    if not isinstance(metrics, dict):
        _invalid_nvd_data("Поле metrics має бути об'єктом.")
    if "cvssMetricV31" not in metrics:
        return record
    scores = metrics["cvssMetricV31"]
    if not isinstance(scores, list):
        _invalid_nvd_data("Поле cvssMetricV31 має бути списком.")
    if not scores:
        return record
    if any(not isinstance(item, dict) for item in scores):
        raise ValueError("Усі оцінки CVSS v3.1 мають бути об'єктами.")

    selected = next(
        (item for item in scores if item.get("type") == "Primary"), scores[0]
    )
    cvss_data = selected.get("cvssData")
    if not isinstance(cvss_data, dict):
        _invalid_nvd_data("Вибрана оцінка не містить коректного cvssData.")
    score = cvss_data.get("baseScore")
    if (
        isinstance(score, bool)
        or not isinstance(score, (int, float))
        or not math.isfinite(score)
        or not 0 <= score <= 10
    ):
        raise ValueError("baseScore має бути скінченним числом від 0 до 10.")

    version = _optional_nonempty_string(cvss_data, "version")
    if version is not None and version != "3.1":
        raise ValueError("Версія вибраної оцінки має дорівнювати 3.1.")
    record.update(
        cvss_version=version,
        score=score,
        score_source=_optional_nonempty_string(selected, "source"),
        vector=_optional_nonempty_string(cvss_data, "vectorString"),
        cvss_data=dict(cvss_data),
    )
    return record


def build_report(record: dict[str, Any] | None, cve_id: str, variant: int) -> dict:
    """Формує фінальний JSON-звіт за навчальним правилом вибраного варіанта."""
    if type(variant) is not int or variant not in VARIANT_RULES:
        raise ValueError("Номер варіанта має бути цілим числом від 1 до 15.")
    threshold, field, expected = VARIANT_RULES[variant]
    report = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {"threshold": threshold, "field": field, "expected": expected},
        "observed": None,
        "decision": "not_found",
    }
    if record is None:
        return report

    for key in (
        "description",
        "vuln_status",
        "cvss_version",
        "score",
        "score_source",
        "vector",
    ):
        report[key] = record[key]
    if record["vuln_status"] == "Rejected":
        report["decision"] = "rejected"
        return report
    if record["vuln_status"] is None or record["cvss_data"] is None:
        report["decision"] = "insufficient_data"
        return report

    cvss_data = record["cvss_data"]
    if field not in cvss_data:
        report["decision"] = "insufficient_data"
        return report
    observed = cvss_data[field]
    if not isinstance(observed, str) or observed not in FIELD_VALUES[field]:
        raise ValueError(f"Некоректне значення метрики CVSS: {field}.")
    report["observed"] = observed
    report["decision"] = (
        "review" if record["score"] >= threshold and observed == expected else "other"
    )
    return report

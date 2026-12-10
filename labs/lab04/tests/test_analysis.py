"""Тести варіанта 12, граничних значень та валідації відповіді."""

import copy

import pytest

from labs.lab04.analysis import build_report, extract_record

CVE = "CVE-2099-10001"
VARIANT = 12


def _cve(payload):
    return payload["vulnerabilities"][0]["cve"]


def _selected_data(payload):
    return _cve(payload)["metrics"]["cvssMetricV31"][0]["cvssData"]


def _report(payload):
    return build_report(extract_record(payload, CVE), CVE, VARIANT)


def test_sample_is_other(sample_payload):
    report = _report(sample_payload)
    assert report["decision"] == "other"
    assert report["observed"] == "HIGH"
    assert report["score"] == 9.8
    assert report["rule"] == {
        "threshold": 6.0,
        "field": "confidentialityImpact",
        "expected": "LOW",
    }


@pytest.mark.parametrize(
    ("score", "impact", "expected"),
    [
        (5.9, "LOW", "other"),
        (6.0, "LOW", "review"),
        (6.1, "LOW", "review"),
        (9.8, "HIGH", "other"),
    ],
)
def test_variant_12_threshold_and_metric(sample_payload, score, impact, expected):
    data = _selected_data(sample_payload)
    data["baseScore"] = score
    data["confidentialityImpact"] = impact
    assert _report(sample_payload)["decision"] == expected


def test_not_found(sample_payload):
    sample_payload["vulnerabilities"] = []
    report = _report(sample_payload)
    assert report["decision"] == "not_found"
    assert report["description"] is None
    assert report["score"] is None
    assert report["observed"] is None


def test_rejected_ignores_bad_metrics(sample_payload):
    cve = _cve(sample_payload)
    cve["vulnStatus"] = "Rejected"
    cve["metrics"] = None
    report = _report(sample_payload)
    assert report["decision"] == "rejected"
    assert report["score"] is None
    assert report["observed"] is None
    assert report["description"] is not None


def test_missing_status_ignores_bad_metrics(sample_payload):
    cve = _cve(sample_payload)
    del cve["vulnStatus"]
    cve["metrics"] = None
    report = _report(sample_payload)
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["score"] is None


@pytest.mark.parametrize("change", ["metrics", "cvssMetricV31", "no_scores"])
def test_missing_score_is_insufficient(sample_payload, change):
    cve = _cve(sample_payload)
    if change == "metrics":
        del cve["metrics"]
    elif change == "cvssMetricV31":
        del cve["metrics"]["cvssMetricV31"]
    else:
        cve["metrics"]["cvssMetricV31"] = []
    report = _report(sample_payload)
    assert report["decision"] == "insufficient_data"
    assert report["score"] is None


def test_missing_required_metric_is_insufficient(sample_payload):
    del _selected_data(sample_payload)["confidentialityImpact"]
    report = _report(sample_payload)
    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8
    assert report["observed"] is None


@pytest.mark.parametrize("value", [None, "INVALID", "high", 1, False, []])
def test_invalid_required_metric_raises(sample_payload, value):
    _selected_data(sample_payload)["confidentialityImpact"] = value
    with pytest.raises(ValueError):
        _report(sample_payload)


@pytest.mark.parametrize(
    "score", [None, True, "9.8", float("nan"), float("inf"), -0.1, 10.1]
)
def test_invalid_score_raises(sample_payload, score):
    _selected_data(sample_payload)["baseScore"] = score
    with pytest.raises(ValueError):
        _report(sample_payload)


@pytest.mark.parametrize(
    "change",
    [
        "payload_not_dict",
        "missing_list",
        "list_not_list",
        "too_many",
        "missing_cve",
        "wrong_cve_id",
        "metrics_null",
        "scores_null",
        "score_item_invalid",
        "cvss_data_null",
        "version_wrong",
        "source_invalid",
        "vector_invalid",
        "status_invalid",
        "descriptions_invalid",
        "description_entry_invalid",
        "description_type_invalid",
    ],
)
def test_invalid_payload_raises(sample_payload, change):
    cve = _cve(sample_payload)
    if change == "payload_not_dict":
        sample_payload = []
    elif change == "missing_list":
        del sample_payload["vulnerabilities"]
    elif change == "list_not_list":
        sample_payload["vulnerabilities"] = {}
    elif change == "too_many":
        sample_payload["vulnerabilities"].append(
            copy.deepcopy(sample_payload["vulnerabilities"][0])
        )
    elif change == "missing_cve":
        del sample_payload["vulnerabilities"][0]["cve"]
    elif change == "wrong_cve_id":
        cve["id"] = "CVE-2020-0000"
    elif change == "metrics_null":
        cve["metrics"] = None
    elif change == "scores_null":
        cve["metrics"]["cvssMetricV31"] = None
    elif change == "score_item_invalid":
        cve["metrics"]["cvssMetricV31"] = [None]
    elif change == "cvss_data_null":
        cve["metrics"]["cvssMetricV31"][0]["cvssData"] = None
    elif change == "version_wrong":
        _selected_data(sample_payload)["version"] = "4.0"
    elif change == "source_invalid":
        cve["metrics"]["cvssMetricV31"][0]["source"] = None
    elif change == "vector_invalid":
        _selected_data(sample_payload)["vectorString"] = ""
    elif change == "status_invalid":
        cve["vulnStatus"] = " "
    elif change == "descriptions_invalid":
        cve["descriptions"] = None
    elif change == "description_entry_invalid":
        cve["descriptions"] = [None]
    else:
        cve["descriptions"] = [{"lang": "en", "value": None}]
    with pytest.raises(ValueError):
        _report(sample_payload)


def test_primary_takes_precedence_over_earlier_secondary(sample_payload):
    cve = _cve(sample_payload)
    primary = cve["metrics"]["cvssMetricV31"][0]
    _selected_data(sample_payload)["confidentialityImpact"] = "LOW"
    _selected_data(sample_payload)["baseScore"] = 6.0
    secondary = copy.deepcopy(primary)
    secondary["type"] = "Secondary"
    secondary["source"] = "secondary@example.org"
    secondary["cvssData"]["baseScore"] = 2.0
    cve["metrics"]["cvssMetricV31"] = [secondary, primary]
    report = _report(sample_payload)
    assert report["decision"] == "review"
    assert report["score_source"] == "nvd@nist.gov"
    assert report["score"] == 6.0


def test_first_score_chosen_without_primary(sample_payload):
    scores = _cve(sample_payload)["metrics"]["cvssMetricV31"]
    first = scores[0]
    first["type"] = "Secondary"
    first["source"] = "first@example.org"
    first["cvssData"]["confidentialityImpact"] = "LOW"
    first["cvssData"]["baseScore"] = 6.0
    second = copy.deepcopy(first)
    second["source"] = "second@example.org"
    second["cvssData"]["baseScore"] = 2.0
    scores.append(second)
    report = _report(sample_payload)
    assert report["decision"] == "review"
    assert report["score_source"] == "first@example.org"


def test_select_first_nonempty_english_description(sample_payload):
    _cve(sample_payload)["descriptions"] = [
        {"lang": "en", "value": " "},
        {"lang": "uk", "value": "Тест"},
        {"lang": "en", "value": "First English description"},
        {"lang": "en", "value": "Another description"},
    ]
    assert _report(sample_payload)["description"] == "First English description"


def test_extract_record_does_not_mutate_payload(sample_payload):
    original = copy.deepcopy(sample_payload)
    _report(sample_payload)
    assert sample_payload == original


@pytest.mark.parametrize("variant", [0, 16, True, 2.0, "12"])
def test_wrong_variant_is_rejected(variant):
    with pytest.raises(ValueError):
        build_report(None, CVE, variant)

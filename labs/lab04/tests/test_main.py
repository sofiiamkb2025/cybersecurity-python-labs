"""Тести CLI, локальних файлів і повідомлень про помилки."""

import json

import pytest

from labs.lab04 import main

CVE = "CVE-2099-10001"


def test_local_mode_outputs_one_report_without_network(monkeypatch, capsys):
    def forbidden_call(_cve_id):
        pytest.fail("Локальний режим не повинен звертатися до мережі")

    monkeypatch.setattr(main.api_client, "fetch_response", forbidden_call)
    assert main.main(["--cve", CVE, "--input", "labs/lab04/data/nvd_sample.json"]) == 0
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert captured.err == ""
    assert captured.out.count("\n") == 1
    assert report["variant"] == 12
    assert report["decision"] == "other"
    assert report["rule"]["field"] == "confidentialityImpact"


def test_local_mode_with_custom_input(tmp_path, capsys):
    source = tmp_path / "empty.json"
    source.write_text(json.dumps({"vulnerabilities": []}), encoding="utf-8")
    assert main.main(["--cve", CVE, "--input", str(source)]) == 0
    result = capsys.readouterr()
    assert json.loads(result.out)["decision"] == "not_found"
    assert result.err == ""


@pytest.mark.parametrize("data", ["{bad", "[1, 2", "not-json"])
def test_invalid_json_file_fails(tmp_path, capsys, data):
    source = tmp_path / "invalid.json"
    source.write_text(data, encoding="utf-8")
    assert main.main(["--cve", CVE, "--input", str(source)]) == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert "JSON" in output.err


def test_missing_file_fails(tmp_path, capsys):
    source = tmp_path / "does-not-exist.json"
    assert main.main(["--cve", CVE, "--input", str(source)]) == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert "читання файла" in output.err


def test_invalid_structure_fails(tmp_path, capsys):
    source = tmp_path / "invalid-structure.json"
    source.write_text(json.dumps({"vulnerabilities": None}), encoding="utf-8")
    assert main.main(["--cve", CVE, "--input", str(source)]) == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert "перевірки даних" in output.err


@pytest.mark.parametrize(
    "cve", ["cve-2021-44228", "CVE-2021-1", "CVE-2021-44228x", "CVE-20A1-44228"]
)
def test_invalid_cve_exits_2(cve):
    with pytest.raises(SystemExit) as caught:
        main.main(["--cve", cve])
    assert caught.value.code == 2


def test_missing_cve_exits_2():
    with pytest.raises(SystemExit) as caught:
        main.main([])
    assert caught.value.code == 2


@pytest.mark.parametrize("variant", [0, 16, True, "12"])
def test_invalid_variant_returns_2(monkeypatch, capsys, variant):
    monkeypatch.setattr(main, "VARIANT_NUMBER", variant)
    assert main.main(["--cve", CVE]) == 2
    output = capsys.readouterr()
    assert output.out == ""
    assert "варіанта" in output.err


def test_online_mode_uses_client_stub(monkeypatch, sample_payload, capsys):
    seen = []

    def fake_fetch(cve_id):
        seen.append(cve_id)
        return sample_payload

    monkeypatch.setattr(main.api_client, "fetch_response", fake_fetch)
    assert main.main(["--cve", CVE]) == 0
    output = capsys.readouterr()
    assert json.loads(output.out)["decision"] == "other"
    assert output.err == ""
    assert seen == [CVE]


def test_online_error_exits_1(monkeypatch, capsys):
    def fake_fetch(_cve_id):
        raise main.api_client.ApiClientError("Немає зв'язку")

    monkeypatch.setattr(main.api_client, "fetch_response", fake_fetch)
    assert main.main(["--cve", CVE]) == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert "Немає зв'язку" in output.err
